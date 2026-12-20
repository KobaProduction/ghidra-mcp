package com.xebyte.headless;

import com.xebyte.core.JsonHelper;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.importer.MessageLog;
import ghidra.formats.gfilesystem.FileSystemService;
import ghidra.framework.model.Project;
import ghidra.framework.model.DomainFile;
import ghidra.program.model.listing.Program;
import ghidra.formats.gfilesystem.GFile;
import ghidra.formats.gfilesystem.GFileSystem;
import ghidra.util.task.TimeoutTaskMonitor;
import ghidra.util.task.TaskMonitor;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.formats.gfilesystem.FSRL;
import java.io.File;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CompletableFuture;
import java.lang.ref.WeakReference;

/** Read-only enumeration of the pinned firmware-utils FV filesystem. The
 * upstream parser can omit unparseable FFS files; traversal success must not
 * be interpreted as a complete accounting of the original flash image. */
final class FirmwareContainerInventory {
    private static final long MAX_INPUT = 256L << 20;
    private static final long MAX_SECTION = 128L << 20;
    private static final long MAX_TOTAL = 512L << 20;
    private static final int MAX_NODES = 16384, MAX_ROWS = 4096, MAX_OUTPUT = 4 << 20;

    private static String hash(InputStream in, long expected, TaskMonitor monitor) throws Exception {
        var digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        long total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            monitor.checkCancelled();
            total += read;
            if (total > expected) throw new IllegalArgumentException("Source length changed");
            digest.update(buffer, 0, read);
        }
        if (total != expected) throw new IllegalArgumentException("Source length changed");
        return HexFormat.of().formatHex(digest.digest());
    }

    @FunctionalInterface
    private interface MountedOperation {
        Map<String,Object> run(GFileSystem fs, TaskMonitor monitor, Map<String,Object> inventory) throws Exception;
    }

    // Retain detached section bytes only. Never pin a mounted FV between requests.
    private static final long CACHE_LIMIT = 256L << 20;
    private static final long IDLE_NANOS = TimeUnit.MINUTES.toNanos(5);

    static long cacheBudget(long maxHeap) {
        return Math.min(CACHE_LIMIT, maxHeap / 8);
    }

    private record Section(byte[] bytes, FSRL locator, String sourcePath, String moduleName) {
        ByteProvider open() {
            // The library loader probes the parent FS even with library loading disabled.
            // Keep the native name and path, then attach the locator after loading.
            return new ByteArrayProvider(bytes, locator) {
                @Override public FSRL getFSRL() { return null; }
            };
        }
    }

    /** One immutable native enumeration, not a live filesystem or project handle.
     * The owner retains at most one snapshot. It is never trusted instead of
     * rehashing the current source and the selected native section. */
    static final class Snapshot {
        private final File source;
        private final String sha256;
        private final Map<String,Object> inventory;
        private final Map<String,Section> sections;
        private long lastUse = System.nanoTime();

        synchronized long retainedBytes() {
            return sections.values().stream().mapToLong(s -> s.bytes().length).sum();
        }

        synchronized void releaseSections() { sections.clear(); }

        // Each section is consumed at most once. Retries take the normal native path.
        private synchronized Section take(String path) {
            Section section = sections.remove(path);
            if (section != null) lastUse = System.nanoTime();
            return section;
        }

        // A disconnected client may never cancel its upload. Do not retain an
        // otherwise unreachable snapshot in the timer queue.
        private static void scheduleExpiry(WeakReference<Snapshot> ref, long delay) {
            CompletableFuture.delayedExecutor(delay, TimeUnit.NANOSECONDS).execute(() -> {
                Snapshot snapshot = ref.get();
                if (snapshot != null) snapshot.expireIdle(System.nanoTime());
            });
        }

        synchronized void expireIdle(long now) {
            if (sections.isEmpty()) return;
            long remaining = IDLE_NANOS - (now - lastUse);
            if (remaining <= 0) releaseSections();
            else scheduleExpiry(new WeakReference<>(this), remaining);
        }

        private Snapshot(File source, String sha256, Map<String,Object> inventory, Map<String,Section> sections) {
            this.sections = new LinkedHashMap<>(sections);
            this.source = source;
            this.sha256 = sha256;
            this.inventory = immutableMap(inventory);
            if (!sections.isEmpty()) scheduleExpiry(new WeakReference<>(this), IDLE_NANOS);
        }
        Map<String,Object> inventory() { return inventory; }
        boolean matches(File file, String digest) throws java.io.IOException {
            return source.equals(file.getCanonicalFile()) && sha256.equals(digest);
        }
    }

    private static Map<String,Object> immutableMap(Map<?,?> input) {
        var copy = new LinkedHashMap<String,Object>();
        input.forEach((key, value) -> copy.put((String)key, immutableValue(value)));
        return Collections.unmodifiableMap(copy);
    }
    private static Object immutableValue(Object value) {
        if (value instanceof Map<?,?> map) return immutableMap(map);
        if (value instanceof List<?> list) return list.stream().map(FirmwareContainerInventory::immutableValue).toList();
        return value;
    }

    static Snapshot prepare(File file, String expectedSha) throws Exception {
        File canonical = file.getCanonicalFile();
        var sections = new LinkedHashMap<String,Section>();
        var result = withInventory(canonical, expectedSha, null, (fs, monitor, inventory) -> {
            long remaining = cacheBudget(Runtime.getRuntime().maxMemory());
            for (Object candidate : (List<?>) inventory.get("sections")) {
                var row = (Map<?,?>) candidate;
                if (!"native_executable_section_candidate".equals(row.get("kind"))) continue;
                long size = ((Number) row.get("size_bytes")).longValue();
                if (size > remaining) continue;
                monitor.checkCancelled();
                String path = (String) row.get("path");
                try (var provider = nativeSection(fs, path, monitor)) {
                    byte[] bytes = provider.readBytes(0, size);
                    if (bytes.length != size || provider.length() != size)
                        throw new IllegalArgumentException("Native section length changed");
                    sections.put(path, new Section(bytes, provider.getFSRL(), provider.getAbsolutePath(),
                        ownerName(fs, (Map<?,?>) row.get("owner"), monitor)));
                    remaining -= size;
                }
            }
            return inventory;
        });
        return new Snapshot(canonical, expectedSha, result, sections);
    }

    static Map<String,Object> inventory(File file, String expectedSha) throws Exception {
        return immutableMap(withInventory(file, expectedSha, null, (fs, monitor, inventory) -> inventory));
    }

    private static Map<String,Object> withInventory(File file, String expectedSha, Snapshot snapshot,
            MountedOperation operation) throws Exception {
        if (!file.isFile() || file.length() <= 0 || file.length() > MAX_INPUT)
            throw new IllegalArgumentException("Firmware container outside size bounds");
        if (expectedSha == null || !expectedSha.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Expected firmware SHA-256 required");
        var monitor = TimeoutTaskMonitor.timeoutIn(90, TimeUnit.SECONDS);
        long length = file.length();
        try {
            try (var in = Files.newInputStream(file.toPath())) {
                if (!expectedSha.equals(hash(in, length, monitor)))
                    throw new IllegalArgumentException("Firmware source SHA-256 mismatch");
            }
            var service = FileSystemService.getInstance();
            // The upstream IFD probe can find a signature anywhere. Only
            // select it for an actual leading descriptor; do not reinterpret
            // a signature embedded inside a standalone FV as a flash layout.
            byte[] leading;
            try (var in=Files.newInputStream(file.toPath())) {leading=in.readNBytes(20);}
            boolean ifd=signatureAt(leading,0) || signatureAt(leading,16);
            String kind=ifd?"ifd":"fv";
            var ref=service.probeFileForFilesystem(service.getLocalFSRL(file),monitor,
                candidates->candidates.stream().filter(c->kind.equals(c.getType())).findFirst().orElse(null));
            if(ref==null) throw new IllegalArgumentException("Required native "+kind+" filesystem unavailable");
            try {
                GFileSystem root=ref.getFilesystem();
                if(!kind.equals(root.getType())) throw new IllegalArgumentException("Unexpected native container type");
                if(!ifd) return mountedFv(file,length,expectedSha,snapshot,root,monitor,operation,null);
                var regions=new ArrayList<Map<String,Object>>();
                GFile bios=null;
                var entries=new ArrayList<>(root.getListing(root.getRootDir()));
                entries.sort(Comparator.comparing(GFile::getPath));
                if(entries.size()>16) throw new IllegalArgumentException("IFD region budget exceeded");
                var occupied=new TreeMap<Long,Long>();
                for(GFile entry:entries) {
                    monitor.checkCancelled();
                    if(entry.isDirectory()) throw new IllegalArgumentException("Unexpected IFD directory");
                    var attrs=root.getFileAttributes(entry,monitor);
                    String name=attrs.get(ghidra.formats.gfilesystem.fileinfo.FileAttributeType.NAME_ATTR,String.class,"");
                    String base=null;
                    for(var attr:attrs.getAttributes()) if("Base Address".equals(attr.getAttributeDisplayName())) base=String.valueOf(attr.getAttributeValue());
                    if(base==null || !base.matches("0x[0-9a-fA-F]+")) throw new IllegalArgumentException("Missing native region base");
                    long offset=Long.parseUnsignedLong(base.substring(2),16);
                    try(var provider=root.getByteProvider(entry,monitor)) {
                        long size=provider.length();
                        if(size<=0 || offset<0 || offset>length-size) throw new IllegalArgumentException("IFD region outside source");
                        var before=occupied.floorEntry(offset);var after=occupied.ceilingEntry(offset);
                        if((before!=null && before.getValue()>offset) || (after!=null && after.getKey()<offset+size))
                            throw new IllegalArgumentException("Overlapping native flash regions");
                        occupied.put(offset,offset+size);
                        String sha;
                        try(var in=provider.getInputStream(0)) {sha=hash(in,size,monitor);}
                        boolean selected="BIOS".equals(name);
                        if(selected) {if(bios!=null) throw new IllegalArgumentException("Ambiguous native BIOS region");bios=entry;}
                        regions.add(JsonHelper.mapOf("path",entry.getPath(),"name",name,"base",offset,
                            "size_bytes",size,"sha256",sha,"selected_for_fv",selected));
                    }
                }
                if(bios==null) throw new IllegalArgumentException("Native IFD has no primary BIOS region");
                var nested=service.probeFileForFilesystem(bios.getFSRL(),monitor,
                    candidates->candidates.stream().filter(c->"fv".equals(c.getType())).findFirst().orElse(null));
                if(nested==null) throw new IllegalArgumentException("Native BIOS region has no recognized FV filesystem");
                try {
                    return mountedFv(file,length,expectedSha,snapshot,nested.getFilesystem(),monitor,operation,
                        JsonHelper.mapOf("container_filesystem_type","ifd","bios_region_path",bios.getPath(),"flash_regions",regions));
                } finally {service.releaseFileSystemImmediate(nested);}
            } finally {service.releaseFileSystemImmediate(ref);}
        } finally { monitor.finished(); }
    }

    private static boolean signatureAt(byte[] bytes,int offset) {
        return bytes.length>=offset+4 && (bytes[offset]&255)==0x5a && (bytes[offset+1]&255)==0xa5
            && (bytes[offset+2]&255)==0xf0 && (bytes[offset+3]&255)==0x0f;
    }

    private static Map<String,Object> mountedFv(File file,long length,String expectedSha,Snapshot snapshot,
            GFileSystem fs,TaskMonitor monitor,MountedOperation operation,Map<String,Object> region) throws Exception {
        if(!"fv".equals(fs.getType())) throw new IllegalArgumentException("Native FV filesystem required");
        Map<String,Object> result;
        if(snapshot==null) {
            result=enumerate(fs,expectedSha,monitor);
            if(region!=null) result.putAll(region);
        } else {
            result=snapshot.inventory();
            if(region!=null && !region.entrySet().stream().allMatch(e->e.getValue().equals(result.get(e.getKey()))))
                throw new IllegalArgumentException("Native flash region plan changed");
        }
        try(var in=Files.newInputStream(file.toPath())) {
            if(!expectedSha.equals(hash(in,length,monitor))) throw new IllegalArgumentException("Firmware changed during inventory");
        }
        return operation.run(fs,monitor,result);
    }

    /** Rehash the exact staged container before using an immutable native snapshot. */
    static void verifySnapshot(Snapshot snapshot, File file, String sha, TaskMonitor monitor) throws Exception {
        if (snapshot == null || !snapshot.matches(file,sha) || !file.isFile() ||
                file.length()<=0 || file.length()>MAX_INPUT)
            throw new IllegalArgumentException("Matching prepared native firmware inventory required");
        try (var in=Files.newInputStream(file.toPath())) {
            if (!sha.equals(hash(in,file.length(),monitor)))
                throw new IllegalArgumentException("Prepared firmware source changed");
        }
    }

    static Map<String,Object> provenanceFields(Map<String,Object> inventory, Map<?,?> row, String loader) {
        var dependencies = new ArrayList<Object>();
        for(Object candidate:(List<?>)inventory.get("sections")) {
            Map<?,?> item=(Map<?,?>)candidate;
            if(row.get("owner").equals(item.get("owner")) && "dispatch_expression".equals(item.get("kind")))
                dependencies.add(item);
        }
        var result=JsonHelper.mapOf("schema",1,"container_sha256",inventory.get("container_sha256"),
            "section",row,"loader",loader,"depex_sections",dependencies);
        if("ifd".equals(inventory.get("container_filesystem_type"))) {
            result.put("container_filesystem_type","ifd");
            result.put("bios_region_path",inventory.get("bios_region_path"));
            result.put("flash_regions",inventory.get("flash_regions"));
        }
        return result;
    }

    private static final String PROVENANCE = "Briareus Firmware Provenance v1";

    /** Import exactly one verified section through its native loader. No raw fallback,
     * overwrite, automatic analysis, or implied completeness of the container. */
    static Map<String,Object> importSection(HeadlessProgramProvider owner, File file, String containerSha,
            String sectionPath, String sectionSha) throws Exception {
        return importSection(owner,file,containerSha,sectionPath,sectionSha,null);
    }

    static Map<String,Object> importSection(HeadlessProgramProvider owner, File file, String containerSha,
            String sectionPath, String sectionSha, Snapshot prepared) throws Exception {
        Project project = owner.getProject();
        if (project == null || owner.getAllOpenPrograms().length != 0)
            throw new IllegalArgumentException("An open project with no program handles is required");
        if (sectionPath == null || sectionPath.length() > 4096 || sectionSha == null || !sectionSha.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Exact section path and SHA-256 required");
        Snapshot snapshot = prepared != null && prepared.matches(file,containerSha) ? prepared : null;
        Section cached = snapshot == null ? null : snapshot.take(sectionPath);
        MountedOperation load = (fs, monitor, inventory) -> {
            Map<?,?> row = null;
            for (Object candidate : (List<?>) inventory.get("sections")) {
                Map<?,?> item = (Map<?,?>) candidate;
                if (sectionPath.equals(item.get("path"))) row = item;
            }
            if (row == null || !sectionSha.equals(row.get("sha256")) || !"native_executable_section_candidate".equals(row.get("kind")))
                throw new IllegalArgumentException("Executable section identity does not match native inventory");
            String loader = switch ((String) row.get("section_type")) {
                case "PE32 Image Section" -> "ghidra.app.util.opinion.PeLoader";
                case "TE Image Section" -> "firmware.uefi_te.TELoader";
                default -> throw new IllegalArgumentException("Unsupported native section loader");
            };
            String key = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(sectionPath.getBytes(StandardCharsets.UTF_8)));
            String folder = "/firmware/" + containerSha.substring(0,32) + "/" + containerSha.substring(32) + "/" + key.substring(0,32);
            String name = "module-" + key.substring(32);
            String path = folder + "/" + name;
            var provenanceFields=provenanceFields(inventory,row,loader);
            String provenance=JsonHelper.toJson(provenanceFields);
            if (provenance.getBytes(StandardCharsets.UTF_8).length > MAX_OUTPUT)
                throw new IllegalArgumentException("Module provenance budget exceeded");
            try (var provider = cached != null ? cached.open() : nativeSection(fs, sectionPath, monitor)) {
                try (var in = provider.getInputStream(0)) {
                    if (!sectionSha.equals(hash(in,provider.length(),monitor)))
                        throw new IllegalArgumentException("Native section changed before import");
                }
                DomainFile existing = project.getProjectData().getFile(path);
                if (existing != null)
                    return verifyImported(existing,path,sectionSha,provenance,true,snapshot != null,monitor);
                var log = new MessageLog();
                var builder = ProgramLoader.builder().source(provider).project(project).projectFolderPath(folder)
                        .mirror(false).name(name).loaders(l -> loader.equals(l.getClass().getName())).log(log).monitor(monitor);
                // Both native loaders inherit library support. Do not bind a module to
                // another firmware version or load unapproved libraries from disk.
                builder.addLoaderArg("-loader-linkExistingProjectLibraries", "false");
                builder.addLoaderArg("-loader-loadLibraries", "false");
                try (var results = builder.load()) {
                    if (results == null || results.size() != 1)
                        throw new IllegalArgumentException("Expected exactly one native imported program");
                    Program program = results.getPrimaryDomainObject();
                    if (!sectionSha.equalsIgnoreCase(program.getExecutableSHA256()) || !name.equals(results.getPrimary().getName()))
                        throw new IllegalArgumentException("Native loader returned unexpected program identity");
                    if (java.util.Arrays.stream(program.getMemory().getBlocks()).noneMatch(b -> b.isInitialized() && b.isExecute()))
                        throw new IllegalArgumentException("Native loader returned no initialized executable memory");
                    int tx = program.startTransaction("Record verified firmware provenance");
                    boolean committed = false;
                    try {
                        Map<?,?> ownerMetadata=(Map<?,?>)row.get("owner");
                        String moduleName = cached == null ? ownerName(fs, ownerMetadata, monitor) : cached.moduleName();
                        if(moduleName==null || moduleName.isBlank() || moduleName.length()>256 ||
                            moduleName.chars().anyMatch(Character::isISOControl)) moduleName=(String)ownerMetadata.get("ffs_guid");
                        if (cached != null) {
                            program.setExecutablePath(cached.sourcePath());
                            if (cached.locator() != null)
                                FSRL.writeToProgramInfo(program, cached.locator().withMD5(program.getExecutableMD5()));
                        }
                        program.setName(moduleName);
                        program.getOptions(Program.PROGRAM_INFO).setString(PROVENANCE,provenance);
                        committed = true;
                    } finally { program.endTransaction(tx,committed); }
                    try (var in = Files.newInputStream(file.toPath())) {
                        if (!containerSha.equals(hash(in,file.length(),monitor)))
                            throw new IllegalArgumentException("Firmware changed before import save");
                    }
                    monitor.checkCancelled();
                    if (project.getProjectData().getFile(path) != null)
                        throw new IllegalArgumentException("Destination appeared before save");
                    DomainFile saved = results.getPrimary().save(monitor);
                    if (!path.equals(saved.getPathname())) throw new IllegalStateException("Native save path differs from planned identity");
                }
            }
            DomainFile saved = project.getProjectData().getFile(path);
            if (saved == null) throw new IllegalStateException("Native saved module not found");
            return verifyImported(saved,path,sectionSha,provenance,false,snapshot != null,monitor);
        };
        if (cached == null) return withInventory(file, containerSha, snapshot, load);
        var monitor = TimeoutTaskMonitor.timeoutIn(90, TimeUnit.SECONDS);
        try {
            verifySnapshot(snapshot, file, containerSha, monitor);
            return load.run(null, monitor, snapshot.inventory());
        } finally { monitor.finished(); }
    }

    private static String ownerName(GFileSystem fs, Map<?,?> owner, TaskMonitor monitor) throws Exception {
        GFile file = fs.lookup((String) owner.get("path"));
        return file == null ? "" : fs.getFileAttributes(file, monitor)
            .get(ghidra.formats.gfilesystem.fileinfo.FileAttributeType.NAME_ATTR, String.class, "");
    }

    private static ByteProvider nativeSection(GFileSystem fs, String path, TaskMonitor monitor) throws Exception {
        GFile entry = fs.lookup(path);
        if (entry == null || entry.isDirectory() || !path.equals(entry.getPath()))
            throw new IllegalArgumentException("Native section no longer exists");
        return fs.getByteProvider(entry, monitor);
    }

    private static Map<String,Object> verifyImported(DomainFile domain, String path, String sha, String provenance,
            boolean reused, boolean inventoryReused, TaskMonitor monitor) throws Exception {
        Object consumer = new Object();
        var object = domain.getDomainObject(consumer,false,false,monitor);
        try {
            if (!(object instanceof Program program) || !path.equals(domain.getPathname())
                    || !sha.equalsIgnoreCase(program.getExecutableSHA256())
                    || !provenance.equals(program.getOptions(Program.PROGRAM_INFO).getString(PROVENANCE,null))
                    || java.util.Arrays.stream(program.getMemory().getBlocks()).noneMatch(b -> b.isInitialized() && b.isExecute()))
                throw new IllegalArgumentException("Saved module provenance differs from native inventory");
            return JsonHelper.mapOf("success",true,"path",path,"source_sha256",sha,"domain_file_id",domain.getFileID(),
                "language",program.getLanguageID().toString(),"module_name",program.getName(),"mapped_base",program.getImageBase().toString(),"reused",reused,"native_inventory_reused",inventoryReused,
                "verified",true,"corpus_complete",false);
        } finally { if (object != null) object.release(consumer); }
    }

    private static final class Scan {
        int nodes, output;
        long bytes;
        final List<Map<String,Object>> rows = new ArrayList<>();
        final Map<String,Integer> otherSections=new TreeMap<>();
        int ffsRecords;
        final java.util.Set<String> paths = new java.util.HashSet<>();
        void add(Map<String,Object> row) {
            int size = JsonHelper.toJson(row).getBytes(StandardCharsets.UTF_8).length;
            if (rows.size() >= MAX_ROWS || (output += size + 1) > MAX_OUTPUT)
                throw new IllegalArgumentException("Firmware inventory output budget exceeded");
            rows.add(row);
        }
    }

    static Map<String,Object> enumerate(GFileSystem fs, String sha, TaskMonitor monitor) throws Exception {
        var scan = new Scan();
        walk(fs, fs.getRootDir(), null, List.of(), 0, scan, monitor);
        return JsonHelper.mapOf("success",true,"container_sha256",sha,"filesystem_type",fs.getType(),
            "native_traversal_complete",true,"corpus_complete",false,
            "coverage_limit","native FV filesystem may omit malformed or unsupported FFS content",
            "visited_nodes",scan.nodes,"ffs_records_seen",scan.ffsRecords,"other_sections",scan.otherSections,"section_count",scan.rows.size(),"sections",scan.rows);
    }

    private static void walk(GFileSystem fs, GFile directory, Map<String,Object> owner,
            List<Map<String,Object>> ancestry, int depth, Scan scan, TaskMonitor monitor) throws Exception {
        monitor.checkCancelled();
        if (depth > 32) throw new IllegalArgumentException("Firmware nesting bound exceeded");
        var files = new ArrayList<>(fs.getListing(directory));
        if (files.size() > MAX_NODES - scan.nodes) throw new IllegalArgumentException("Firmware inventory node budget exceeded");
        files.sort(Comparator.comparing(GFile::getPath));
        for (GFile entry : files) {
            monitor.checkCancelled();
            String path = entry.getPath();
            if (++scan.nodes > MAX_NODES || path == null || path.length() > 4096 || !scan.paths.add(path))
                throw new IllegalArgumentException("Duplicate or excessive native firmware path");
            Map<String,Object> attrs = new TreeMap<>();
            for (var attribute : fs.getFileAttributes(entry, monitor).getAttributes()) {
                String key = attribute.getAttributeDisplayName();
                if (List.of("GUID","File Type","File System GUID","Name GUID","Base","Section Type","Header Checksum").contains(key)) {
                    String value = String.valueOf(attribute.getAttributeValue());
                    if (value.length() > 1024 || attrs.put(key,value) != null)
                        throw new IllegalArgumentException("Invalid native firmware metadata");
                }
            }
            if (entry.isDirectory()) {
                var nextOwner = owner;
                var parents = new ArrayList<>(ancestry);
                if (attrs.containsKey("File System GUID")) nextOwner = null;
                if (attrs.containsKey("File Type") && attrs.containsKey("GUID")) {
                    scan.ffsRecords++;
                    nextOwner = JsonHelper.mapOf("path",path,"ffs_guid",java.util.UUID.fromString((String)attrs.get("GUID")).toString(),"file_type",attrs.get("File Type"));
                }
                parents.add(JsonHelper.mapOf("path",path,"metadata",attrs));
                walk(fs, entry, nextOwner, parents, depth+1, scan, monitor);
                continue;
            }
            String type = (String) attrs.get("Section Type");
            if (type == null) {scan.otherSections.merge("unclassified_leaf",1,Integer::sum);continue;}
            var phase = switch (type) {
                case "PEI Dependency Section" -> FirmwareDepex.Phase.PEI;
                case "DXE Dependency Section" -> FirmwareDepex.Phase.DXE;
                case "SMM Dependency Section" -> FirmwareDepex.Phase.MM;
                default -> null;
            };
            boolean executable = "PE32 Image Section".equals(type) || "TE Image Section".equals(type);
            if (!executable && phase == null) {scan.otherSections.merge(type,1,Integer::sum);continue;}
            if (owner == null) throw new IllegalArgumentException("Native firmware section missing FFS owner");
            try (var provider = fs.getByteProvider(entry, monitor)) {
                long size = provider.length();
                if (size <= 0 || size > MAX_SECTION || (scan.bytes += size) > MAX_TOTAL)
                    throw new IllegalArgumentException("Firmware section byte budget exceeded");
                String sectionSha;
                try (var in = provider.getInputStream(0)) { sectionSha = hash(in, size, monitor); }
                var row = JsonHelper.mapOf("path",path,"owner",owner,"ancestry",ancestry,"metadata",attrs,
                    "section_type",type,"size_bytes",size,"sha256",sectionSha,
                    "kind",executable?"native_executable_section_candidate":"dispatch_expression");
                if (phase != null) {
                    try {
                        if (size > FirmwareDepex.MAX_BYTES) throw new IllegalArgumentException("DEPEX byte budget exceeded");
                        var expr = FirmwareDepex.parse(provider.readBytes(0,size),phase);
                        row.put("depex",expr);
                        row.put("depex_state","parsed");
                    } catch (IllegalArgumentException e) {
                        row.put("depex_state","unresolved");
                        row.put("reason",e.getMessage());
                    }
                }
                scan.add(row);
            }
        }
    }
    private FirmwareContainerInventory() {}
}
