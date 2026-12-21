package com.xebyte.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.program.model.util.StringPropertyMap;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Native Program DB evidence, not a CALL XREF or a dispatch graph.
 * Only concrete defined EFI_GUID values participate. A match proves neither
 * installation nor consumption of an interface.
 */
final class FirmwareGuidRelations {
    private static final String PREFIX = "BriareusFirmwareGuidRelations.v1.";
    private static final String SERVICE_PREFIX = "BriareusFirmwareServiceDependencies.v1.";
    private static final int MAX_ITEMS = 250_000;
    private static final int MAX_GUIDS = 2048;
    private static final int MAX_EDGES = 4096;
    private static final int MAX_ROW_BYTES = 256 * 1024;
    private static final int MAX_OUTPUT_BYTES = 4 * 1024 * 1024;

    private record Observation(Address address, String guid, String type) {}

    private static final class Scan {
        final Program program;
        final Map<Address, Observation> observations = new TreeMap<>();
        final long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        int visited;
        boolean complete = true;

        Scan(Program program) { this.program = program; }

        void visit(Data data, int depth) throws Exception {
            if (!complete) return;
            if (++visited > MAX_ITEMS || depth > 16 || System.nanoTime() - deadline >= 0) {
                complete = false;
                return;
            }
            if (!data.isDefined()) return;
            DataType type = data.getDataType();
            boolean guid = type.getName().equals("EFI_GUID");
            for (int i = 0; i < 16 && type instanceof TypeDef alias; i++) {
                type = alias.getBaseDataType();
                guid |= type.getName().equals("EFI_GUID");
            }
            if (guid && data.getLength() == 16) {
                if (FirmwareGuidDiscovery.staticConflict(program,data.getAddress(),16)!=null) return;
                byte[] bytes = new byte[16];
                if (program.getMemory().getBytes(data.getAddress(), bytes) != bytes.length) {
                    throw new IllegalStateException("Incomplete native GUID data");
                }
                UUID id = FirmwareGuidCodec.decode(bytes,0);
                if (id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0) return;
                if (!observations.containsKey(data.getAddress()) && observations.size() >= MAX_GUIDS) {
                    complete = false;
                    return;
                }
                observations.put(data.getAddress(), new Observation(data.getAddress(),
                        id.toString(), data.getDataType().getPathName()));
                return;
            }
            // Primitive byte arrays cannot contain a defined EFI_GUID component.
            if (type instanceof ghidra.program.model.data.Array array &&
                    array.getDataType() instanceof ghidra.program.model.data.ByteDataType) return;
            if (data.isStructure() || data.isArray()) {
                for (int i = 0; i < data.getNumComponents() && complete; i++) {
                    if (++visited > MAX_ITEMS || System.nanoTime() - deadline >= 0) {
                        complete = false;
                        break;
                    }
                    Data child = data.getComponent(i);
                    if (child != null) visit(child, depth + 1);
                }
            }
        }
    }

    private static Scan scan(Program program) throws Exception {
        Scan scan = new Scan(program);
        if (program.getLanguage().isBigEndian()) {
            throw new IllegalArgumentException("Only little-endian EFI GUID layout is supported");
        }
        var data = program.getListing().getDefinedData(true);
        while (data.hasNext() && scan.complete) scan.visit(data.next(), 0);
        return scan;
    }

    private static String sha(String value) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8)));
    }

    private static void validateScope(String scope) {
        if (scope == null || !scope.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("A verified scope SHA-256 is required");
        }
    }

    static void validatePath(String path) {
        if (path == null || !path.startsWith("/") || path.length() > 1024
                || path.contains("\\") || path.chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("Invalid canonical project program path");
        }
        for (String part : path.substring(1).split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) {
                throw new IllegalArgumentException("Invalid canonical project program path");
            }
        }
    }

    static Map<String, Object> identity(Program program) {
        String path = program.getDomainFile().getPathname();
        validatePath(path);
        String digest = program.getExecutableSHA256();
        String fileId = program.getDomainFile().getFileID();
        if (digest == null || !digest.matches("[0-9a-fA-F]{64}") || fileId == null || fileId.isBlank()) {
            throw new IllegalArgumentException("Missing source or native domain identity");
        }
        return JsonHelper.mapOf("path", path, "source_sha256", digest, "domain_file_id", fileId,
                "language", program.getLanguageID().toString(),
                "image_base", program.getImageBase().toString(),
                "image_base_space", program.getImageBase().getAddressSpace().getName());
    }

    private static Map<String, Object> observation(Program program, Observation o) {
        Address address = o.address();
        Map<String, Object> result = new LinkedHashMap<>(ServiceUtils.addressToJson(address, program));
        result.put("address_space", address.getAddressSpace().getName());
        result.put("guid", o.guid());
        result.put("type", o.type());
        result.put("evidence_kind", "defined_efi_guid");
        if (address.getAddressSpace().equals(program.getImageBase().getAddressSpace())
                && address.compareTo(program.getImageBase()) >= 0) {
            result.put("rva", Long.toUnsignedString(address.subtract(program.getImageBase()), 16));
        }
        return result;
    }

    static Map<String, Object> collect(Program program, String scope) throws Exception {
        validateScope(scope);
        Map<String, Object> id = identity(program);
        Scan scan = scan(program);
        List<Map<String, Object>> records = new ArrayList<>();
        for (Observation o : scan.observations.values()) records.add(observation(program, o));
        // A re-run must also refresh previous pairs that no longer share a
        // GUID. Map names are scope-specific, never shared across versions.
        List<String> previousTargets = new ArrayList<>();
        List<String> previousServiceTargets = new ArrayList<>();
        var manager = program.getUsrPropertyManager();
        var maps = manager.propertyManagers();
        int inspected = 0;
        while (maps.hasNext()) {
            if (++inspected > MAX_ITEMS || previousTargets.size() > 512) {
                scan.complete = false;
                break;
            }
            String name = maps.next();
            boolean serviceGraph = name.startsWith(SERVICE_PREFIX + scope + ".");
            if (!serviceGraph && !name.startsWith(PREFIX + scope + ".")) continue;
            StringPropertyMap map = manager.getStringPropertyMap(name);
            if (map == null) throw new IllegalStateException("Unexpected native GUID map type");
            var addresses = map.getPropertyIterator();
            if (!addresses.hasNext()) throw new IllegalStateException("Empty native GUID map");
            String row = map.getString(addresses.next());
            if (row == null || row.length() > MAX_ROW_BYTES) throw new IllegalStateException("Invalid native GUID map row");
            Object target = JsonHelper.parseJson(row).get("target_identity");
            if (!(target instanceof Map<?, ?> targetId) || !(targetId.get("path") instanceof String path)
                    || !mapName(scope, path, serviceGraph).equals(name)) {
                throw new IllegalStateException("Native GUID map target identity invalid");
            }
            (serviceGraph ? previousServiceTargets : previousTargets).add(path);
        }
        previousServiceTargets.sort(String::compareTo);
        previousTargets.sort(String::compareTo);
        var dispatch=FirmwareDispatchEvidence.collect(program);
        return JsonHelper.mapOf("success", true, "program_identity", id,
                "dispatch_complete",dispatch.complete(),"firmware_container_sha256",dispatch.container(),
                "ffs_guid",dispatch.fileGuid(),"dispatch_order_guids",dispatch.orderGuids(),"dispatch_push_guids",dispatch.pushGuids(),
                "complete", scan.complete, "scanned_items", scan.visited, "observations", records,
                "previous_targets", previousTargets, "previous_service_targets", previousServiceTargets, "bound_targets", NativeImportBindings.targetPaths(program),
                "scope_sha256", scope,
                "evidence_kind", "defined_efi_guid");
    }

    private static String mapName(String scope, String targetPath) throws Exception {
        return mapName(scope,targetPath,false);
    }

    private static String mapName(String scope, String targetPath, boolean serviceGraph) throws Exception {
        validateScope(scope);
        validatePath(targetPath);
        return (serviceGraph ? SERVICE_PREFIX : PREFIX) + scope + "." + sha(targetPath);
    }

    private record Graph(Map<Address, String> rows, int candidates, int bindings, int dependencies, int dispatch, int interfaces, String digest) {}

    private static Graph graph(Map<Address, String> rows) throws Exception {
        int count = 0;
        int candidates = 0;
        int bindings = 0;
        int dependencies = 0;
        int dispatch = 0;
        int interfaces = 0;
        int bytes = 0;
        MessageDigest hash = MessageDigest.getInstance("SHA-256");
        for (var entry : rows.entrySet()) {
            byte[] data = entry.getValue().getBytes(StandardCharsets.UTF_8);
            bytes = Math.addExact(bytes, data.length);
            if (data.length > MAX_ROW_BYTES || bytes > MAX_OUTPUT_BYTES) {
                throw new IllegalArgumentException("Native GUID relation output bound exceeded");
            }
            var value = JsonHelper.parseJson(entry.getValue());
            if (!(value.get("relations") instanceof List<?> edges)) {
                throw new IllegalStateException("Invalid native GUID property map record");
            }
            count = Math.addExact(count, edges.size());
            for (Object edge : edges) {
                if (!(edge instanceof Map<?,?> e)) throw new IllegalStateException("Invalid relation record");
                switch (String.valueOf(e.get("kind"))) {
                    case "candidate_guid_match" -> candidates++;
                    case "native_import_binding" -> bindings++;
                    case "static_service_dependency" -> dependencies++;
                    case "dispatch_ordering", "dispatch_requirement_candidate" -> dispatch++;
                    case "static_interface_method_candidate" -> interfaces++;
                    default -> throw new IllegalStateException("Unknown native relation kind");
                }
            }
            if (count > MAX_EDGES) throw new IllegalArgumentException("GUID relation edge bound exceeded");
            hash.update(entry.getKey().toString().getBytes(StandardCharsets.UTF_8));
            hash.update((byte) 0);
            hash.update(data);
            hash.update((byte) 0);
        }
        return new Graph(rows, candidates, bindings, dependencies, dispatch, interfaces, HexFormat.of().formatHex(hash.digest()));
    }

    private static Graph existing(Program source, String name) throws Exception {
        var mgr = source.getUsrPropertyManager();
        if (mgr.getPropertyMap(name) != null && mgr.getStringPropertyMap(name) == null) {
            throw new IllegalStateException("Unexpected native GUID relation map type");
        }
        StringPropertyMap map = mgr.getStringPropertyMap(name);
        Map<Address, String> rows = new TreeMap<>();
        if (map != null) {
            var it = map.getPropertyIterator();
            int bytes = 0;
            while (it.hasNext()) {
                Address a = it.next();
                String value = map.getString(a);
                if (value == null || value.length() > MAX_ROW_BYTES || rows.size() >= MAX_EDGES) {
                    throw new IllegalStateException("Invalid native GUID relation record");
                }
                bytes = Math.addExact(bytes, value.length());
                if (bytes > MAX_OUTPUT_BYTES) throw new IllegalStateException("Native GUID map exceeds bound");
                rows.put(a, value);
            }
        }
        return graph(rows);
    }

    static void verifySaved(Program source, String scope, String target, boolean service,
                            Map<String,Object> receipt) throws Exception {
        var g = existing(source, mapName(scope, target, service));
        if (!g.digest().equals(receipt.get("relation_sha256"))
                || !Integer.valueOf(service ? g.dependencies() : g.candidates()).equals(receipt.get("relation_count"))
                || !Integer.valueOf(g.dispatch()).equals(receipt.getOrDefault("dispatch_relation_count", 0))
                || !Integer.valueOf(service ? g.interfaces() : g.bindings()).equals(
                        receipt.getOrDefault(service ? "interface_candidate_count" : "native_import_binding_count", 0)))
            throw new IllegalStateException("Saved relation proof mismatch");
    }

    record Prepared(String name, Graph graph, Map<String,Object> receipt) {
        Map<String,Object> apply(Program source, boolean dryRun) throws Exception {
            boolean changed = persist(source, name, graph, dryRun);
            receipt.put("changed", changed);
            receipt.put("dry_run", dryRun);
            return receipt;
        }
    }

    record SourceEvidence(Scan scan, FirmwareDispatchEvidence.Inventory firmware,
                          List<Map<String,Object>> consumers) {}

    static SourceEvidence snapshot(Program source, String scope, String digest) throws Exception {
        return new SourceEvidence(scan(source), FirmwareDispatchEvidence.collect(source),
                digest == null ? List.of() : FirmwareServiceEvidence.linkRecords(source, scope, digest));
    }

    static Map<String, Object> link(Program source, Program target, String scope, boolean dryRun) throws Exception {
        return prepare(source, target, scope, null).apply(source, dryRun);
    }

    static Prepared prepare(Program source, Program target, String scope, SourceEvidence cached) throws Exception {
        if (source == target) throw new IllegalArgumentException("Distinct source and target programs required");
        var b = scan(target);
        if (!b.complete) throw new IllegalArgumentException("GUID inventory incomplete");
        var rows = new ArrayList<Map<String,Object>>();
        for (var o : b.observations.values()) rows.add(observation(target, o));
        return prepareGuid(source, scope, cached, identity(target), FirmwareDispatchEvidence.collect(target),
                rows, NativeImportBindings.collect(source,target));
    }

    static Prepared prepareGuid(Program source, String scope, SourceEvidence cached, Map<String,Object> targetId,
            FirmwareDispatchEvidence.Inventory targetFirmware, List<Map<String,Object>> rowsByAddress,
            List<NativeImportBindings.Binding> bindings) throws Exception {
        Map<String, Object> sourceId = identity(source);
        String targetPath = (String) targetId.get("path");
        if (sourceId.get("path").equals(targetPath)) throw new IllegalArgumentException("Distinct program paths required");
        String mapName = mapName(scope, targetPath);
        var sourceFirmware=cached == null ? FirmwareDispatchEvidence.collect(source) : cached.firmware();
        if (!sourceFirmware.container().equals(targetFirmware.container())) {
            Graph empty=graph(new TreeMap<>());
            return new Prepared(mapName, empty, JsonHelper.mapOf("success",true,
                "source_identity",sourceId,"target_identity",targetId,"scope_sha256",scope,
                "relation_count",0,"native_import_binding_count",0,"dispatch_relation_count",0,
                "relation_sha256",empty.digest(),"kind","candidate_guid_match","resolved_calls",0));
        }
        Scan a = cached == null ? scan(source) : cached.scan();
        if (!a.complete) {
            throw new IllegalArgumentException("GUID evidence inventory incomplete; no relation changes");
        }
        Map<String, List<Map<String,Object>>> byGuid = new TreeMap<>();
        for (var o : rowsByAddress) byGuid.computeIfAbsent((String)o.get("guid"), k -> new ArrayList<>()).add(o);
        Map<Address, List<Map<String,Object>>> relations = new TreeMap<>();
        int count = 0;
        for (Observation o : a.observations.values()) {
            var matches = byGuid.get(o.guid());
            if (matches == null) continue;
            List<Map<String, Object>> edges = new ArrayList<>();
            for (var match : matches) {
                if (++count > MAX_EDGES) throw new IllegalArgumentException("GUID relation edge bound exceeded");
                edges.add(JsonHelper.mapOf("kind", "candidate_guid_match",
                        "source", observation(source, o), "target", match));
            }
            relations.put(o.address(),edges);
        }
        for (var binding : bindings) {
            if (++count > MAX_EDGES) throw new IllegalArgumentException("Native relation edge bound exceeded");
            relations.computeIfAbsent(binding.source(), k -> new ArrayList<>()).add(binding.edge());
        }
        for(var edge:FirmwareDispatchEvidence.ordering(sourceFirmware,targetFirmware)) {
            if(++count>MAX_EDGES) throw new IllegalArgumentException("Dispatch ordering bound exceeded");
            relations.computeIfAbsent(source.getImageBase(),k->new ArrayList<>()).add(edge);
        }
        Map<Address,String> rows = new TreeMap<>();
        for (var entry : relations.entrySet()) {
            rows.put(entry.getKey(), JsonHelper.toJson(JsonHelper.mapOf(
                    "schema", "native_firmware_guid_relations_v1", "scope_sha256", scope,
                    "source_identity", sourceId, "target_identity", targetId, "relations", entry.getValue())));
        }
        Graph next = graph(rows);
        return new Prepared(mapName, next, JsonHelper.mapOf("success", true,
                "source_identity", sourceId, "target_identity", targetId, "scope_sha256", scope,
                "relation_count", next.candidates(), "native_import_binding_count", next.bindings(),
                "dispatch_relation_count",next.dispatch(),
                "relation_sha256", next.digest(),
                "kind", "candidate_guid_match", "resolved_calls", 0));
    }

    private static boolean persist(Program source, String name, Graph next, boolean dryRun) throws Exception {
        Graph old=existing(source,name);
        boolean changed=!old.rows().equals(next.rows());
        if (!dryRun && changed) {
            var mgr=source.getUsrPropertyManager();
            if (mgr.getPropertyMap(name)!=null) mgr.removePropertyMap(name);
            if (!next.rows().isEmpty()) {
                StringPropertyMap map=mgr.createStringPropertyMap(name);
                for (var entry:next.rows().entrySet()) map.add(entry.getKey(),entry.getValue());
            }
            if (!existing(source,name).rows().equals(next.rows()))
                throw new IllegalStateException("Native relation persistence not verified");
        }
        return changed;
    }

    static Map<String,Object> linkServices(Program source,Program target,String scope,
            String sourceDigest,String targetDigest,boolean dryRun) throws Exception {
        return prepareServices(source,target,scope,sourceDigest,targetDigest,null).apply(source,dryRun);
    }

    static Prepared prepareServices(Program source,Program target,String scope,
            String sourceDigest,String targetDigest,SourceEvidence cached) throws Exception {
        if (source==target || source.getDomainFile().getPathname().equals(target.getDomainFile().getPathname()))
            throw new IllegalArgumentException("Distinct program paths required");
        if (sourceDigest==null || targetDigest==null || !sourceDigest.matches("[0-9a-f]{64}")
                || !targetDigest.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Both fresh native evidence digests required");
        return prepareServiceRows(source, scope, sourceDigest, targetDigest, cached, identity(target),
                FirmwareDispatchEvidence.collect(target), FirmwareServiceEvidence.linkRecords(target,scope,targetDigest));
    }

    static Prepared prepareServiceRows(Program source, String scope, String sourceDigest, String targetDigest,
            SourceEvidence cached, Map<String,Object> targetId, FirmwareDispatchEvidence.Inventory targetFirmware,
            List<Map<String,Object>> producers) throws Exception {
        var sourceId=identity(source);
        String targetPath=(String)targetId.get("path");
        var consumers=cached == null ? FirmwareServiceEvidence.linkRecords(source,scope,sourceDigest) : cached.consumers();
        // ABI compatibility of an interface is not established by equal ISA
        // or a shared GUID. This is static dependency evidence, not a call edge.
        Map<String,List<Map<String,Object>>> byGuid=new TreeMap<>();
        for (var p:producers) {
            if ("producer".equals(p.get("role")))
                byGuid.computeIfAbsent(p.get("family")+":"+p.get("guid"), k->new ArrayList<>()).add(p);
        }
        Map<Address,List<Map<String,Object>>> matches=new TreeMap<>();
        int count=0;
        var sourceFirmware=cached == null ? FirmwareDispatchEvidence.collect(source) : cached.firmware();
        boolean sameVersion=sourceFirmware.container().isEmpty() && targetFirmware.container().isEmpty() ||
            !sourceFirmware.container().isEmpty() && sourceFirmware.container().equals(targetFirmware.container());
        for (var c:consumers) {
            if (!sameVersion || !"consumer".equals(c.get("role"))) continue;
            var candidates=byGuid.get(c.get("family")+":"+c.get("guid"));
            if (candidates==null) continue;
            if (!(c.get("call") instanceof Map<?,?> call)) throw new IllegalStateException("Invalid call observation");
            var space=source.getAddressFactory().getAddressSpace(String.valueOf(call.get("address_space")));
            if (space==null) throw new IllegalStateException("Missing call address space");
            Address at=space.getAddress(Long.parseUnsignedLong(String.valueOf(call.get("address")),16));
            if (source.getListing().getInstructionAt(at)==null) throw new IllegalStateException("Stale call observation");
            for (var p:candidates) {
                if (++count>MAX_EDGES) throw new IllegalArgumentException("Static dependency bound exceeded");
                matches.computeIfAbsent(at,k->new ArrayList<>()).add(JsonHelper.mapOf(
                    "kind","static_service_dependency","source",c,"target",p,
                    "source_evidence_sha256",sourceDigest,"target_evidence_sha256",targetDigest,
                    "runtime_success_verified",false,"abi_verified",false,"resolved_call",false));
                for(var edge:interfaceCandidates(c,p)) {
                    if(++count>MAX_EDGES) throw new IllegalArgumentException("Interface candidate bound exceeded");
                    var use=(Map<?,?>)edge.get("consumer_method");
                    var methodCall=(Map<?,?>)use.get("call");
                    var methodSpace=source.getAddressFactory().getAddressSpace(String.valueOf(methodCall.get("address_space")));
                    if(methodSpace==null) throw new IllegalStateException("Missing native method call space");
                    Address methodAt=methodSpace.getAddress(Long.parseUnsignedLong(String.valueOf(methodCall.get("address")),16));
                    var instruction=source.getListing().getInstructionAt(methodAt);
                    if(instruction==null || !instruction.getFlowType().isCall() || !instruction.getFlowType().isComputed())
                        throw new IllegalStateException("Stale native method call");
                    edge.put("source_evidence_sha256",sourceDigest);
                    edge.put("target_evidence_sha256",targetDigest);
                    matches.computeIfAbsent(methodAt,k->new ArrayList<>()).add(edge);
                }
            }
        }
        for(var edge:FirmwareDispatchEvidence.producers(sourceFirmware,targetFirmware,producers)) {
            if(++count>MAX_EDGES) throw new IllegalArgumentException("Dispatch relation bound exceeded");
            matches.computeIfAbsent(source.getImageBase(),k->new ArrayList<>()).add(edge);
        }
        Map<Address,String> rows=new TreeMap<>();
        for (var entry:matches.entrySet()) rows.put(entry.getKey(),JsonHelper.toJson(JsonHelper.mapOf(
            "schema","native_firmware_service_dependencies_v1","scope_sha256",scope,
            "source_identity",sourceId,"target_identity",targetId,"relations",entry.getValue())));
        Graph next=graph(rows);
        return new Prepared(mapName(scope,targetPath,true), next, JsonHelper.mapOf("success",true,"kind","static_service_dependency",
            "source_identity",sourceId,"target_identity",targetId,"scope_sha256",scope,
            "relation_count",next.dependencies(),"dispatch_relation_count",next.dispatch(),"interface_candidate_count",next.interfaces(),"relation_sha256",next.digest(),"resolved_calls",0));
    }

    static List<Map<String,Object>> interfaceCandidates(Map<String,Object> consumer,Map<String,Object> producer) {
        if(!(consumer.get("interface_uses") instanceof List<?> uses) ||
            !(producer.get("interface_publication") instanceof Map<?,?> publication) ||
            !(publication.get("methods") instanceof List<?> methods) || uses.size()>16 || methods.size()>16 ||
            !consumer.get("guid").equals(producer.get("guid")) || !consumer.get("family").equals(producer.get("family")))
            return List.of();
        var result=new ArrayList<Map<String,Object>>();
        for(Object use:uses) {
            if(!(use instanceof Map<?,?> u) || !"conditional_located_interface_method".equals(u.get("kind")) ||
                !publication.get("type").equals(u.get("type")) || !publication.get("size").equals(u.get("size"))) continue;
            for(Object method:methods) {
                if(!(method instanceof Map<?,?> m) || !u.get("slot_offset").equals(m.get("slot_offset")) ||
                    !u.get("abi").equals(m.get("abi")) || !u.get("method").equals(m.get("method"))) continue;
                result.add(JsonHelper.mapOf("kind","static_interface_method_candidate",
                    "consumer_method",u,"producer_method",m,"consumer_lookup",consumer.get("call"),
                    "producer_publication",producer.get("call"),"producer_interface",publication.get("interface"),
                    "producer_publication_kind",publication.get("kind"),"guid",consumer.get("guid"),
                    "native_signature_compatible",true,"unique_runtime_target_verified",false,
                    "runtime_success_verified",false,"resolved_call",false));
            }
        }
        return result;
    }

    static Map<String,Object> readServices(Program source,String targetPath,String scope) throws Exception {
        Graph graph=existing(source,mapName(scope,targetPath,true));
        List<Map<String,Object>> records=new ArrayList<>();
        for (String row:graph.rows().values()) records.add(JsonHelper.parseJson(row));
        return JsonHelper.mapOf("success",true,"source_identity",identity(source),"target_path",targetPath,
            "scope_sha256",scope,"kind","static_service_dependency","relation_count",graph.dependencies(),
            "dispatch_relation_count",graph.dispatch(),"interface_candidate_count",graph.interfaces(),"relation_sha256",graph.digest(),"records",records,"source_currently_verified",false,"target_currently_verified",false,"resolved_calls",0);
    }

    static Map<String, Object> read(Program source, String targetPath, String scope) throws Exception {
        Graph graph = existing(source, mapName(scope, targetPath));
        List<Map<String, Object>> records = new ArrayList<>();
        for (String row : graph.rows().values()) records.add(JsonHelper.parseJson(row));
        return JsonHelper.mapOf("success", true, "source_identity", identity(source),
                "target_path", targetPath, "scope_sha256", scope, "relation_count", graph.candidates(), "native_import_binding_count", graph.bindings(),
                "dispatch_relation_count",graph.dispatch(),"relation_sha256", graph.digest(), "kind", "candidate_guid_match", "records", records,
                "source_currently_verified",false,
                "target_currently_verified", false);
    }

    static Map<String,Object> validate(Program source,Program target,String scope,boolean services) throws Exception {
        String path=target.getDomainFile().getPathname();
        var saved=existing(source,mapName(scope,path,services));
        Map<String,Object> fresh;
        if(services) {
            var a=FirmwareServiceEvidence.analyze(source,scope,true);
            var b=FirmwareServiceEvidence.analyze(target,scope,true);
            if(a.get("complete")!=Boolean.TRUE || b.get("complete")!=Boolean.TRUE)
                return JsonHelper.mapOf("success",true,"current",false,"state","unverified","resolved_calls",0);
            String ah=(String)a.get("evidence_sha256"),bh=(String)b.get("evidence_sha256");
            if(!FirmwareServiceEvidence.read(source,scope,null).digest().equals(ah) ||
               !FirmwareServiceEvidence.read(target,scope,null).digest().equals(bh))
                return JsonHelper.mapOf("success",true,"current",false,"state","stale_service_observations","resolved_calls",0);
            fresh=linkServices(source,target,scope,ah,bh,true);
        } else fresh=link(source,target,scope,true);
        boolean current=saved.digest().equals(fresh.get("relation_sha256"));
        return JsonHelper.mapOf("success",true,"current",current,"state",current?"current":"stale",
            "source_identity",identity(source),"target_identity",identity(target),"scope_sha256",scope,
            "saved_sha256",saved.digest(),"current_sha256",fresh.get("relation_sha256"),"resolved_calls",0);
    }

    /**
     * Remove one saved observation, not its underlying native evidence.
     * The pair digest and row/index select exactly the reviewed record.
     * A later automatic recomputation may rediscover it.
     */
    static Map<String,Object> removeRelation(Program source,String targetPath,String scope,
            boolean services,String expectedDigest,int rowIndex,int index) throws Exception {
        String name=mapName(scope,targetPath,services);
        Graph previous=existing(source,name);
        if (!previous.digest().equals(expectedDigest))
            throw new IllegalArgumentException("Saved relation digest changed; read the pair again");
        if(rowIndex<0 || rowIndex>=previous.rows().size())
            throw new IllegalArgumentException("Saved relation row index out of range");
        var entry=new ArrayList<>(previous.rows().entrySet()).get(rowIndex);
        Address address=entry.getKey();
        String row=entry.getValue();
        var record=JsonHelper.parseJson(row);
        if(!(record.get("relations") instanceof List<?> edges) || index<0 || index>=edges.size())
            throw new IllegalArgumentException("Saved relation index out of range");
        if (!identity(source).equals(record.get("source_identity")))
            throw new IllegalArgumentException("Saved source identity changed");
        var remaining=new ArrayList<>(edges);
        Object removed=remaining.remove(index);
        var rows=new TreeMap<>(previous.rows());
        if(remaining.isEmpty())rows.remove(address);
        else {
            record.put("relations",remaining);
            rows.put(address,JsonHelper.toJson(record));
        }
        Graph next=graph(rows);
        persist(source,name,next,false);
        return JsonHelper.mapOf("success",true,"removed",removed,"relation_sha256",next.digest(),
            "previous_sha256",previous.digest(),"automatic_recomputation_may_restore",true,
            "current_native_state_verified",false);
    }

    private FirmwareGuidRelations() {}
}
