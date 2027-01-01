package com.xebyte.core;

import com.google.gson.*;
import ghidra.framework.model.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import java.lang.ref.WeakReference;
import java.util.*;

/** A bounded, disposable projection. Never retain a DomainObject or register a program. */
public final class ProjectFunctionSnapshot {
    private static final String MARKER = "BRIAREUS_EVIDENCE_V1:";
    record Stamp(String id, long modified, int version, long length) {}
    private SnapshotPageCache cache;
    private WeakReference<Project> owner = new WeakReference<>(null);
    // Keep only file identities and the first unprocessed address. An Address
    // object could keep an overlay address space and its Program alive.
    record Partial(Stamp stamp, long revision, int active, int processed, int part,
                           boolean external, String space, long offset) {}
    private record Plan(long started, String selector, SortedMap<String,String> members, Partial partial,
                        SnapshotPageCache cache, long scan) {
        Plan from(String path, Partial next) {
            return new Plan(started, selector, members.tailMap(path), next, cache, scan);
        }
    }
    private record Cursor(Plan plan, long idleSince) {}
    private final Map<String,Cursor> pages = new HashMap<>();
    private int resuming;

    private void expireIdle() {
        long now = System.nanoTime();
        pages.values().removeIf(cursor -> now - cursor.idleSince > 300_000_000_000L);
    }

    private synchronized SnapshotPageCache select(Project project) {
        if (owner.get() != project) {
            cache = new SnapshotPageCache(32_000_000);
            pages.clear();
            resuming = 0;
            owner = new WeakReference<>(project);
        }
        return cache;
    }

    private synchronized Plan resume(Project project, String token, String selector) {
        expireIdle();
        Cursor cursor = pages.get(token);
        if (owner.get() != project || cursor == null || !cursor.plan.selector.equals(selector))
            throw new IllegalStateException("Snapshot expired or project changed");
        pages.remove(token);
        resuming++;
        return cursor.plan;
    }

    private synchronized String continuation(Project project, Plan plan, boolean resumed) {
        if (owner.get() != project) throw new IllegalStateException("Project changed");
        expireIdle();
        if (!resumed && pages.size() + resuming >= 16)
            throw new IllegalStateException("Too many active snapshots; retry later");
        String token = UUID.randomUUID().toString();
        pages.put(token, new Cursor(plan, System.nanoTime()));
        return token;
    }

    private static void collect(DomainFolder root, TreeMap<String,DomainFile> files) {
        Deque<DomainFolder> pending = new ArrayDeque<>();
        pending.push(root);
        while (!pending.isEmpty()) {
            DomainFolder folder = pending.pop();
            for (DomainFile file : folder.getFiles()) {
                if ("Program".equals(file.getContentType())) files.put(file.getPathname(), file);
            }
            for (DomainFolder sub : folder.getFolders()) pending.push(sub);
        }
    }

    static boolean under(String path, String prefix) {
        return prefix.equals("/") || path.equals(prefix) || path.startsWith(prefix + "/");
    }

    Response page(ProgramProvider provider, String tree, String body) {
        Project project = provider.getProject();
        if (project == null) return Response.err("No project open");
        if (!SecurityConfig.getInstance().isPathInProjectScope(tree))
            return Response.err("Project folder outside configured scope");
        SnapshotPageCache selected = select(project);
        try {
            JsonObject request = JsonParser.parseString(body).getAsJsonObject();
            String after = request.remove("after").getAsString();
            String selector = tree + "\n" + request;
            List<String> skip = new ArrayList<>();
            for (var item : request.getAsJsonArray("exclude")) skip.add(item.getAsString());
            Map<String,Program> open = new HashMap<>();
            for (Program p : provider.getAllOpenPrograms()) {
                var file = p.getDomainFile();
                if (p.isClosed() || file == null || !project.getProjectLocator().equals(file.getProjectLocator()))
                    continue;
                Program previous = open.put(file.getPathname(), p);
                if (previous != null && previous != p)
                    throw new IllegalStateException("Ambiguous open program: " + file.getPathname());
            }
            boolean resumed = !after.isEmpty();
            Plan plan = resumed ? resume(project, after, selector) : plan(project, tree, request, selector, selected);
            try {
                return rows(project, plan, open, skip, resumed);
            } finally {
                synchronized (this) {
                    if (resumed && owner.get() == project) resuming--;
                }
            }
        } catch (IllegalStateException ex) {
            return Response.err(ex.getMessage());
        } catch (Exception ex) {
            return Response.err("Cannot read requested project scope: " + ex.getClass().getSimpleName());
        }
    }

    // Only the authenticated headless transport owns this instance. One enumeration
    // pins membership for both readers. No cursor retains a native handle.
    public Response closed(Project project, JsonObject request) {
        final String selector = "closed-v1";
        if (!SecurityConfig.getInstance().isPathInProjectScope("/"))
            return Response.err("Project folder outside configured scope");
        SnapshotPageCache selected = select(project);
        String after = request.get("after").getAsString();
        if (after.isEmpty()) {
            JsonArray paths = request.getAsJsonArray("paths");
            if (paths.size() > 4096) return Response.err("Too many paths");
            for (var item : paths) {
                String path = item.getAsString();
                if (!path.startsWith("/") || path.length() > 512 || path.contains("\\")
                        || Arrays.stream(path.substring(1).split("/", -1))
                            .anyMatch(s -> s.isBlank() || s.equals(".") || s.equals(".."))
                        || !SecurityConfig.getInstance().isPathInProjectScope(path))
                    return Response.err("Invalid path");
            }
            return partition(project, plan(project, "/", request, selector, selected));
        }
        Plan scan = resume(project, after, selector);
        try {
            // No active handle is supplied. Open programs are reported as busy and
            // inspected later under their normal session lease by the Hand.
            return rows(project, scan, Map.of(), List.of(), true);
        } finally {
            synchronized (this) {
                if (owner.get() == project) resuming--;
            }
        }
    }

    private synchronized Response partition(Project project, Plan scan) {
        expireIdle();
        int lanes = Math.min(2, Math.max(1, scan.members.size()));
        if (pages.size() + resuming + lanes > 16)
            return Response.err("Too many active snapshots");
        var parts = List.of(new TreeMap<String,String>(), new TreeMap<String,String>());
        int i = 0;
        for (var item : scan.members.entrySet())
            parts.get(i++ % lanes).put(item.getKey(), item.getValue());
        List<String> tokens = new ArrayList<>();
        for (int lane = 0; lane < lanes; lane++) {
            var part = new Plan(scan.started, scan.selector, parts.get(lane), null, scan.cache, scan.scan);
            tokens.add(continuation(project, part, false));
        }
        return Response.ok(Map.of("cursors", tokens, "total", scan.members.size(),
                "started_ms", scan.started));
    }

    private Plan plan(Project project, String tree, JsonObject request, String selector, SnapshotPageCache selected) {
            ProjectData data = project.getProjectData();
            TreeMap<String,DomainFile> files = new TreeMap<>();
            JsonArray paths = request.getAsJsonArray("paths");
            if (paths.isEmpty()) {
                DomainFolder folder = data.getFolder(tree);
                if (folder == null) throw new IllegalArgumentException("Project folder not found");
                collect(folder, files);
            } else {
                for (JsonElement element : paths) {
                    String path = element.getAsString();
                    if (under(path, tree)) files.put(path, data.getFile(path));
                }
            }
            TreeMap<String,String> ids = new TreeMap<>();
            files.forEach((path,file) -> ids.put(path, file == null ? null : file.getFileID()));
            return new Plan(System.currentTimeMillis(), selector, ids, null, selected, selected.begin());
    }

    private Response rows(Project project, Plan plan,
                          Map<String,Program> open, List<String> skip, boolean resumed) {
        List<Map<String,Object>> rows = new ArrayList<>();
        long start = System.nanoTime();
        int weight = 0;
        String cursor = "";
        for (var item : plan.members.entrySet()) {
            if (!rows.isEmpty() && (rows.size() >= 64 || weight > 2_000_000 ||
                    System.nanoTime() - start > 750_000_000L)) {
                cursor = continuation(project, plan.from(item.getKey(), null), resumed);
                break;
            }
            String path = item.getKey();
            Partial prior = rows.isEmpty() ? plan.partial : null;
            int part = prior == null ? 0 : prior.part;
            var row = JsonHelper.mapOf("path", path, "part", part, "final", true);
            rows.add(row);
            Partial next = null;
            try {
                if (skip.stream().anyMatch(prefix -> under(path, prefix))) {
                    row.put("excluded", true);
                } else {
                    var file = project.getProjectData().getFile(path);
                    if (item.getValue()==null || file==null || !item.getValue().equals(file.getFileID()))
                        row.put("unavailable","missing_or_replaced");
                    else next = inspect(project, file, open.get(path), row, prior, plan);
                }
                weight += JsonHelper.toJson(row).length();
            } catch (Exception failure) {
                row.clear();
                row.put("path", path);
                row.put("part", part);
                row.put("final", true);
                row.put("unavailable", failure instanceof ConcurrentModificationException
                        ? (plan.selector.equals("closed-v1") ? "busy" : "changed_during_scan")
                        : failure.getClass().getSimpleName());
                next = null;
            }
            if (next != null) {
                row.put("final", false);
                cursor = continuation(project, plan.from(path, next), resumed);
                break;
            }
        }
        return Response.ok(JsonHelper.mapOf("modules", rows, "next", cursor, "started_ms",plan.started,
                "observed_ms", System.currentTimeMillis()));
    }

    private Stamp stamp(DomainFile file) throws Exception {
        return new Stamp(file.getFileID(), file.getLastModifiedTime(), file.getVersion(), file.length());
    }

    private Partial inspect(Project project, DomainFile file, Program active, Map<String,Object> row,
                            Partial prior, Plan plan)
            throws Exception {
        if (file == null || file.isLink() || !"Program".equals(file.getContentType())) {
            row.put("unavailable", "missing_or_not_program");
            return null;
        }
        String path = file.getPathname();
        Stamp before = stamp(file);
        if (prior != null && (!prior.stamp.equals(before) || prior.active != System.identityHashCode(active)))
            throw new ConcurrentModificationException();
        row.put("file_id", before.id);
        row.put("version", before.version);
        row.put("modified_ms", before.modified);
        if (active != null) {
            if (!Objects.equals(before.id, active.getDomainFile().getFileID()))
                throw new ConcurrentModificationException();
            plan.cache.invalidate(path);
            row.put("source", "active");
            return scan(project, active, before, prior, row, System.identityHashCode(active));
        }
        if (file.isOpen()) {
            row.put("unavailable", "busy");
            return null;
        }
        var hit = plan.cache.get(plan.scan, path, before, prior);
        if (hit != null) {
            if (file.isOpen() || !before.equals(stamp(file))) throw new ConcurrentModificationException();
            row.put("source", "cache");
            hit.value().entrySet().forEach(entry -> row.put(entry.getKey(), entry.getValue()));
            return hit.next();
        }
        Object consumer = new Object();
        DomainObject obj = file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
        try {
            Map<String,Object> value = new LinkedHashMap<>();
            Partial next = scan(project, (Program)obj, before, prior, value, 0);
            if (file.isOpen() || !before.equals(stamp(file))) throw new ConcurrentModificationException();
            row.put("source", "read_only");
            row.putAll(value);
            plan.cache.put(plan.scan, path, before, prior, next, value);
            return next;
        } finally {
            if (obj != null) obj.release(consumer);
        }
    }

    private static Partial scan(Project project, Program p, Stamp stamp, Partial prior,
                                Map<String,Object> result, int active) {
        long version = p.getModificationNumber();
        if (prior != null && prior.revision != version)
            throw new ConcurrentModificationException();
        var counts = new Counts();
        var manager = p.getFunctionManager();
        int total = manager.getFunctionCount();
        int processed = prior == null ? 0 : prior.processed;
        boolean external = prior != null && prior.external;
        FunctionIterator functions;
        if (prior == null) {
            functions = manager.getFunctions(true);
        } else if (external) {
            AddressSpace space = AddressSpace.EXTERNAL_SPACE;
            functions = manager.getFunctions(new AddressSet(space.getAddress(prior.offset), space.getMaxAddress()), true);
        } else {
            var space = p.getAddressFactory().getAddressSpace(prior.space);
            functions = manager.getFunctions(space.getAddress(prior.offset), true);
        }
        Partial next = null;
        while (processed + counts.functions < total) {
            if (!functions.hasNext() && !external) {
                external = true;
                functions = manager.getExternalFunctions();
            }
            if (!functions.hasNext()) throw new ConcurrentModificationException();
            Function function = functions.next();
            if (counts.full()) {
                Address address = function.getEntryPoint();
                next = new Partial(stamp, version, active, processed + counts.functions,
                        prior == null ? 1 : prior.part + 1, external,
                        address.getAddressSpace().getName(), address.getOffset());
                break;
            }
            counts.accept(project, p, function);
        }
        if (version != p.getModificationNumber() || total != manager.getFunctionCount())
            throw new ConcurrentModificationException();
        result.putAll(counts.result(version));
        result.put("sha256", p.getExecutableSHA256());
        return next;
    }

    private static final class Counts {
        final long started = System.nanoTime();
        int functions, unnamed, entries, forwarders, eligible, named, invalid;
        boolean trace;
        int chars;
        final List<Map<String,Object>> evidence = new ArrayList<>();

        boolean full() {
            return functions > 0 && (chars >= 1_000_000 || evidence.size() >= 4096 ||
                    System.nanoTime() - started > 750_000_000L);
        }

        void accept(Project project, Program program, Function function) {
            functions++;
            String name = function.getName();
            boolean forward = function.isThunk() || function.isExternal();
            boolean entry = program.getSymbolTable().isExternalEntryPoint(function.getEntryPoint())
                    || name.equalsIgnoreCase("entry");
            boolean auto = name.isBlank() || name.startsWith("FUN_")
                    || function.getSymbol().getSource() == SourceType.DEFAULT;
            if (auto) unnamed++;
            if (entry) entries++;
            if (forward) forwarders++;
            if (!entry && !forward) {
                eligible++;
                if (!auto) named++;
            }
            String comment = function.getComment();
            if (comment == null || !comment.startsWith(MARKER)) {
                if (name.endsWith("__GUESS") || name.endsWith("__LIKELY") || name.endsWith("__TRACED")) invalid++;
                return;
            }
            if (comment.length() > 24576 + MARKER.length()) { invalid++; return; }
            chars += comment.length();
            var item = JsonHelper.mapOf("function_name", name, "plate_comment", comment,
                    "source_address", function.getEntryPoint().toString(), "eligible", !entry && !forward);
            if (name.endsWith("__TRACED")) {
                trace = true;
                String ref = storedReference(comment);
                if (ref != null) item.put("trace_proof", FunctionTraceEvidence.check(project, program, function, ref));
            }
            evidence.add(item);
        }

        private String storedReference(String comment) {
            try {
                byte[] raw = HexFormat.of().parseHex(comment.substring(MARKER.length()));
                var markup = JsonParser.parseString(new String(raw, java.nio.charset.StandardCharsets.UTF_8));
                return markup.getAsJsonObject().getAsJsonObject("evidence").get("reference").getAsString();
            } catch (RuntimeException ignored) {
                return null;
            }
        }

        Map<String,Object> result(long revision) {
            var value = JsonHelper.mapOf("functions", functions, "unnamed", unnamed, "entry", entries,
                    "forwarders", forwarders, "eligible", eligible, "semantic_named", named,
                    "invalid_evidence", invalid, "evidence", evidence, "modification", revision);
            if (trace) value.put("trace_dependency", true);
            return value;
        }
    }
}
