package com.xebyte.core;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;

import static com.xebyte.core.JsonHelper.mapOf;

/** One transient plan per headless owner. Only Ghidra property maps are durable.
 * No open handles, GUI objects or transactions survive a request. */
final class FirmwareRelationRun {
    private static final int MAX_PROGRAMS = 512;
    private static final int WIDTH = FirmwareRelationBatch.MAX_TARGETS;
    private static final ScheduledExecutorService EXPIRY = Executors.newSingleThreadScheduledExecutor(
            Thread.ofPlatform().daemon().name("relation-plan-expiry").factory());
    private Plan active;

    synchronized Map<String,Object> request(ProjectData project, ThreadingStrategy strategy, String scope,
                                          String payload) throws Exception {
        if (!strategy.isHeadless() || scope == null || !scope.matches("[0-9a-f]{64}")
                || payload == null || payload.length() > 8 * 1024 * 1024)
            throw new IllegalArgumentException("Expected a bounded headless firmware scope");
        var args = JsonHelper.parseJson(payload);
        if (args.get("cursor") instanceof String cursor) {
            var plan = active;
            if (plan == null || !cursor.equals(plan.cursor) || !scope.equals(plan.scope)
                    || plan.project.get() != project)
                throw new IllegalStateException("Expired, replayed or foreign relation cursor");
            active = null; // Never replay a mutation with an uncertain outcome.
            if (Boolean.TRUE.equals(args.get("cancel"))) return mapOf("success", true, "scope_sha256", scope);
            return publish(plan, plan.step(project, strategy));
        }
        active = null;
        var plan = new Plan(project, scope, args);
        return publish(plan, plan.describe());
    }

    private Map<String,Object> publish(Plan plan, Map<String,Object> result) {
        if (plan.complete && plan.next < plan.modules.size()) {
            active = plan;
            String cursor = UUID.randomUUID().toString();
            plan.cursor = cursor;
            result.put("cursor", cursor);
            EXPIRY.schedule(() -> expire(cursor), 15, TimeUnit.MINUTES);
        }
        return result;
    }

    private synchronized void expire(String cursor) {
        if (active != null && cursor.equals(active.cursor)) active = null;
    }

    private record Evidence(Map<String,Object> identity, FirmwareDispatchEvidence.Inventory firmware,
                            List<Map<String,Object>> rows, List<Map<String,Object>> services) {}
    private record Receipt(int index, Map<String,Object> guid, Map<String,Object> service) {}
    private record FileGuid(String container, String guid) {}
    @FunctionalInterface private interface Read<T> { T run(Program p) throws Exception; }
    @FunctionalInterface private interface Work<T> { T run(int index) throws Exception; }

    private static <T> List<T> parallel(List<Integer> group, Work<T> work) {
        var pending = new ArrayList<CompletableFuture<T>>();
        try {
            for (int index : group) {
                pending.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        return work.run(index);
                    } catch (Exception e) {
                        throw new CompletionException(e);
                    }
                }, FirmwareRelationBatch.LINK_POOL));
            }
        } finally {
            CompletableFuture.allOf(pending.toArray(CompletableFuture[]::new)).join();
        }
        return pending.stream().map(CompletableFuture::join).toList();
    }

    private static final class Module {
        final String path, digest;
        final BitSet targets = new BitSet();
        final Set<String> bound = new HashSet<>();
        Map<String,Object> identity;
        long saved;
        Evidence cached;

        Module(String path, String digest) {
            FirmwareGuidRelations.validatePath(path);
            this.path = path;
            this.digest = digest;
            if (digest != null && !digest.matches("[0-9a-f]{64}"))
                throw new IllegalArgumentException("Invalid service digest");
        }

        DomainFile file(ProjectData project) {
            var file = project.getFile(path);
            if (file == null || file.isOpen() || !path.equals(file.getPathname()) ||
                    (identity != null && (!file.getFileID().equals(identity.get("domain_file_id"))
                            || saved != file.getLastModifiedTime())))
                throw new IllegalStateException("Expected unchanged closed program " + path);
            return file;
        }

        <T> T open(ProjectData project, Read<T> read) throws Exception {
            var file = file(project);
            var consumer = new Object();
            var object = file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
            try {
                if (!(object instanceof Program p) || p.isChanged()
                        || AutoAnalysisManager.getAnalysisManager(p).isAnalyzing()
                        || (identity != null && !identity.equals(FirmwareGuidRelations.identity(p))))
                    throw new IllegalStateException("Unexpected or busy program " + path);
                return read.run(p);
            } finally {
                if (object != null) object.release(consumer);
            }
        }

        Evidence evidence(Program p, String scope, Map<String,Object> inventory) throws Exception {
            @SuppressWarnings("unchecked")
            var rows = (List<Map<String,Object>>)inventory.get("observations");
            if (!Boolean.TRUE.equals(inventory.get("complete")))
                throw new IllegalStateException("Incomplete target inventory");
            return new Evidence(identity, FirmwareDispatchEvidence.collect(p), rows,
                    digest == null ? List.of() : FirmwareServiceEvidence.linkRecords(p, scope, digest));
        }
    }

    private static final class Plan {
        final WeakReference<ProjectData> project;
        final String scope;
        final boolean services;
        final List<Module> modules = new ArrayList<>();
        final Map<String,Integer> indices = new HashMap<>();
        boolean complete = true, dispatchComplete = true;
        int next, pairCount, observations, cached;
        String cursor;

        Plan(ProjectData project, String scope, Map<String,Object> args) throws Exception {
            this.project = new WeakReference<>(project);
            this.scope = scope;
            if (!(args.get("programs") instanceof List<?> programs) || programs.isEmpty()
                    || programs.size() > MAX_PROGRAMS || !(args.get("services") instanceof Boolean enabled)
                    || !(args.get("refresh") instanceof List<?> refresh) || refresh.size() > programs.size())
                throw new IllegalArgumentException("Invalid relation scope");
            services = enabled;
            for (var item : programs) {
                if (!(item instanceof Map<?,?> row) || !(row.get("path") instanceof String path)
                        || indices.putIfAbsent(path, modules.size()) != null
                        || (!enabled && row.get("service_sha256") != null))
                    throw new IllegalArgumentException("Invalid or duplicate program");
                modules.add(new Module(path, (String)row.get("service_sha256")));
            }
            var changed = new BitSet();
            for (var path : refresh) changed.set(Objects.requireNonNull(indices.get(path), "Unscoped refresh"));
            var index = new Index();
            // The cache is optional. Overflow targets are read on demand under the same identity checks.
            long budget = Runtime.getRuntime().maxMemory() / 64;
            for (int start = 0; start < modules.size(); start += WIDTH) {
                var group = java.util.stream.IntStream.range(start, Math.min(start + WIDTH, modules.size())).boxed().toList();
                var results = parallel(group, i -> modules.get(i).open(project, p -> {
                    var m = modules.get(i);
                    m.saved = p.getDomainFile().getLastModifiedTime();
                    m.identity = FirmwareGuidRelations.identity(p);
                    var inventory = FirmwareGuidRelations.collect(p, scope);
                    if (Boolean.TRUE.equals(inventory.get("complete"))) m.cached = m.evidence(p, scope, inventory);
                    return inventory;
                }));
                for (int j = 0; j < results.size(); j++) {
                    int i = start + j;
                    var m = modules.get(i);
                    if (m.cached == null) { complete = false; continue; }
                    index.add(i, m, results.get(j));
                    long weight = JsonHelper.toJson(results.get(j)).length()
                            + JsonHelper.toJson(m.cached.services).length()
                            + JsonHelper.toJson(m.cached.firmware.expressions()).length();
                    if (weight <= budget) { budget -= weight; cached++; }
                    else m.cached = null;
                }
            }
            if (complete) index.finish(changed);
            skipEmpty();
        }

        private final class Index {
            final Map<String,BitSet> byGuid = new HashMap<>();
            final FirmwareServiceIndex serviceIndex = new FirmwareServiceIndex();
            final Map<FileGuid,BitSet> byFile = new HashMap<>();
            final Map<Integer,FirmwareDispatchEvidence.Inventory> dispatch = new HashMap<>();

            void add(int i, Module m, Map<String,Object> inventory) {
                for (var row : m.cached.rows)
                    byGuid.computeIfAbsent((String)row.get("guid"), k -> new BitSet()).set(i);
                var fw = m.cached.firmware;
                dispatchComplete &= fw.complete();
                if (services) observations += serviceIndex.add(i, fw.container(), m.cached.services);
                observations += m.cached.rows.size() + fw.orderGuids().size() + fw.pushGuids().size();
                if (!fw.container().isEmpty()) {
                    byFile.computeIfAbsent(new FileGuid(fw.container(), fw.fileGuid()), k -> new BitSet()).set(i);
                    dispatch.put(i, fw);
                }
                for (String key : List.of("previous_targets","previous_service_targets","bound_targets")) {
                    if (!services && key.equals("previous_service_targets")) continue;
                    for (var path : (List<?>)inventory.get(key)) {
                        Integer target = indices.get(path);
                        if (key.equals("bound_targets")) {
                            if (target == null || target == i) continue;
                            m.bound.add((String)path);
                        } else if (target == null || target == i) {
                            throw new IllegalStateException("Unscoped prior relation");
                        }
                        m.targets.set(target);
                    }
                }
            }

            void finish(BitSet changed) {
                for (var group : byGuid.values())
                    group.stream().forEach(i -> modules.get(i).targets.or(group));
                if (services) serviceIndex.link(i -> modules.get(i).targets);
                dispatch.forEach((i, fw) -> {
                    var targets = modules.get(i).targets;
                    for (var guid : fw.orderGuids()) {
                        var group = byFile.get(new FileGuid(fw.container(), guid));
                        if (group == null) dispatchComplete = false;
                        else targets.or(group);
                    }
                    if (services) serviceIndex.dispatch(fw, targets);
                    if (services) for (var guid : fw.pushGuids()) {
                        var group = byGuid.get(guid);
                        if (group != null) targets.or(group);
                    }
                });
                for (int i = 0; i < modules.size(); i++) {
                    var targets = modules.get(i).targets;
                    targets.clear(i);
                    if (!changed.isEmpty() && !changed.get(i)) targets.and(changed);
                    pairCount += targets.cardinality();
                }
            }
        }

        private void skipEmpty() {
            while (next < modules.size() && modules.get(next).targets.isEmpty()) next++;
        }

        Map<String,Object> describe() {
            return mapOf("success",true,"scope_sha256",scope,"complete",complete,"dispatch_complete",dispatchComplete,
                    "programs",modules.size(),"pairs",pairCount,"observations",observations,"cached",cached);
        }

        private record Prepared(FirmwareGuidRelations.Prepared guid, FirmwareGuidRelations.Prepared service) {}

        private Prepared prepare(ProjectData project, Program p, Module source, int index,
                                 FirmwareGuidRelations.SourceEvidence snapshot) throws Exception {
            Module target = modules.get(index);
            target.file(project);
            boolean bound = source.bound.contains(target.path);
            if (target.cached != null && !bound)
                return compare(p, source, target, snapshot, target.cached, List.of());
            return target.open(project, t -> compare(p, source, target, snapshot, target.cached != null ?
                    target.cached : target.evidence(t, scope, FirmwareGuidRelations.collect(t, scope)),
                    bound ? NativeImportBindings.collect(p, t) : List.of()));
        }

        private Prepared compare(Program p, Module source, Module target, FirmwareGuidRelations.SourceEvidence snapshot,
                                 Evidence e, List<NativeImportBindings.Binding> bindings) throws Exception {
            var guid = FirmwareGuidRelations.prepareGuid(p, scope, snapshot, e.identity, e.firmware, e.rows, bindings);
            var service = source.digest == null || target.digest == null ? null :
                    FirmwareGuidRelations.prepareServiceRows(p, scope, source.digest, target.digest,
                            snapshot, e.identity, e.firmware, e.services);
            return new Prepared(guid, service);
        }

        private List<Receipt> write(ProjectData project, ThreadingStrategy strategy, Module m, Program p) throws Exception {
            var snapshot = FirmwareGuidRelations.snapshot(p, scope, m.digest);
            var ids = m.targets.stream().boxed().toList();
            var written = new ArrayList<Receipt>();
            for (int start = 0; start < ids.size(); start += WIDTH) {
                var group = ids.subList(start, Math.min(start + WIDTH, ids.size()));
                long version = p.getModificationNumber();
                var prepared = parallel(group, i -> prepare(project, p, m, i, snapshot));
                strategy.executeWrite(p, "Persist verified firmware relations", () -> {
                    if (p.getModificationNumber() != version || AutoAnalysisManager.getAnalysisManager(p).isAnalyzing())
                        throw new IllegalStateException("Source changed during comparison");
                    for (int j = 0; j < group.size(); j++) {
                        var pair = prepared.get(j);
                        written.add(new Receipt(group.get(j), pair.guid.apply(p, false),
                                pair.service == null ? null : pair.service.apply(p, false)));
                    }
                    return null;
                });
            }
            if (p.isChanged()) p.save("Firmware relations", TaskMonitor.DUMMY);
            if (p.isChanged()) throw new IllegalStateException("Source save incomplete");
            m.saved = p.getDomainFile().getLastModifiedTime();
            return written;
        }

        private int count(Map<String,Object> row, String name) {
            return ((Number)row.get(name)).intValue();
        }

        private Map<String,Object> verify(Program p, int source, List<Receipt> written) throws Exception {
            var hash = MessageDigest.getInstance("SHA-256");
            var edges = new ArrayList<List<Integer>>();
            int guid = 0, dispatch = 0, interfaces = 0;
            for (var pair : written) {
                String path = modules.get(pair.index).path;
                FirmwareGuidRelations.verifySaved(p, scope, path, false, pair.guid);
                guid += count(pair.guid,"relation_count");
                dispatch += count(pair.guid, "dispatch_relation_count");
                int service = -1;
                if (pair.service != null) {
                    FirmwareGuidRelations.verifySaved(p, scope, path, true, pair.service);
                    dispatch += count(pair.service,"dispatch_relation_count");
                    interfaces += count(pair.service,"interface_candidate_count");
                    service = count(pair.service,"relation_count");
                }
                var proof = List.of(scope, modules.get(source).identity, modules.get(pair.index).identity,
                        pair.guid.get("relation_sha256"), pair.service == null ? "" : pair.service.get("relation_sha256"));
                hash.update(JsonHelper.toJson(proof).getBytes(StandardCharsets.UTF_8));
                edges.add(List.of(pair.index, count(pair.guid,"native_import_binding_count"), service));
            }
            return mapOf("success",true,"scope_sha256",scope,"source",source,"verified",true,
                    "workers",Math.min(written.size(), FirmwareRelationBatch.WIDTH),
                    "batches",Math.ceilDiv(written.size(), WIDTH),"edges",edges,
                    "relation_count",guid,"dispatch_relation_count",dispatch,"interface_candidate_count",interfaces,
                    "relation_sha256",HexFormat.of().formatHex(hash.digest()),"resolved_calls",0);
        }

        Map<String,Object> step(ProjectData project, ThreadingStrategy strategy) throws Exception {
            int source = next++;
            Module m = modules.get(source);
            var written = m.open(project, p -> write(project, strategy, m, p));
            var receipt = m.open(project, p -> verify(p, source, written));
            skipEmpty();
            return receipt;
        }
    }
}
