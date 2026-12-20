package com.xebyte.core;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/** One project owner. Workers only inspect distinct saved targets. No writes
 * start until every read has joined and every requested identity has matched. */
final class FirmwareRelationBatch {
    private static final int MAX_TARGETS = 32;
    private static final int WIDTH = width(System.getenv("GHIDRA_MCP_LINK_THREADS"),
            Runtime.getRuntime().availableProcessors(), MAX_TARGETS);
    // Independent of project slots, analysis and decompilation. No thread
    // starts until a target is submitted. Idle threads expire between jobs.
    private static final ThreadPoolExecutor LINK_POOL = linkPool();

    private static ThreadPoolExecutor linkPool() {
        var pool = new ThreadPoolExecutor(WIDTH, WIDTH, 30, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(), Thread.ofPlatform().daemon().name("ghidra-link-", 0).factory());
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    private record Target(String path, Map<?,?> identity, String digest) {}
    private record Pair(FirmwareGuidRelations.Prepared guid, FirmwareGuidRelations.Prepared service) {}

    private final Program source;
    private final String scope;
    private final String sourceDigest;
    private final long version;
    private final List<Target> targets = new ArrayList<>();

    FirmwareRelationBatch(Program source, String scope, String payload) throws Exception {
        this.source = source;
        this.scope = scope;
        version = source.getModificationNumber();
        if (scope == null || !scope.matches("[0-9a-f]{64}") || payload == null || payload.length() > 262144)
            throw new IllegalArgumentException("Invalid relation batch");
        var plan = JsonHelper.parseJson(payload);
        var id = FirmwareGuidRelations.identity(source);
        if (!id.equals(plan.get("source")) || !(plan.get("targets") instanceof List<?> rows)
                || rows.isEmpty() || rows.size() > MAX_TARGETS)
            throw new IllegalArgumentException("Invalid source identity or target count");
        sourceDigest = digest(plan.get("service_sha256"));
        var seen = new HashSet<String>();
        seen.add((String) id.get("path"));
        for (var item : rows) {
            if (!(item instanceof Map<?,?> row) || !(row.get("identity") instanceof Map<?,?> identity)
                    || !(identity.get("path") instanceof String path) || !path.startsWith("/")
                    || !seen.add(path) || path.length() > 4096)
                throw new IllegalArgumentException("Missing, duplicate or self target");
            String hash = digest(row.get("service_sha256"));
            if (hash != null && sourceDigest == null) throw new IllegalArgumentException("Missing source digest");
            targets.add(new Target(path, identity, hash));
        }
        checkSource();
    }

    private static String digest(Object value) {
        if (value == null) return null;
        if (value instanceof String hash && hash.matches("[0-9a-f]{64}")) return hash;
        throw new IllegalArgumentException("Bad service evidence digest");
    }

    private void checkSource() {
        if (version != source.getModificationNumber() || AutoAnalysisManager.getAnalysisManager(source).isAnalyzing())
            throw new IllegalStateException("Source changed during relation batch");
    }

    private Pair prepare(ProjectData project, Target target, FirmwareGuidRelations.SourceEvidence evidence)
            throws Exception {
        var file = project.getFile(target.path());
        if (file == null || !target.path().equals(file.getPathname()) || file.isOpen()
                || !file.getFileID().equals(target.identity().get("domain_file_id")))
            throw new IllegalStateException("Expected a closed saved target in this project");
        var consumer = new Object();
        var object = file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
        try {
            if (!(object instanceof Program p) || p == source || !FirmwareGuidRelations.identity(p).equals(target.identity())
                    || p.isChanged() || AutoAnalysisManager.getAnalysisManager(p).isAnalyzing())
                throw new IllegalStateException("Stale target identity or active target");
            long stamp = p.getModificationNumber();
            var guid = FirmwareGuidRelations.prepare(source, p, scope, evidence);
            var service = target.digest() == null ? null : FirmwareGuidRelations.prepareServices(
                    source, p, scope, sourceDigest, target.digest(), evidence);
            if (stamp != p.getModificationNumber() || p.isChanged())
                throw new IllegalStateException("Target changed during relation batch");
            return new Pair(guid, service);
        } finally {
            if (object != null) object.release(consumer);
        }
    }

    static int width(String setting, int cpus, int count) {
        int limit = MAX_TARGETS;
        if (setting != null && !setting.isBlank() && !"auto".equalsIgnoreCase(setting)) {
            try {
                int requested = Integer.parseInt(setting.trim());
                if (requested > 0) limit = requested;
            } catch (NumberFormatException ignored) {
                // Use the automatic limit for malformed overrides.
            }
        }
        return Math.min(Math.min(cpus, count), Math.min(limit, MAX_TARGETS));
    }

    private int workers() {
        return Math.min(WIDTH, targets.size());
    }

    private List<Pair> prepareAll(ProjectData project) throws Exception {
        var evidence = FirmwareGuidRelations.snapshot(source, scope, sourceDigest);
        var pending = new ArrayList<CompletableFuture<Pair>>();
        try {
            for (var target : targets) {
                pending.add(CompletableFuture.supplyAsync(() -> {
                    try {
                        return prepare(project, target, evidence);
                    } catch (Exception e) {
                        throw new CompletionException(e);
                    }
                }, LINK_POOL));
            }
        } finally {
            // Even a failed target must not release the project lock while
            // sibling readers still own native program handles.
            CompletableFuture.allOf(pending.toArray(CompletableFuture[]::new)).join();
        }
        checkSource();
        return pending.stream().map(CompletableFuture::join).toList();
    }

    Map<String,Object> run(ProjectData project, ThreadingStrategy strategy, boolean verifyOnly) throws Exception {
        if (!strategy.isHeadless()) throw new IllegalStateException("Headless project owner required");
        if (verifyOnly) return strategy.executeRead(this::readBack);
        // DirectThreadingStrategy uses one reentrant lock. Keep it through the
        // handoff to the writer, without holding a transaction while workers read.
        return strategy.executeRead(() -> persist(strategy, prepareAll(project)));
    }

    private Map<String,Object> persist(ThreadingStrategy strategy, List<Pair> prepared) throws Exception {
        return strategy.executeWrite(source, "Persist firmware relation batch", () -> {
            checkSource();
            var results = new ArrayList<Map<String,Object>>();
            for (var pair : prepared) {
                var row = JsonHelper.mapOf("guid", pair.guid().apply(source, false));
                if (pair.service() != null) row.put("service", pair.service().apply(source, false));
                results.add(row);
            }
            return JsonHelper.mapOf("success", true, "verify_only", false, "workers", workers(), "pairs", results);
        });
    }

    private Map<String,Object> readBack() throws Exception {
        var results = new ArrayList<Map<String,Object>>();
        for (var target : targets) {
            var guid = FirmwareGuidRelations.read(source, target.path(), scope);
            guid.remove("records");
            var row = JsonHelper.mapOf("guid", guid);
            if (target.digest() != null) {
                var service = FirmwareGuidRelations.readServices(source, target.path(), scope);
                service.remove("records");
                row.put("service", service);
            }
            results.add(row);
        }
        checkSource();
        return JsonHelper.mapOf("success", true, "verify_only", true, "pairs", results);
    }
}
