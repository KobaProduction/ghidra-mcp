package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/** Shared compute threads, request-local decompilers. No program is pinned between batches. */
final class BulkDecompiler {
    private static final int LIMIT = 20;
    static final int WIDTH = width(System.getenv("GHIDRA_MCP_DECOMPILE_THREADS"),
            Runtime.getRuntime().availableProcessors());
    private static final ExecutorService COMPUTE = computePool();

    static int width(String setting, int cpus) {
        int available = Math.max(1, Math.min(cpus, LIMIT));
        if (setting == null || setting.isBlank() || "auto".equalsIgnoreCase(setting)) return available;
        try {
            int requested = Integer.parseInt(setting.trim());
            if (requested > 0) return Math.min(requested, available);
        } catch (NumberFormatException ignored) {
            // Invalid overrides fall back to the automatic CPU and batch limit.
        }
        return available;
    }

    private static ExecutorService computePool() {
        var pool = new ThreadPoolExecutor(WIDTH, WIDTH, 30, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(),
                Thread.ofPlatform().daemon().name("ghidra-decompile-", 0).factory());
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    static Map<String, Object> run(Program program, String refs, int timeout, int width,
                                    boolean structured) throws Exception {
        var functions = new LinkedHashMap<String, Function>();
        for (String token : Arrays.stream(refs.split(",")).limit(LIMIT).toList()) {
            String ref = token.trim();
            if (!ref.isEmpty()) functions.put(ref, ServiceUtils.resolveFunction(program, ref));
        }
        var entries = new ArrayList<>(functions.entrySet());
        var output = new Object[entries.size()];
        var cursor = new AtomicInteger();
        int count = Math.min(Math.min(width, WIDTH), entries.size());
        if (count == 0) return Map.of();
        var tasks = new CompletableFuture<?>[count];
        for (int i = 0; i < count; i++) {
            tasks[i] = CompletableFuture.runAsync(
                    () -> worker(program, entries, cursor, output, timeout, structured), COMPUTE);
        }
        // Even on interruption or worker failure, wait for every program reader to release it.
        CompletableFuture.allOf(tasks).join();
        var ordered = new LinkedHashMap<String, Object>();
        for (int i = 0; i < entries.size(); i++) ordered.put(entries.get(i).getKey(), output[i]);
        return ordered;
    }

    private static void worker(Program program, List<Map.Entry<String, Function>> entries,
                               AtomicInteger cursor, Object[] output, int timeout, boolean structured) {
        DecompInterface dc = null;
        try {
            for (int i; (i = cursor.getAndIncrement()) < entries.size();) {
                Function function = entries.get(i).getValue();
                if (function == null) {
                    output[i] = "Error: Function not found";
                    continue;
                }
                try {
                    if (dc == null) dc = ServiceUtils.createConfiguredDecompiler(program);
                    var result = dc.decompileFunction(function, timeout, new ConsoleTaskMonitor());
                    if (result != null && result.decompileCompleted() && result.getDecompiledFunction() != null) {
                        String code = result.getDecompiledFunction().getC();
                        output[i] = structured ? Map.of("name", function.getName(), "address",
                                function.getEntryPoint().toString(false), "decompiled", code) : code;
                        continue;
                    }
                    output[i] = "Error: Decompilation failed";
                } catch (Exception e) {
                    output[i] = "Error: " + e.getMessage();
                }
                if (dc != null) dc.dispose();
                dc = null;
            }
        } finally {
            if (dc != null) dc.dispose();
        }
    }
}
