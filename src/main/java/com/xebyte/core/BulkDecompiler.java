package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.util.task.ConsoleTaskMonitor;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/** Request-local, read-only workers. No decompiler survives a program switch. */
final class BulkDecompiler {
    private static final int LIMIT = 20;
    private static final int MAX_WORKERS = 4;
    private static final Semaphore SLOTS = new Semaphore(MAX_WORKERS, true);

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
        int count = Math.min(Math.min(width, MAX_WORKERS), entries.size());
        if (count == 0) return Map.of();
        try (var pool = Executors.newFixedThreadPool(count)) {
            var tasks = new ArrayList<Future<?>>();
            for (int i = 0; i < count; i++) {
                tasks.add(pool.submit(() -> {
                    SLOTS.acquire();
                    try {
                        worker(program, entries, cursor, output, timeout, structured);
                    } finally {
                        SLOTS.release();
                    }
                    return null;
                }));
            }
            for (var task : tasks) task.get();
        }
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
