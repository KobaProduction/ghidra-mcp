package com.xebyte.core;

import com.google.gson.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.framework.options.Options;
import java.util.*;

/** Compare native names and comments inside the program transaction. The semantic
 * contract and comment encoder live in the Ghidra Hand. No caller-supplied scripts. */
final class FunctionAnnotationBatch {
    // Existing receipts store accepted indices and COMPLETE. Rejections use
    // disjoint higher bits so existing saved successes remain replayable.
    private static final int COMPLETE = 128;
    private static final int REJECTED = COMPLETE + 1;
    private static final String CONFLICT = "Previously rejected annotation; review and submit a new request_id";

    // Keep waiters counted until after they release the monitor. No lock is
    // held on a Ghidra object while save dispatches to the Swing thread.
    private static final Map<String, FileLock> LOCKS = new HashMap<>();
    private static final class FileLock { int users; }

    private final ProgramProvider provider;
    private final Program program;
    private final String fileId, path;
    private final JsonObject request;
    private final String key, digest;
    private final BitSet receipt;
    private final List<Map<String,Object>> rows = new ArrayList<>();

    static Response run(ProgramProvider provider, String path, String body, ProgramScriptService writer) {
        try {
            if (path == null || !path.startsWith("/")) return Response.err("Expected exact project path");
            Program program = ServiceUtils.findOpenProgram(provider, path);
            if (program == null) return Response.err("Program not found: " + path);
            String id = Objects.requireNonNull(program.getDomainFile().getFileID());
            FileLock lock;
            synchronized (LOCKS) {
                lock = LOCKS.computeIfAbsent(id, ignored -> new FileLock());
                lock.users++;
            }
            try {
                synchronized (lock) {
                    if (program != ServiceUtils.findOpenProgram(provider, path))
                        return Response.err("Program handle changed");
                    EditorTarget.check(program, path, id);
                    return new FunctionAnnotationBatch(provider, program, body).execute(writer);
                }
            } finally {
                synchronized (LOCKS) {
                    if (--lock.users == 0) LOCKS.remove(id);
                }
            }
        } catch (Exception failure) {
            return Response.err("Annotation request rejected: " + failure.getMessage());
        }
    }

    private FunctionAnnotationBatch(ProgramProvider provider, Program program, String body) {
        this.provider = provider;
        this.program = program;
        this.path = program.getDomainFile().getPathname();
        this.fileId = Objects.requireNonNull(program.getDomainFile().getFileID());
        request = JsonParser.parseString(body).getAsJsonObject();
        key = "batch_" + UUID.fromString(text(request, "request_id"));
        digest = text(request, "digest");
        if (!digest.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid digest");
        String receipt = program.getOptions("Briareus").getString(key, "");
        if (!receipt.isEmpty() && !receipt.startsWith(digest + ":"))
            throw new IllegalArgumentException("request_id already used with another payload");
        this.receipt = receipt.isEmpty() ? new BitSet()
                : BitSet.valueOf(HexFormat.of().parseHex(receipt.substring(65)));
    }

    private static String text(JsonObject item, String field) {
        return item.get(field).getAsString();
    }

    static void checkOriginal(Function function, JsonObject item) {
        String previous = item.has("previous") && !item.get("previous").isJsonNull()
                ? text(item, "previous") : null;
        if (!function.getName().equals(text(item, "expected_native_name")) ||
                !Objects.equals(previous, function.getComment()))
            throw new IllegalStateException("Native name or comment changed");
    }

    // The program may have been closed (or another retry may have advanced)
    // between calls. Never start or finalize a slice on a stale receipt.
    private BitSet expectedIndices(String field) {
        BitSet expected = new BitSet();
        JsonArray indices = request.getAsJsonArray(field);
        if (indices == null || indices.size() > COMPLETE)
            throw new IllegalArgumentException("Expected receipt required");
        for (var index : indices) {
            int n = index.getAsInt();
            if (n < 0 || n >= COMPLETE || expected.get(n))
                throw new IllegalArgumentException("Invalid receipt index");
            expected.set(n);
        }
        return expected;
    }

    private void checkReceipt() {
        var accepted = receipt.get(0, COMPLETE);
        var attempted = receipt.get(REJECTED, REJECTED + COMPLETE);
        attempted.or(accepted);
        if (!expectedIndices("expected_applied").equals(accepted) ||
                request.has("expected_attempted") && !expectedIndices("expected_attempted").equals(attempted))
            throw new IllegalStateException("Batch progress changed; retry the identical batch to reconcile");
    }

    private Response execute(ProgramScriptService writer) {
        JsonArray items = request.getAsJsonArray("items");
        if (items == null || items.size() > 128) return Response.err("Invalid annotation batch size");
        if (!fileId.equals(text(request, "file_id")))
            return Response.err("Program identity changed");
        if (writer != null && !receipt.get(COMPLETE)) checkReceipt();
        for (JsonElement element : items) {
            JsonObject item = element.getAsJsonObject();
            int index = item.get("index").getAsInt();
            if (index < 0 || index >= COMPLETE) throw new IllegalArgumentException("Invalid item index");
            var row = JsonHelper.mapOf("index", index, "completed", receipt.get(COMPLETE));
            rows.add(row);
            boolean replay = receipt.get(index);
            boolean rejected = receipt.get(REJECTED + index);
            boolean write = writer != null && !replay && !rejected && !receipt.get(COMPLETE);
            if (write && program.getCurrentTransactionInfo() != null)
                throw new IllegalStateException("Program busy");
            try {
                var address = ServiceUtils.parseAddress(program, text(item, "address"));
                Function function = address == null ? null : program.getFunctionManager().getFunctionAt(address);
                if (function == null) throw new IllegalArgumentException("No function at exact address");
                if (write) change(function, item, index);
                row.put("replayed", replay);
                read(function, item, row);
                if (rejected) row.put("reason", CONFLICT);
                else if (writer != null && !replay && receipt.get(COMPLETE))
                    row.put("reason", "Batch already completed");
            } catch (Exception ex) {
                // A failed readback after a commit must never turn it into a rejection.
                if (write && !receipt.get(index)) record(REJECTED + index, true);
                row.put("committed", receipt.get(index));
                row.put("reason", Objects.toString(ex.getMessage(), "Native annotation rejected"));
            }
            row.put("applied", receipt.get(index));
            row.put("attempted", receipt.get(index) || receipt.get(REJECTED + index));
        }
        var result = JsonHelper.mapOf("file_id", fileId, "items", rows, "completed", receipt.get(COMPLETE));
        if (writer != null && request.get("finish").getAsBoolean()) {
            save(writer, result);
            result.put("completed", receipt.get(COMPLETE));
            result.put("verified", verify());
        }
        return Response.ok(result);
    }

    private List<Map<String,Object>> verify() {
        List<Map<String,Object>> checked = new ArrayList<>();
        for (var input : request.getAsJsonArray("verify")) {
            var item = input.getAsJsonObject();
            int index = item.get("index").getAsInt();
            if (index < 0 || index >= COMPLETE || !receipt.get(index)) continue;
            var row = JsonHelper.mapOf("index", index);
            checked.add(row);
            try {
                var address = ServiceUtils.parseAddress(program, text(item,"address"));
                read(program.getFunctionManager().getFunctionAt(address),item,row);
            } catch (RuntimeException failure) {
                row.put("readback_error", true);
            }
        }
        return checked;
    }

    private void record(int bit, boolean value) {
        if (program.getCurrentTransactionInfo() != null)
            throw new IllegalStateException("Program busy");
        int tx = program.startTransaction("Record annotation batch result");
        boolean commit = false;
        try {
            receipt.set(bit, value);
            program.getOptions("Briareus").setString(key, digest + ":" + HexFormat.of().formatHex(receipt.toByteArray()));
            commit = true;
        } finally {
            program.endTransaction(tx,commit);
        }
    }

    private void save(ProgramScriptService writer, Map<String,Object> result) {
        // The UUID and digest also fence a batch for which every row was
        // rejected. A lost rejection must never turn into a later write.
        boolean needed = !receipt.get(COMPLETE);
        result.put("save_attempted", needed);
        if (needed) record(COMPLETE, true);
        boolean saved = !needed;
        try {
            if (needed) saved = writer.saveProgram(program, path, fileId) instanceof Response.Ok;
        } finally {
            if (!saved) record(COMPLETE, false);
        }
        if (!saved) {
            result.put("saved", false);
            result.put("save_error", "Program save failed; repeat the identical batch to reconcile");
            return;
        }
        result.put("saved", receipt.get(COMPLETE));
    }

    private void read(Function function, JsonObject item, Map<String,Object> row) {
        row.put("function_name", function.getName());
        row.put("source_address", function.getEntryPoint().toString());
        row.put("plate_comment", function.getComment());
        if (item.has("trace_reference"))
            row.put("trace_proof", proof(function, item));
    }

    private Map<String,Object> proof(Function function, JsonObject item) {
        return FunctionTraceEvidence.check(provider.getProject(), program, function, text(item, "trace_reference"));
    }

    private void change(Function function, JsonObject item, int index) throws Exception {
        if (function.isExternal() || function.isThunk())
            throw new IllegalArgumentException("External functions and forwarders are not writable targets");
        String name = text(item,"function_name");
        String comment = text(item,"plate_comment");
        if (!name.matches("[a-zA-Z_][a-zA-Z0-9_]{2,104}__(GUESS|LIKELY|TRACED)") ||
                !comment.matches("BRIAREUS_EVIDENCE_V1:[0-9a-f]{2,24576}"))
            throw new IllegalArgumentException("Invalid evidence payload");
        int tx = program.startTransaction("Apply verified function annotation");
        boolean commit = false;
        try {
            EditorTarget.check(program, path, fileId);
            checkOriginal(function, item);
            FunctionTraceEvidence.requireCurrent(provider, function, item, name, comment);
            function.setName(name, SourceType.USER_DEFINED);
            function.setComment(comment);
            if (!name.equals(function.getName()) || !comment.equals(function.getComment()))
                throw new IllegalStateException("Annotation readback mismatch");
            var bits = (BitSet)receipt.clone();
            bits.set(index);
            Options receipts = program.getOptions("Briareus");
            receipts.setString(key, digest + ":" + HexFormat.of().formatHex(bits.toByteArray()));
            commit = true;
        } finally {
            program.endTransaction(tx, commit);
        }
        receipt.set(index);
    }
}
