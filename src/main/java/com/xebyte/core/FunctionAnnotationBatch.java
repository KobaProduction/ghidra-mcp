package com.xebyte.core;

import com.google.gson.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.framework.options.Options;
import java.util.*;

/** Compare native names and comments inside the program transaction. The semantic
 * contract and comment encoder live in the Ghidra Hand. No caller-supplied scripts. */
final class FunctionAnnotationBatch {
    private static final int COMPLETE = 128;
    private final ProgramProvider provider;
    private final Program program;
    private final String fileId;
    private final JsonObject request;
    private final String key, digest;
    private final BitSet applied;
    private final List<Map<String,Object>> rows = new ArrayList<>();

    static Response run(ProgramProvider provider, String path, String body, ProgramScriptService writer) {
        try {
            if (path == null || !path.startsWith("/")) return Response.err("Expected exact project path");
            Program program = provider.getProgram(path);
            if (program == null || !path.equals(program.getDomainFile().getPathname()))
                return Response.err("Program not found: " + path);
            return new FunctionAnnotationBatch(provider, program, body).execute(writer, path);
        } catch (Exception failure) {
            return Response.err("Annotation request rejected: " + failure.getMessage());
        }
    }

    private FunctionAnnotationBatch(ProgramProvider provider, Program program, String body) {
        this.provider = provider;
        this.program = program;
        this.fileId = Objects.requireNonNull(program.getDomainFile().getFileID());
        request = JsonParser.parseString(body).getAsJsonObject();
        key = "batch_" + UUID.fromString(text(request, "request_id"));
        digest = text(request, "digest");
        if (!digest.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid digest");
        String receipt = program.getOptions("Briareus").getString(key, "");
        if (!receipt.isEmpty() && !receipt.startsWith(digest + ":"))
            throw new IllegalArgumentException("request_id already used with another payload");
        applied = receipt.isEmpty() ? new BitSet()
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
    private void checkReceipt() {
        BitSet expected = new BitSet();
        JsonArray indices = request.getAsJsonArray("expected_applied");
        if (indices == null || indices.size() > COMPLETE)
            throw new IllegalArgumentException("Expected receipt required");
        for (var index : indices) {
            int n = index.getAsInt();
            if (n < 0 || n >= COMPLETE || expected.get(n))
                throw new IllegalArgumentException("Invalid receipt index");
            expected.set(n);
        }
        if (!expected.equals(applied.get(0, COMPLETE)))
            throw new IllegalStateException("Batch progress changed; retry the identical batch to reconcile");
    }

    private Response execute(ProgramScriptService writer, String path) {
        JsonArray items = request.getAsJsonArray("items");
        if (items == null || items.size() > 128) return Response.err("Invalid annotation batch size");
        if (!fileId.equals(text(request, "file_id")))
            return Response.err("Program identity changed");
        if (writer != null) checkReceipt();
        for (JsonElement element : items) {
            JsonObject item = element.getAsJsonObject();
            int index = item.get("index").getAsInt();
            var row = JsonHelper.mapOf("index", index);
            rows.add(row);
            row.put("completed", applied.get(COMPLETE));
            row.put("applied", index >= 0 && index < COMPLETE && applied.get(index));
            try {
                if (index < 0 || index >= 128) throw new IllegalArgumentException("Invalid item index");
                var address = ServiceUtils.parseAddress(program, text(item, "address"));
                Function function = address == null ? null : program.getFunctionManager().getFunctionAt(address);
                if (function == null) throw new IllegalArgumentException("No function at exact address");
                boolean replay = applied.get(index);
                if (writer != null && !replay) {
                    if (applied.get(COMPLETE)) throw new IllegalStateException("Batch already completed");
                    change(function, item, index);
                }
                row.put("replayed", replay);
                read(function, item, row);
                row.put("applied", applied.get(index));
            } catch (Exception ex) {
                row.put("committed", index >= 0 && index < COMPLETE && applied.get(index));
                row.put("reason", Objects.toString(ex.getMessage(), "Native annotation rejected"));
            }
        }
        var result = JsonHelper.mapOf("file_id", fileId, "items", rows, "completed", applied.get(COMPLETE));
        if (writer != null && request.get("finish").getAsBoolean()) {
            save(writer, path, result);
            result.put("completed", applied.get(COMPLETE));
            result.put("verified", verify());
        }
        return Response.ok(result);
    }

    private List<Map<String,Object>> verify() {
        List<Map<String,Object>> checked = new ArrayList<>();
        for (var input : request.getAsJsonArray("verify")) {
            var item = input.getAsJsonObject();
            int index = item.get("index").getAsInt();
            if (!applied.get(index)) continue;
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

    private void markComplete(boolean complete) {
        int tx = program.startTransaction("Record annotation batch result");
        boolean commit = false;
        try {
            applied.set(COMPLETE,complete);
            program.getOptions("Briareus").setString(key, digest + ":" + HexFormat.of().formatHex(applied.toByteArray()));
            commit = true;
        } finally {
            program.endTransaction(tx,commit);
        }
    }

    private void save(ProgramScriptService writer, String path, Map<String,Object> result) {
        // The UUID and digest also fence a batch for which every row was
        // rejected. A lost rejection must never turn into a later write.
        boolean needed = !applied.get(COMPLETE);
        result.put("save_attempted", needed);
        if (needed) markComplete(true);
        if (needed && !(writer.saveCurrentProgram(path) instanceof Response.Ok)) {
            markComplete(false);
            result.put("saved", false);
            result.put("save_error", "Program save failed; repeat the identical batch to reconcile");
            return;
        }
        result.put("saved", applied.get(COMPLETE));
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
        if (program.getCurrentTransactionInfo() != null)
            throw new IllegalStateException("Program busy");
        String name = text(item,"function_name");
        String comment = text(item,"plate_comment");
        if (!name.matches("[a-zA-Z_][a-zA-Z0-9_]{2,104}__(GUESS|LIKELY|TRACED)") ||
                !comment.matches("BRIAREUS_EVIDENCE_V1:[0-9a-f]{2,24576}"))
            throw new IllegalArgumentException("Invalid evidence payload");
        if (name.endsWith("__TRACED") && (!item.has("trace_reference") ||
                !Boolean.TRUE.equals(proof(function,item).get("verified"))))
            throw new IllegalArgumentException("Unverified trace");
        int tx = program.startTransaction("Apply verified function annotation");
        boolean commit = false;
        try {
            checkOriginal(function, item);
            function.setName(name, SourceType.USER_DEFINED);
            function.setComment(comment);
            if (!name.equals(function.getName()) || !comment.equals(function.getComment()))
                throw new IllegalStateException("Annotation readback mismatch");
            var bits = (BitSet)applied.clone();
            bits.set(index);
            Options receipts = program.getOptions("Briareus");
            receipts.setString(key, digest + ":" + HexFormat.of().formatHex(bits.toByteArray()));
            commit = true;
        } finally {
            program.endTransaction(tx, commit);
        }
        applied.set(index);
    }
}
