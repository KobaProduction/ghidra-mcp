package com.xebyte.core;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.trace.model.Trace;
import ghidra.util.task.TaskMonitor;

import java.net.URL;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Map;

/** Checks one event in a saved local Ghidra Debugger trace. No live target,
 * emulator, external path, network lookup, or inference from a comment. */
final class FunctionTraceEvidence {
    private FunctionTraceEvidence() {}

    static Map<String,Object> check(Project project, Program program, Function function, String reference) {
        try {
            return verify(project, program, function, reference);
        } catch (Exception e) {
            return JsonHelper.mapOf("verified", false, "reason", "Trace event or program binding unavailable");
        }
    }

    /** Re-open the saved event at the write boundary. A verified event with a
     * different identity, timestamp, mapping, or instruction is not the event
     * observed by the Hand and must never be attached to a native function. */
    static void requireCurrent(ProgramProvider provider, Function function, JsonObject item,
                               String name, String comment) {
        String effectiveName = name == null || name.isEmpty() ? function.getName() : name;
        if (!effectiveName.endsWith("__TRACED")) return;
        String marker = "BRIAREUS_EVIDENCE_V1:";
        require(comment != null && comment.startsWith(marker) && comment.length() <= marker.length() + 24576
                && item.has("trace_reference") && item.has("trace_proof"));
        String reference = item.get("trace_reference").getAsString();
        byte[] raw = HexFormat.of().parseHex(comment.substring(marker.length()));
        var stored = JsonParser.parseString(new String(raw, java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        var expected = item.getAsJsonObject("trace_proof");
        require(expected != null && expected.equals(stored.get("trace_proof"))
                && reference.equals(stored.getAsJsonObject("evidence").get("reference").getAsString()));
        var current = check(provider.getProject(), function.getProgram(), function, reference);
        require(Boolean.TRUE.equals(current.get("verified")) &&
                expected.equals(JsonParser.parseString(JsonHelper.toJson(current))));
    }

    private static void require(boolean value) {
        if (!value) throw new IllegalArgumentException("Unverified trace");
    }

    private static Map<String,Object> verify(Project project, Program program, Function function,
                                             String reference) throws Exception {
        require(project != null && reference.length() <= 512 && reference.matches("/[^#\\\\\\p{Cntrl}]+#[0-9]{1,18}"));
        String path = reference.substring(0, reference.indexOf('#'));
        require(SecurityConfig.getInstance().isPathInProjectScope(path));
        long snap = Long.parseLong(reference.substring(reference.indexOf('#') + 1));
        for (String part : path.substring(1).split("/", -1))
            require(!part.isBlank() && !part.equals(".") && !part.equals(".."));
        var data = project.getProjectData();
        var file = data.getFile(path);
        require(file != null && !file.isLink() && path.equals(file.getPathname()) && !file.isOpen()
                && Trace.class.isAssignableFrom(file.getDomainObjectClass()));
        var source = program.getDomainFile();
        require(source.getFileID() != null && file.getFileID() != null &&
                source.getFileID().equals(data.getFile(source.getPathname()).getFileID()));
        var consumer = new Object();
        var object = file.getReadOnlyDomainObject(consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY);
        try {
            return verifyEvent((Trace) object, program, function, reference, file.getFileID(), snap);
        } finally {
            if (object != null) object.release(consumer);
        }
    }

    static Map<String,Object> verifyEvent(Trace trace, Program p, Function function, String reference,
                                           String traceId, long snap) throws Exception {
        var event = trace.getTimeManager().getSnapshot(snap, false);
        require(snap >= 0 && event != null && event.getKey() == snap && event.getRealTime() > 0);
        var schedule = event.getSchedule();
        require(schedule == null || (schedule.isSnapOnly() && schedule.getSnap() == snap));
        var thread = event.getEventThread();
        require(thread != null && thread.isValid(snap) && trace.getBaseLanguage().getLanguageID().equals(p.getLanguageID()));
        var stack = trace.getStackManager().getStack(thread, snap, false);
        require(stack != null && stack.isValid(snap));
        var frame = stack.getFrame(snap, 0, false);
        require(frame != null);
        Address pc = frame.getProgramCounter(snap);
        require(pc != null);
        var mapping = trace.getStaticMappingManager().findContaining(pc, snap);
        var file = p.getDomainFile();
        require(mapping != null && (same(mapping.getStaticProgramURL(), file.getLocalProjectURL(null))
                || same(mapping.getStaticProgramURL(), file.getSharedProjectURL(null))));
        Address base = p.getAddressFactory().getAddress(mapping.getStaticAddress());
        require(base != null);
        Address at = base.addNoWrap(pc.subtract(mapping.getMinTraceAddress()));
        require(function.getBody().contains(at));
        var instruction = p.getListing().getInstructionAt(at);
        require(instruction != null);
        byte[] code = instruction.getBytes();
        require(code.length > 0 && code.length <= 64);
        var range = new AddressRangeImpl(pc, code.length);
        require(mapping.getTraceAddressRange().contains(range.getMaxAddress())
                && trace.getMemoryManager().isKnown(snap, range));
        var bytes = ByteBuffer.allocate(code.length);
        require(trace.getMemoryManager().getBytes(snap, pc, bytes) == code.length
                && Arrays.equals(code, bytes.array()));
        String hash = p.getExecutableSHA256();
        require(hash != null && hash.matches("[A-Fa-f0-9]{64}"));
        return JsonHelper.mapOf("verified", true, "kind", "saved_debugger_event",
                "reference", reference, "trace_file_id", traceId, "snap", Long.toString(snap),
                "event_time_ms", Long.toString(event.getRealTime()),
                "thread_key", Long.toString(thread.getKey()), "runtime_pc", pc.toString(true),
                "program_file_id", file.getFileID(), "program_sha256", hash,
                "entry", function.getEntryPoint().toString(), "mapped_pc", at.toString(true),
                "bytes", HexFormat.of().formatHex(code));
    }

    private static boolean same(URL a, URL b) {
        return a != null && b != null && a.toExternalForm().equals(b.toExternalForm());
    }
}
