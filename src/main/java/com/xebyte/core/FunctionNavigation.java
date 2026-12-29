package com.xebyte.core;

import ghidra.app.decompiler.ClangFuncNameToken;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Native decompiler tokens and references for a single structured code view. */
final class FunctionNavigation {
    private static final int MAX_CALLS = 1024;
    private static final int MAX_INSTRUCTIONS = 100_000;
    private final Program program;
    private final Function function;
    private final CallDestination destinations;
    private final List<Map<String, Object>> calls = new ArrayList<>();
    private final List<Map<String, Object>> callers = new ArrayList<>();
    private final Set<Address> linkedSites = new HashSet<>();
    private boolean callsTruncated, callersTruncated;

    private FunctionNavigation(ProgramProvider provider, Function function) {
        this.function = function;
        program = function.getProgram();
        destinations = new CallDestination(program, provider);
    }

    static Response describe(ProgramProvider provider, Function function, DecompileResults result) {
        return new FunctionNavigation(provider, function).view(result);
    }

    private Response view(DecompileResults result) {
        var file = program.getDomainFile();
        String code = render(result);
        includeListingCalls();
        includeCallers();
        return Response.ok(JsonHelper.mapOf(
                "name", function.getName(), "program", file.getPathname(), "file_id", file.getFileID(),
                "address", function.getEntryPoint().toString(true),
                "signature", function.getPrototypeString(true, true),
                "decompiled", result.getDecompiledFunction().getC(),
                "pseudocode", code, "calls", calls, "callers", callers,
                "calls_truncated", callsTruncated, "callers_truncated", callersTruncated));
    }

    private String render(DecompileResults result) {
        var markup = result.getCCodeMarkup();
        if (markup == null) return result.getDecompiledFunction().getC();
        var text = new StringBuilder();
        int number = 1;
        for (var line : new PrettyPrinter(function, markup, null).getLines()) {
            int lineStart = text.length();
            text.append(line.getIndentString());
            for (var token : line.getAllTokens()) {
                int start = text.length() - lineStart;
                text.append(token.getText());
                if (token instanceof ClangFuncNameToken name)
                    link(name, number, start, text.length() - lineStart);
            }
            text.append('\n');
            number++;
        }
        return text.toString();
    }

    private void link(ClangFuncNameToken token, int line, int start, int end) {
        var op = token.getPcodeOp();
        if (op == null || (op.getOpcode() != PcodeOp.CALL && op.getOpcode() != PcodeOp.CALLIND)) return;
        if (calls.size() >= MAX_CALLS) { callsTruncated = true; return; }
        Address site = op.getSeqnum().getTarget();
        Address direct = op.getOpcode() == PcodeOp.CALL ? op.getInput(0).getAddress() : null;
        var call = destinations.at(site, direct, token.getText());
        call.put("line", line);
        call.put("start", start);
        call.put("end", end);
        calls.add(call);
        linkedSites.add(site);
    }

    // Optimized-out calls and unbound indirect calls may have no function-name token.
    // Keep them in the inspector without fabricating a click target in the text.
    private void includeListingCalls() {
        var instructions = program.getListing().getInstructions(function.getBody(), true);
        int visited = 0;
        while (instructions.hasNext()) {
            if (++visited > MAX_INSTRUCTIONS) { callsTruncated = true; break; }
            var instruction = instructions.next();
            var site = instruction.getAddress();
            if (!instruction.getFlowType().isCall() || linkedSites.contains(site)) continue;
            if (calls.size() >= MAX_CALLS) { callsTruncated = true; break; }
            calls.add(destinations.at(site, null, instruction.getMnemonicString()));
        }
    }

    private void includeCallers() {
        var references = program.getReferenceManager().getReferencesTo(function.getEntryPoint());
        int visited = 0;
        Set<Address> seen = new HashSet<>();
        while (references.hasNext()) {
            if (++visited > MAX_INSTRUCTIONS) { callersTruncated = true; break; }
            var reference = references.next();
            var site = reference.getFromAddress();
            if (!reference.getReferenceType().isCall() || !seen.add(site)) continue;
            var caller = program.getFunctionManager().getFunctionContaining(site);
            if (caller == null || caller.isExternal()) continue;
            if (callers.size() >= MAX_CALLS) { callersTruncated = true; break; }
            callers.add(JsonHelper.mapOf("site", site.toString(true), "program", program.getDomainFile().getPathname(),
                    "file_id", program.getDomainFile().getFileID(),
                    "name", caller.getName(), "address", caller.getEntryPoint().toString(true)));
        }
    }
}
