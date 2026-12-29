package com.xebyte.core;

import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import java.util.Locale;

/** Recheck the file and the observed field inside the native transaction. */
final class EditorTarget {
    private EditorTarget() {}

    /** Optional for existing MCP callers. Never derive an ID from the program at write time. */
    record Guard(String path, String fileId) {
        void verify(Program program) {
            if (fileId != null) check(program, path, fileId);
        }

        Function function(Program program, ghidra.program.model.address.Address entry) {
            if (fileId == null) return ServiceUtils.getFunctionForAddress(program, entry);
            verify(program);
            return program.getFunctionManager().getFunctionAt(entry);
        }
    }

    static void checkVariableType(Function function, String name, String expected) {
        if (expected == null) return;
        // These are the persisted parameters and locals returned by
        // get_function_variables. The cached HighSymbol may already be stale.
        boolean found = false;
        for (var variable : function.getAllVariables()) {
            if (!name.equals(variable.getName())) continue;
            if (found || !expected.equals(variable.getDataType().getName()))
                throw new IllegalStateException("Variable type changed or ambiguous, reload before editing");
            found = true;
        }
        if (!found) throw new IllegalStateException("Variable disappeared, reload before editing");
    }

    static void check(Program program, String path, String id) {
        var file = program.getDomainFile();
        if (file == null || path == null || !path.startsWith("/") || !path.equals(file.getPathname()) ||
                id == null || id.isBlank() || !id.equals(file.getFileID()))
            throw new IllegalStateException("Program path or file identity changed, reload before editing");
    }

    static void requirePlainText(String text) {
        if (text != null && text.stripLeading().startsWith("BRIAREUS_EVIDENCE_V1:"))
            throw new IllegalStateException("Use annotate_function to edit semantic evidence");
    }

    static boolean matches(Function function, String query) {
        if (function.getName().toLowerCase(Locale.ROOT).contains(query)) return true;
        var entry = function.getEntryPoint();
        if (entry.toString(true).toLowerCase(Locale.ROOT).contains(query)) return true;
        int colon = query.indexOf(':');
        if (colon >= 0 && !entry.getAddressSpace().getName().equalsIgnoreCase(query.substring(0, colon)))
            return false;
        String offset = query.substring(colon + 1);
        if (offset.startsWith("0x")) offset = offset.substring(2);
        return !offset.isEmpty() && entry.toString(false).toLowerCase(Locale.ROOT).contains(offset);
    }
}
