package com.xebyte.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.ExternalLocation;
import ghidra.program.model.symbol.ExternalReference;
import java.util.Map;
import java.util.Objects;

/** Follow a native reference, never a spelling in the rendered pseudocode. */
final class CallDestination {
    private final Program source;
    private final ProgramProvider provider;

    CallDestination(Program source, ProgramProvider provider) {
        this.source = source;
        this.provider = provider;
    }

    Map<String, Object> at(Address site, Address direct, String label) {
        var row = JsonHelper.mapOf("site", site.toString(true), "name", label);
        // Prefer a reference at this instruction, including explicitly bound external calls.
        var refs = source.getReferenceManager().getReferencesFrom(site);
        var calls = java.util.Arrays.stream(refs).filter(r -> r.getReferenceType().isCall()).toList();
        if (calls.size() > 1) return unavailable(row, "indirect", "multiple_targets");
        if (calls.size() == 1) {
            var call = calls.get(0);
            if (call instanceof ExternalReference ref) return external(row, ref.getExternalLocation());
            direct = call.getToAddress();
        }
        if (direct == null) return unavailable(row, "indirect", "dynamic_target");
        Function function = source.getFunctionManager().getReferencedFunction(direct);
        if (function == null) return unavailable(row, "unresolved", "no_function");
        Function linked = function.isThunk() ? function.getThunkedFunction(true) : function;
        if (linked != null && linked.isExternal()) return external(row, linked.getExternalLocation());
        if (function.isExternal()) return unavailable(row, "external", "missing_location");
        row.put("kind", "internal");
        return resolved(row, function);
    }

    private Map<String, Object> external(Map<String, Object> row, ExternalLocation location) {
        if (location == null) return unavailable(row, "external", "missing_location");
        String library = location.getLibraryName();
        row.put("kind", "external");
        row.put("library", library);
        if (location.getLabel() != null) row.put("name", location.getLabel());
        row.put("import_name", row.get("name"));
        String path = source.getExternalManager().getExternalLibraryPath(library);
        if (path == null || !path.startsWith("/") || !SecurityConfig.getInstance().isPathInProjectScope(path)
                || path.equals(source.getDomainFile().getPathname()))
            return unavailable(row, "external", "library_unmapped");
        var project = source.getDomainFile().getProjectLocator();
        var active = provider.getProject();
        if (project == null || active == null || !project.equals(active.getProjectLocator()))
            return unavailable(row, "external", "project_unavailable");
        var file = active.getProjectData().getFile(path);
        if (file == null || !file.getPathname().equals(path))
            return unavailable(row, "external", "missing_program");
        String identity = file.getFileID();
        if (identity == null || identity.isBlank()) return unavailable(row, "external", "program_changed");
        row.put("program", path);
        row.put("file_id", identity);
        Program target = ServiceUtils.findOpenProgram(provider, path);
        if (target == null || target.isClosed()) return unavailable(row, "external", "program_closed");
        var opened = target.getDomainFile();
        if (!path.equals(opened.getPathname()) || !project.equals(opened.getProjectLocator()) ||
                !identity.equals(opened.getFileID()))
            return unavailable(row, "external", "program_changed");
        if (location.getAddress() != null) {
            Address address = target.getAddressFactory().getAddress(location.getAddress().toString(true));
            Function exact = address == null ? null : target.getFunctionManager().getFunctionAt(address);
            if (exact == null || exact.isExternal())
                return unavailable(row, "external", "missing_function");
            return resolved(row, exact);
        }
        // A name alone is valid only for a unique exported entry in the explicitly linked file.
        String symbol = Objects.requireNonNullElse(location.getOriginalImportedName(),
                Objects.toString(location.getLabel(), ""));
        if (symbol.isEmpty()) return unavailable(row, "external", "missing_symbol");
        var symbols = target.getSymbolTable().getSymbols(symbol);
        Function found = null;
        while (symbols.hasNext()) {
            var candidate = symbols.next();
            if (candidate.isExternal() || !candidate.isExternalEntryPoint()) continue;
            var function = target.getFunctionManager().getFunctionAt(candidate.getAddress());
            if (function == null) continue;
            if (found != null && !found.getEntryPoint().equals(candidate.getAddress()))
                return unavailable(row, "external", "ambiguous_export");
            found = function;
        }
        return found == null ? unavailable(row, "external", "missing_export") : resolved(row, found);
    }

    private static Map<String, Object> unavailable(Map<String, Object> row, String kind, String reason) {
        row.put("kind", kind);
        row.put("reason", reason);
        return row;
    }

    private static Map<String, Object> resolved(Map<String, Object> row, Function function) {
        var file = function.getProgram().getDomainFile();
        if (row.containsKey("file_id") && (!row.get("file_id").equals(file.getFileID()) ||
                !row.get("program").equals(file.getPathname())))
            return unavailable(row, "external", "program_changed");
        row.put("program", file.getPathname());
        row.put("file_id", file.getFileID());
        row.put("address", function.getEntryPoint().toString(true));
        row.put("name", function.getName());
        return row;
    }
}
