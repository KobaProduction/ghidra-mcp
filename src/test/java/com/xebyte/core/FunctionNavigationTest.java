package com.xebyte.core;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.util.HexFormat;
import java.util.Map;
import org.junit.*;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

/** Tests actual decompiler output and project links without opening a developer project. */
public class FunctionNavigationTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    @BeforeClass public static void initialize() throws Exception { DirectCallRecoveryTest.initializeGhidra(); }
    private GhidraProject project;
    private HeadlessProgramProvider provider;
    private FunctionService functions;
    private CommentService comments;
    private static final String PATH = "/Boot/program.bin";

    @Before public void setup() throws Exception {
        project = GhidraProject.createProject(temp.getRoot().toString(), "editor", false);
        project.setDeleteOnClose(false);
        provider = new HeadlessProgramProvider(project.getProject());
        functions = new FunctionService(provider, new DirectThreadingStrategy());
        comments = new CommentService(provider, new DirectThreadingStrategy());
    }

    @After public void cleanup() {
        if (provider != null) provider.closeAllPrograms();
        if (project != null) project.close();
    }

    private Program load(String folder, String bytes) throws Exception {
        return load(provider, temp.getRoot().toPath(), folder, bytes);
    }

    static Program load(HeadlessProgramProvider provider, java.nio.file.Path root,
                        String folder, String bytes) throws Exception {
        var file = Files.write(root.resolve("program.bin"), HexFormat.of().parseHex(bytes));
        var result = provider.importProgramDetailed(file.toFile(), folder, "x86:LE:64:default", "gcc");
        assertTrue(result.error, result.success());
        return result.program;
    }

    static Function function(Program p, String name, int offset, int size) throws Exception {
        int tx = p.startTransaction("Create fixture function");
        try {
            var entry = p.getMinAddress().add(offset);
            p.getMemory().getBlock(entry).setExecute(true);
            var body = new AddressSet(entry, entry.add(size - 1));
            assertTrue(new DisassembleCommand(entry, body, true).applyTo(p));
            return p.getFunctionManager().createFunction(name, entry, body, SourceType.USER_DEFINED);
        } finally { p.endTransaction(tx, true); }
    }

    private static JsonObject ok(Response response) {
        assertFalse(response.toJson(), response instanceof Response.Err);
        return JsonParser.parseString(response.toJson()).getAsJsonObject();
    }

    private JsonObject view(Function f) {
        return ok(functions.decompileFunctionByAddress(f.getEntryPoint().toString(true), null,
                f.getProgram().getDomainFile().getPathname(), 20, true));
    }

    @Test public void spansAreNativeTokensNotTextMatchesAndCallersRetainBothSites() throws Exception {
        Program program = load("/Boot", "e806000000e801000000c3c3");
        var callee = function(program, "ReadTemperature", 11, 1);
        var parent = function(program, "CollectReadings", 0, 11);
        String addr = parent.getEntryPoint().toString(true);
        String interior = parent.getEntryPoint().add(5).toString(true);
        assertTrue(functions.decompileFunctionByAddress(interior, null, PATH, 20, true) instanceof Response.Err);
        assertTrue(functions.decompileFunctionByAddress(parent.getName(), null, PATH, 20, true) instanceof Response.Err);
        assertEquals(parent.getName(), ok(functions.decompileFunctionByAddress(parent.getName(), null, PATH, 20, false))
                .get("name").getAsString());
        var original = ok(comments.getComment(addr, PATH));
        ok(comments.setComment(addr, "Проверка ReadTemperature() перед вызовом", "pre", PATH,
                original.get("file_id").getAsString(), ""));
        var doc = view(parent);
        var rows = doc.getAsJsonArray("calls");
        assertEquals(doc.toString(), 2, rows.size());
        String[] lines = doc.get("pseudocode").getAsString().split("\\n");
        for (var item : rows) {
            var call = item.getAsJsonObject();
            String line = lines[call.get("line").getAsInt() - 1];
            assertEquals("ReadTemperature", line.substring(call.get("start").getAsInt(), call.get("end").getAsInt()));
            assertFalse(line.contains("Проверка"));
            assertEquals("internal", call.get("kind").getAsString());
            assertEquals(original.get("file_id"), call.get("file_id"));
            assertEquals(callee.getEntryPoint().toString(true), call.get("address").getAsString());
        }
        var callers = view(callee).getAsJsonArray("callers");
        assertEquals(2, callers.size());
        assertEquals(original.get("file_id"), callers.get(0).getAsJsonObject().get("file_id"));
        assertNotEquals(callers.get(0).getAsJsonObject().get("site"), callers.get(1).getAsJsonObject().get("site"));
        var filtered = ok(new ListingService(provider).listFunctionsEnhanced(0, 1, PATH, "temperature"));
        assertEquals(PATH, filtered.get("program").getAsString());
        assertEquals(original.get("file_id"), filtered.get("file_id"));
        assertEquals(callee.getEntryPoint().toString(true),
                filtered.getAsJsonArray("functions").get(0).getAsJsonObject().get("address_full").getAsString());
        assertEquals("ReadTemperature", filtered.getAsJsonArray("functions").get(0).getAsJsonObject().get("name").getAsString());
        var byAddress = ok(new ListingService(provider).listFunctionsEnhanced(0, 1, PATH, "ram:0xb"));
        assertEquals("ReadTemperature", byAddress.getAsJsonArray("functions").get(0).getAsJsonObject().get("name").getAsString());
        assertEquals(0, ok(new ListingService(provider).listFunctionsEnhanced(1, 1, PATH, "temperature"))
                .get("count").getAsInt());
    }

    @Test public void externalCalleeUsesOnlyMappedFileAndConfirmedExport() throws Exception {
        Program origin = load("/Boot", "ffd0c3");
        Program target = load("/Library", "90c3");
        var caller = function(origin, "ReadClock", 0, 3);
        var destination = function(target, "ReadTicks", 1, 1);
        var entry = destination.getEntryPoint();
        int tx = origin.startTransaction("Imported call");
        try {
            var location = origin.getExternalManager().addExtFunction("clock", "ReadTicks", null, SourceType.IMPORTED);
            origin.getReferenceManager().addExternalReference(caller.getEntryPoint(), 0, location,
                    SourceType.USER_DEFINED, RefType.COMPUTED_CALL);
        } finally { origin.endTransaction(tx, true); }
        var unbound = view(caller).getAsJsonArray("calls").get(0).getAsJsonObject();
        assertEquals(unbound.toString(), "library_unmapped", unbound.get("reason").getAsString());
        assertFalse(unbound.has("address"));
        tx = origin.startTransaction("Bind library");
        try { ExternalLinkOperations.bind(origin, target, "clock", "", false); }
        finally { origin.endTransaction(tx, true); }
        var missing = view(caller).getAsJsonArray("calls").get(0).getAsJsonObject();
        assertEquals(missing.toString(), "missing_export", missing.get("reason").getAsString());
        tx = target.startTransaction("Export function");
        try { target.getSymbolTable().addExternalEntryPoint(entry); }
        finally { target.endTransaction(tx, true); }
        var path = target.getDomainFile().getPathname();
        var targetId = target.getDomainFile().getFileID();
        ok(new ProgramScriptService(provider, null).saveCurrentProgram(path));
        assertTrue(provider.closeProgram(target));
        var closed = view(caller).getAsJsonArray("calls").get(0).getAsJsonObject();
        assertEquals("program_closed", closed.get("reason").getAsString());
        assertEquals(path, closed.get("program").getAsString());
        assertEquals(targetId, closed.get("file_id").getAsString());
        assertFalse(closed.has("address"));
        assertNull(provider.getProgram(path));
        assertNotNull(provider.loadProgramFromProject(path));
        var link = view(caller).getAsJsonArray("calls").get(0).getAsJsonObject();
        assertEquals("external", link.get("kind").getAsString());
        assertEquals("clock", link.get("library").getAsString());
        assertEquals(path, link.get("program").getAsString());
        assertEquals(targetId, link.get("file_id").getAsString());
        assertNotEquals(origin.getDomainFile().getFileID(), link.get("file_id").getAsString());
        assertEquals(entry.toString(true), link.get("address").getAsString());
        assertEquals("ReadTicks", ok(functions.decompileFunctionByAddress(link.get("address").getAsString(),
                null, path, 20, true)).get("name").getAsString());
    }

    @Test public void importedThunkLinksTheExactTokenToAnExplicitTargetAddress() throws Exception {
        Program origin = load("/Boot", "e801000000c3c3");
        Program target = load("/Library", "90c3");
        var caller = function(origin, "ReadClock", 0, 6);
        var thunk = function(origin, "ClockStub", 6, 1);
        var destination = function(target, "ReadTicks", 1, 1);
        int tx = origin.startTransaction("Create a native import thunk");
        try {
            var manager = origin.getExternalManager();
            var imported = manager.addExtFunction("clock", "ClockImport",
                    origin.getMinAddress().add(1), SourceType.IMPORTED);
            manager.setExternalPath("clock", target.getDomainFile().getPathname(), true);
            thunk.setThunkedFunction(imported.getFunction());
        } finally { origin.endTransaction(tx, true); }
        var doc = view(caller);
        var link = doc.getAsJsonArray("calls").get(0).getAsJsonObject();
        assertEquals(doc.toString(), "external", link.get("kind").getAsString());
        assertEquals(target.getDomainFile().getPathname(), link.get("program").getAsString());
        assertEquals(target.getDomainFile().getFileID(), link.get("file_id").getAsString());
        assertEquals(destination.getEntryPoint().toString(true), link.get("address").getAsString());
        assertTrue(doc.toString(), link.has("line"));
        String line = doc.get("pseudocode").getAsString().split("\\n")[link.get("line").getAsInt() - 1];
        String token = line.substring(link.get("start").getAsInt(), link.get("end").getAsInt());
        assertTrue(token, token.contains("ClockStub") || token.contains("ClockImport"));
    }

    @Test public void staleCommentOrRenameCannotOverwriteAnotherEdit() throws Exception {
        var function = function(load("/Boot", "90c3"), "ReadTicks", 0, 2);
        String entry = function.getEntryPoint().toString(true);
        var initial = ok(comments.getComment(entry, PATH));
        String id = initial.get("file_id").getAsString();
        String note = "  первая строка\nsecond line  ";
        ok(comments.setComment(entry, note, "eol", PATH, id, ""));
        assertFalse(comments.setComment(entry, "other", "eol", PATH, id, "") instanceof Response.Ok);
        assertFalse(comments.setComment(entry, "other", "eol", PATH, "wrong", note) instanceof Response.Ok);
        assertEquals(note, ok(comments.getComment(entry, PATH)).get("eol").getAsString());
        ok(comments.setComment(entry, "", "eol", PATH, id, note));
        assertTrue(ok(comments.getComment(entry, PATH)).get("eol").isJsonNull());
        assertTrue(functions.renameFunctionByAddress(entry, "ReadClockTicks", PATH, null, id, "Other") instanceof Response.Err);
        assertEquals("ReadTicks", function.getName());
        ok(functions.renameFunctionByAddress(entry, "ReadClockTicks", PATH, null, id, "ReadTicks"));
        assertEquals("ReadClockTicks", function.getName());
        int tx = function.getProgram().startTransaction("test evidence");
        try { function.setComment("BRIAREUS_EVIDENCE_V1:1234"); }
        finally { function.getProgram().endTransaction(tx, true); }
        assertTrue(functions.renameFunctionByAddress(entry, "ReadBoardClock", PATH, null, id, "ReadClockTicks")
                instanceof Response.Err);
        assertTrue(functions.renameFunctionByAddress(entry, "ReadBoardClock", PATH) instanceof Response.Err);
        assertEquals("ReadClockTicks", function.getName());
        assertTrue(comments.setComment(entry, "overwrite", "plate", PATH, id, function.getComment())
                instanceof Response.Err);
        assertEquals("BRIAREUS_EVIDENCE_V1:1234", function.getComment());
    }

    private Response post(String route, Map<String, Object> input) throws Exception {
        var scanner = new AnnotationScanner(provider, functions,
                new SymbolLabelService(provider, new DirectThreadingStrategy()));
        var endpoint = scanner.getEndpoints().stream().filter(e -> route.equals(e.path())).findFirst().orElseThrow();
        return endpoint.handler().handle(Map.of("program", PATH), input);
    }

    private static void rejected(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Err);
        assertTrue(response.toJson(), response.toJson().contains("file identity changed"));
    }

    @Test public void programReplacementRejectsAllGuardedEditsIncludingFallback() throws Exception {
        var stale = load("/Library", "89f8c3").getDomainFile().getFileID();
        Program program = load("/Boot", "89f8c3");
        var original = function(program, "ReadTicks", 0, 3);
        var entry = original.getEntryPoint().toString(true);
        var id = program.getDomainFile().getFileID();
        assertNotEquals(stale, id);
        String prototype = "int ReadTicks(int count)";
        var labels = java.util.List.of(Map.of("name", "OldProgram", "address", entry));
        rejected(post("/create_label", Map.of("name", "OldProgram", "address", entry, "file_id", stale)));
        rejected(post("/create_label", Map.of("labels", labels, "file_id", stale)));
        assertTrue(program.getSymbolTable().getGlobalSymbols("OldProgram").isEmpty());
        rejected(post("/set_function_prototype", Map.of("function_address", entry, "prototype", prototype, "file_id", stale)));
        assertEquals(0, original.getParameterCount());
        ok(post("/set_function_prototype", Map.of("function_address", entry, "prototype", prototype, "file_id", id)));
        var before = original.getPrototypeString(true, true);
        for (String variable : new String[] {"count", "this"})
            rejected(post("/set_variable_type", Map.of("function_address", entry, "new_type", "uint",
                    "variable_name", variable, "file_id", stale)));
        for (boolean individual : new boolean[] {false, true})
            rejected(post("/rename_variables", Map.of("function_address", entry, "file_id", stale,
                    "variable_renames", Map.of("count", "ticks"), "force_individual", individual)));
        assertEquals(before, original.getPrototypeString(true, true));
        ok(post("/create_label", Map.of("address", entry, "name", "VerifiedTarget", "file_id", id)));
        ok(post("/set_variable_type", Map.of("function_address", entry, "variable_name", "count",
                "new_type", "uint", "file_id", id)));
        var renamed = ok(post("/rename_variables", Map.of("function_address", entry, "file_id", id,
                "variable_renames", Map.of("count", "ticks"), "force_individual", true)));
        assertEquals(renamed.toString(), 1, renamed.get("variables_renamed").getAsInt());
        assertEquals("ticks", original.getParameter(0).getName());
        ok(post("/create_label", Map.of("address", entry, "name", "LegacyTarget")));
    }
}
