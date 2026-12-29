package com.xebyte.core;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.listing.Program;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.trace.database.DBTrace;
import ghidra.trace.model.Lifespan;
import ghidra.util.task.TaskMonitor;
import java.nio.ByteBuffer;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public class FunctionTraceEvidenceTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();

    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    @Test public void verifiesSavedEventAtRelocatedInstructionAndRejectsMismatches() throws Exception {
        var project = GhidraProject.createProject(temp.getRoot().getAbsolutePath(), "test-trace", false);
        var builder = new ProgramBuilder("code", ProgramBuilder._X64, "gcc", null);
        try {
            var p = builder.getProgram();
            builder.createMemory(".text", "0x1000", 0x100);
            builder.setBytes("0x1000", "90 c3");
            builder.disassemble("0x1000", 2);
            builder.createFunction("0x1000");
            builder.withTransaction(() -> p.setExecutableSHA256("a".repeat(64)));
            var source = project.getRootFolder().createFile("code", p, TaskMonitor.DUMMY);
            var fn = p.getFunctionManager().getFunctions(true).next();
            var trace = new DBTrace("boot", p.getCompilerSpec(), this);
            try {
                try (var tx = trace.openTransaction("synthetic events")) {
                    var base = trace.getBaseAddressFactory().getDefaultAddressSpace().getAddress(0x4000);
                    var schema = ghidra.trace.model.target.schema.XmlSchemaContext.deserialize("""
                        <context>
                          <schema name="Root" canonical="yes"><element schema="Thread"/></schema>
                          <schema name="Thread"><interface name="Thread"/><interface name="Aggregate"/>
                            <attribute name="Stack" schema="Stack" required="yes" fixed="yes"/></schema>
                          <schema name="Stack" canonical="yes"><interface name="Stack"/><element schema="Frame"/></schema>
                          <schema name="Frame"><interface name="StackFrame"/><attribute name="_pc" schema="ADDRESS"/></schema>
                        </context>""");
                    trace.getObjectManager().createRootObject(schema.getSchema(
                        new ghidra.trace.model.target.schema.TraceObjectSchema.SchemaName("Root")));
                    var thread = trace.getThreadManager().createThread("[1]", 0);
                    trace.getStaticMappingManager().add(new AddressRangeImpl(base, 256), Lifespan.nowOn(0),
                        source.getLocalProjectURL(null), fn.getEntryPoint().toString(true));
                    for (int snap = 0; snap < 3; snap++) {
                        var event = trace.getTimeManager().createSnapshot("stop");
                        event.setEventThread(thread);
                        var frame = trace.getStackManager().getStack(thread, snap, true).getFrame(snap, 0, true);
                        var pc = base.add(snap == 2 ? 20 : 1);
                        frame.setProgramCounter(Lifespan.at(snap), pc);
                        trace.getMemoryManager().putBytes(snap, pc,
                            ByteBuffer.wrap(new byte[]{(byte)(snap == 1 ? 0x90 : 0xc3)}));
                    }
                }
                project.getRootFolder().createFile("boot", trace, TaskMonitor.DUMMY);
            } finally {
                trace.release(this);
            }
            var result = FunctionTraceEvidence.check(project.getProject(), p, fn, "/boot#0");
            assertEquals(result.toString(), true, result.get("verified"));
            assertEquals("c3", result.get("bytes"));
            assertEquals(fn.getEntryPoint().add(1).toString(true), result.get("mapped_pc"));
            for (String invalid : new String[]{"/boot#1","/boot#2","/boot#3","/code#0","/../boot#0","/boot#-1"})
                assertEquals(invalid, false, FunctionTraceEvidence.check(project.getProject(), p, fn, invalid).get("verified"));
            assertFalse(project.getProjectData().getFile("/boot").isOpen());

            var tool = org.mockito.Mockito.mock(ghidra.framework.plugintool.PluginTool.class);
            org.mockito.Mockito.when(tool.getProject()).thenReturn(project.getProject());
            var gui = new FrontEndProgramProvider(tool, this) {
                @Override public Program[] getAllOpenPrograms() { return new Program[] {p}; }
                @Override public Program getProgram(String name) { return p; }
            };
            var manager = org.mockito.Mockito.mock(ghidra.app.services.ProgramManager.class);
            org.mockito.Mockito.when(tool.getService(ghidra.app.services.ProgramManager.class)).thenReturn(manager);
            org.mockito.Mockito.when(manager.getAllOpenPrograms()).thenReturn(new Program[] {p});
            var uds = new MultiToolProgramProvider(Map.of("editor", tool),
                    new java.util.concurrent.atomic.AtomicReference<>("editor"));
            assertEquals(result, FunctionTraceEvidence.check(uds.getProject(), uds.getProgram("/code"), fn, "/boot#0"));
            var docs = new DocumentationHashService(gui, null, null);
            var scripts = new ProgramScriptService(gui, null);
            var snapshot = scripts.projectFunctionSnapshot("/", """
                    {"paths":["/code"],"exclude":[],"after":""}""");
            assertTrue(snapshot.toJson(), snapshot instanceof Response.Ok);
            var original = fn.getName();
            for (String field : List.of("trace_file_id", "event_time_ms")) {
                var old = JsonParser.parseString(JsonHelper.toJson(result)).getAsJsonObject();
                old.addProperty(field, "10");
                var change = traced(old, original, fn.getEntryPoint().toString(), source.getFileID());
                var single = docs.applyFunctionDocumentation(change.toString(), "/code");
                assertTrue(single.toJson(), single instanceof Response.Err && single.toJson().contains("Unverified trace"));
                String body = JsonHelper.toJson(Map.of("request_id", UUID.randomUUID().toString(),
                        "digest", "a".repeat(64), "file_id", source.getFileID(), "expected_applied", List.of(),
                        "finish", false, "items", List.of(change)));
                var batch = scripts.batchFunctionAnnotations("/code", body);
                assertTrue(batch.toJson(), batch instanceof Response.Ok);
                var row = JsonParser.parseString(batch.toJson()).getAsJsonObject().getAsJsonArray("items")
                        .get(0).getAsJsonObject();
                assertEquals(row.toString(), "Unverified trace", row.get("reason").getAsString());
                assertFalse(row.get("applied").getAsBoolean());
                assertTrue(row.get("attempted").getAsBoolean());
                assertEquals(original, fn.getName());
                assertNull(fn.getComment());
            }
            var current = JsonParser.parseString(JsonHelper.toJson(result)).getAsJsonObject();
            var valid = traced(current, original, fn.getEntryPoint().toString(), source.getFileID());
            var accepted = docs.applyFunctionDocumentation(valid.toString(), "/code");
            assertTrue(accepted.toJson(), accepted instanceof Response.Ok);
            assertEquals("executed__TRACED", fn.getName());
        } finally {
            builder.dispose();
            project.close();
        }
    }

    private JsonObject traced(JsonObject proof, String original, String address, String id) {
        String payload = JsonHelper.toJson(Map.of("version", 2, "trace_proof", proof,
                "evidence", Map.of("reference", "/boot#0", "kind", "trace")));
        var item = new JsonObject();
        item.addProperty("index", 0);
        item.addProperty("address", address);
        item.addProperty("target_address", address);
        item.addProperty("source_path", "/code");
        item.addProperty("file_id", id);
        item.addProperty("expected_native_name", original);
        item.addProperty("function_name", "executed__TRACED");
        item.addProperty("trace_reference", "/boot#0");
        item.add("trace_proof", proof);
        item.addProperty("plate_comment", "BRIAREUS_EVIDENCE_V1:" +
                HexFormat.of().formatHex(payload.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        return item;
    }
}
