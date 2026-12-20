package com.xebyte.core;

import ghidra.base.project.GhidraProject;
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
        } finally {
            builder.dispose();
            project.close();
        }
    }
}
