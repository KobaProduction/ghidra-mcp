package com.xebyte.core;

import com.xebyte.headless.DirectThreadingStrategy;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import org.junit.*;
import java.io.File;
import java.util.Map;
import static org.junit.Assert.*;

public class CallSiteRecoveryTest {
    private ProgramBuilder b;
    private Program p;
    private FunctionService functions;
    private XrefCallGraphService graph;
    private AnalysisService recovery;

    @BeforeClass public static void initialize() throws Exception {
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        Assume.assumeTrue(install != null && !install.isBlank());
        if (!Application.isInitialized()) {
            var config = new HeadlessGhidraApplicationConfiguration();
            config.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(install)), config);
        }
    }

    @Before public void setup() throws Exception {
        b = new ProgramBuilder("test-call-site", ProgramBuilder._X86, "gcc", null);
        p = b.getProgram();
        b.createMemory(".text", "0x1000", 0x300);
        b.withTransaction(() -> p.getMemory().getBlock(".text").setExecute(true));
        b.setBytes("0x1100", "c3");
        b.disassemble("0x1100", 1);
        b.createFunction("0x1100");
        var provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(p);
        var tx = new DirectThreadingStrategy();
        functions = new FunctionService(provider, tx);
        graph = new XrefCallGraphService(provider, tx);
        recovery = new AnalysisService(provider, tx, functions);
    }

    @After public void close() { if (b != null) b.dispose(); }

    private Map<?,?> ok(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return (Map<?,?>)((Response.Ok)response).data();
    }

    private void call(int from, int to) {
        p.getReferenceManager().addMemoryReference(b.addr("0x" + Integer.toHexString(from)),
            b.addr("0x" + Integer.toHexString(to)), ghidra.program.model.symbol.RefType.COMPUTED_CALL,
            SourceType.ANALYSIS, 0);
    }

    @Test public void resumeBeyondSampleLimitEvenWithinOneSite() throws Exception {
        b.withTransaction(() -> {
            for (int i = 0; i < 128; i++) call(0x1000 + i, 0x1100);
            call(0x107f, 0x1110);
            call(0x1100, 0x1110); // Already owned by a function.
            call(0x1200, 0x1100);
        });
        assertEquals(true, ok(graph.getFullCallGraph("edges", 1, "")).get("unresolved_calls_truncated"));
        var first = ok(graph.getFullCallGraph("unresolved_calls", 128, "", ""));
        assertEquals(128, ((java.util.List<?>)first.get("unresolved_calls")).size());
        assertEquals(false, first.get("complete"));
        String cursor = (String)first.get("next_cursor");
        var last = ok(graph.getFullCallGraph("unresolved_calls", 2, "", cursor));
        assertEquals(true, last.get("complete"));
        assertFalse(last.containsKey("next_cursor"));
        var rows = (java.util.List<?>)last.get("unresolved_calls");
        assertEquals(2, rows.size());
        assertEquals("0000107f", ((Map<?,?>)rows.getFirst()).get("call_site"));
        assertEquals("00001110", ((Map<?,?>)rows.getFirst()).get("target_address"));
        assertEquals("00001200", ((Map<?,?>)rows.getLast()).get("call_site"));
        b.withTransaction(() -> call(0x1201, 0x1100));
        assertTrue(graph.getFullCallGraph("unresolved_calls", 2, "", cursor) instanceof Response.Err);
    }

    @Test public void emptyBudgetPageResumesAndInvalidRequestsFailClosed() throws Exception {
        b.withTransaction(() -> {
            call(0x1100, 0x1110);
            call(0x1200, 0x1100);
        });
        var empty = ok(CallSiteGaps.page(p, 1, "", 1));
        assertEquals(false, empty.get("complete"));
        assertEquals(java.util.List.of(), empty.get("unresolved_calls"));
        String cursor = (String)empty.get("next_cursor");
        var rest = ok(CallSiteGaps.page(p, 1, cursor, 1));
        assertEquals(true, rest.get("complete"));
        assertTrue(rest.get("unresolved_calls").toString().contains("1200"));
        assertTrue(graph.getFullCallGraph("edges", 1, "", cursor) instanceof Response.Err);
        assertTrue(graph.getFullCallGraph("unresolved_calls", 1, "", "bad") instanceof Response.Err);
        assertTrue(graph.getFullCallGraph("unresolved_calls", 0, "", "") instanceof Response.Err);
        assertTrue(graph.getFullCallGraph("unresolved_calls", 1001, "", "") instanceof Response.Err);
    }

    @Test public void graphEdgeLimitOnlyTruncatesOnAnotherDistinctEdge() throws Exception {
        b.setBytes("0x1000", "e8 fb 00 00 00 e8 f6 00 00 00 c3");
        b.disassemble("0x1000", 11);
        b.createFunction("0x1000");
        assertEquals(false, ok(graph.getFullCallGraph("json_edges", 1, "")).get("edges_truncated"));
        b.setBytes("0x1200", "e8 fb fe ff ff c3");
        b.disassemble("0x1200", 6);
        b.createFunction("0x1200");
        for (String format : java.util.List.of("json_edges", "edges", "dot", "mermaid", "adjacency")) {
            assertEquals(true, ok(graph.getFullCallGraph(format, 1, "")).get("edges_truncated"));
            assertEquals(false, ok(graph.getFullCallGraph(format, 2, "")).get("edges_truncated"));
        }
    }

    private void fragment() throws Exception {
        b.setBytes("0x1000", "90 e8 fa 00 00 00 c3");
        b.disassemble("0x1000", 7);
        b.createFunction("0x1000");
        var partial = new AddressSet(b.addr("0x1000"));
        partial.add(b.addr("0x1006"));
        try (var tx = p.openTransaction("fragment")) {
            p.getFunctionManager().getFunctionAt(b.addr("0x1000")).setBody(partial);
        }
    }

    @Test public void gapIsVisibleButNeverAnInventedEdge() throws Exception {
        fragment();
        var incoming = ok(graph.getFunctionCallers("", "0x1100", 0, 100, ""));
        assertEquals(0, incoming.get("total"));
        assertTrue(incoming.get("unresolved_calls").toString().contains("1001"));
        assertTrue(ok(graph.getFunctionCallees("", "0x1000", 0, 100, ""))
            .get("unresolved_calls").toString().contains("1001"));
        assertTrue(ok(graph.getFunctionCallGraph("", "0x1100", 1, "callers", ""))
            .get("unresolved_calls").toString().contains("1001"));
        assertTrue(ok(graph.getFullCallGraph("json_edges", 100, ""))
            .get("unresolved_calls").toString().contains("1001"));
        assertEquals(2, ok(functions.disassembleFunction("0x1000", "")).get("count"));
        assertEquals("candidate", ok(recovery.recoverCallSite("0x1001", "0x1000", "", true, "")).get("state"));
        assertNull(p.getFunctionManager().getFunctionContaining(b.addr("0x1001")));
        assertEquals("extended", ok(recovery.recoverCallSite("0x1001", "0x1000", "", false, "")).get("state"));
        assertEquals("already_owned", ok(recovery.recoverCallSite("0x1001", "0x1000", "", false, "")).get("state"));
        assertEquals(1, ok(graph.getFunctionCallers("", "0x1100", 0, 100, "")).get("total"));
        assertEquals(1, ok(graph.getFunctionCallGraph("", "0x1100", 1, "callers", "")).get("count"));
        assertEquals(3, ok(functions.disassembleFunction("0x1000", "")).get("count"));
    }

    @Test public void independentDirectCallAllowsNewCallerWithoutExtendingNeighbour() throws Exception {
        b.setBytes("0x1000", "e8 0b 00 00 00 c3");
        b.setBytes("0x1010", "90 e8 ea 00 00 00 c3");
        b.disassemble("0x1010", 7);
        b.disassemble("0x1000", 6);
        b.createFunction("0x1000");
        var manager = p.getFunctionManager();
        b.withTransaction(() -> manager.removeFunction(b.addr("0x1010")));
        var original = new AddressSet(manager.getFunctionAt(b.addr("0x1000")).getBody());
        assertEquals("candidate", ok(recovery.recoverCallSite("0x1011", "0x1010", "", true, "")).get("state"));
        assertNull(manager.getFunctionContaining(b.addr("0x1011")));
        assertEquals("created", ok(recovery.recoverCallSite("0x1011", "0x1010", "", false, "")).get("state"));
        assertEquals(b.addr("0x1010"), manager.getFunctionContaining(b.addr("0x1011")).getEntryPoint());
        assertTrue(original.hasSameAddresses(manager.getFunctionAt(b.addr("0x1000")).getBody()));
    }

    private void shifted(boolean reachable) throws Exception {
        // A missing IMUL, with the last three immediate bytes initially decoded as NOPs.
        b.setBytes("0x1000", "90 69 c0 14 90 90 90 " + (reachable ? "90" : "c3") + " e8 f3 00 00 00 c3");
        b.disassemble("0x1000", 1, false);
        b.disassemble("0x1004", 10);
        try (var tx = p.openTransaction("seed")) {
            p.getFunctionManager().createFunction(null, b.addr("0x1000"),
                new AddressSet(b.addr("0x1000")), SourceType.ANALYSIS);
        }
    }

    @Test public void recomputesOnlyProvenFallthrough() throws Exception {
        shifted(true);
        assertEquals("requires_redecode", ok(recovery.recoverCallSite("0x1008","0x1000","0x1001",true,"")).get("state"));
        assertNull(p.getListing().getInstructionAt(b.addr("0x1001")));
        assertEquals("extended", ok(recovery.recoverCallSite("0x1008","0x1000","0x1001",false,"")).get("state"));
        assertEquals("IMUL", p.getListing().getInstructionAt(b.addr("0x1001")).getMnemonicString());
        assertEquals(1, ok(graph.getFunctionCallers("", "0x1100", 0, 100, "")).get("total"));
    }

    @Test public void unreachableCallRollsBackRealignment() throws Exception {
        shifted(false);
        assertTrue(recovery.recoverCallSite("0x1008","0x1000","0x1001",false,"") instanceof Response.Err);
        assertNull(p.getListing().getInstructionAt(b.addr("0x1001")));
        assertNotNull(p.getListing().getInstructionAt(b.addr("0x1004")));
        assertNull(p.getFunctionManager().getFunctionContaining(b.addr("0x1008")));
    }

    @Test public void repairsTwoExplicitWindowsAtomicallyAndPreservesEvidence() throws Exception {
        b.setBytes("0x1000", "90 e8 fa 00 00 00 90 69 c0 14 90 90 90 90 e8 ed 00 00 00 c3");
        b.disassemble("0x1000", 1, false);
        b.disassemble("0x1006", 1, false);
        b.disassemble("0x100a", 10);
        var marks = p.getBookmarkManager();
        var refs = p.getReferenceManager();
        try (var tx = p.openTransaction("seed gaps")) {
            var partial = new AddressSet(b.addr("0x1000"));
            partial.add(b.addr("0x1006"));
            p.getFunctionManager().createFunction(null, b.addr("0x1000"), partial, SourceType.ANALYSIS);
            marks.setBookmark(b.addr("0x1007"), BookmarkType.ERROR, "Bad Instruction",
                "Failed to disassemble at " + b.addr("0x1007") + " due to conflicting instruction at 0000100a");
            marks.setBookmark(b.addr("0x100a"), BookmarkType.ANALYSIS, "Found Code",
                "Found code from operand reference");
            refs.addMemoryReference(b.addr("0x1100"), b.addr("0x100a"),
                ghidra.program.model.symbol.RefType.DATA, SourceType.ANALYSIS, 0);
        }
        String both = "0x1001,0x1007";
        assertTrue(recovery.recoverCallSite("0x100e","0x1000","0x1007",false,"") instanceof Response.Err);
        assertNull(p.getListing().getInstructionAt(b.addr("0x1007")));
        assertNotNull(marks.getBookmark(b.addr("0x1007"), BookmarkType.ERROR, "Bad Instruction"));
        var result = ok(recovery.recoverCallSite("0x100e","0x1000",both,true,""));
        assertEquals(1, result.get("decode_errors"));
        assertEquals(1, result.get("direct_calls"));
        assertNull(p.getListing().getInstructionAt(b.addr("0x1001")));
        assertEquals("extended", ok(recovery.recoverCallSite("0x100e","0x1000",both,false,"")).get("state"));
        assertNull(marks.getBookmark(b.addr("0x1007"), BookmarkType.ERROR, "Bad Instruction"));
        assertNotNull(marks.getBookmark(b.addr("0x100a"), BookmarkType.ANALYSIS, "Found Code"));
        assertNotNull(refs.getReference(b.addr("0x1100"), b.addr("0x100a"), 0));
        assertEquals("CALL", p.getListing().getInstructionAt(b.addr("0x1001")).getMnemonicString());
    }

    private void splitJump(boolean aligned) throws Exception {
        b.setBytes("0x1000", "75 02 eb " + (aligned ? "05" : "04") +
            " 0d 00 20 00 00 50 53 90 e8 ef 00 00 00 c3");
        b.disassemble("0x1000", 4);
        b.disassemble("0x1005", 2);
        b.disassemble("0x1008", 10);
        try (var tx = p.openTransaction("seed conflict")) {
            var partial = new AddressSet(b.addr("0x1000"), b.addr("0x1003"));
            partial.add(b.addr("0x1008"), b.addr("0x100a"));
            p.getFunctionManager().createFunction(null, b.addr("0x1000"), partial, SourceType.ANALYSIS);
        }
    }

    @Test public void sameCallerJumpsConfirmBothNewBoundaries() throws Exception {
        splitJump(true);
        assertEquals("extended", ok(recovery.recoverCallSite("0x100c","0x1000","0x1004",false,"")).get("state"));
        assertEquals("OR", p.getListing().getInstructionAt(b.addr("0x1004")).getMnemonicString());
        assertEquals("PUSH", p.getListing().getInstructionAt(b.addr("0x1009")).getMnemonicString());
        assertNotNull(p.getFunctionManager().getFunctionContaining(b.addr("0x100c")));
    }

    @Test public void rejectsJumpToInteriorOfNewInstruction() throws Exception {
        splitJump(false);
        assertTrue(recovery.recoverCallSite("0x100c","0x1000","0x1004",false,"") instanceof Response.Err);
        assertNull(p.getListing().getInstructionAt(b.addr("0x1004")));
    }

    @Test public void rejectsUserBookmarksAndRepeatedWindows() throws Exception {
        shifted(true);
        assertTrue(recovery.recoverCallSite("0x1008","0x1000","1001,1001",false,"") instanceof Response.Err);
        b.withTransaction(() -> p.getBookmarkManager().setBookmark(b.addr("0x1004"),
            BookmarkType.NOTE, "Bad Instruction", "keep"));
        assertTrue(recovery.recoverCallSite("0x1008","0x1000","1001",false,"") instanceof Response.Err);
        assertNull(p.getListing().getInstructionAt(b.addr("0x1001")));
    }

    @Test public void preservesCommentAndRejectsSpeculation() throws Exception {
        shifted(true);
        b.withTransaction(() -> p.getListing().setComment(b.addr("0x1004"), CommentType.EOL, "keep"));
        assertTrue(recovery.recoverCallSite("0x1008","0x1000","0x1001",false,"") instanceof Response.Err);
        assertEquals("keep", p.getListing().getComment(CommentType.EOL, b.addr("0x1004")));
        assertTrue(recovery.recoverCallSite("0x1008","0x1007","",false,"") instanceof Response.Err);
    }
}
