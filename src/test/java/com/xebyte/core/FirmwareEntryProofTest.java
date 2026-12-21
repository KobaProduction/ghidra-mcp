package com.xebyte.core;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import org.junit.*;
import static org.junit.Assert.*;

public class FirmwareEntryProofTest {
    private ProgramBuilder builder;

    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    @Before public void setup() throws Exception {
        builder=new ProgramBuilder("test-entry-proof",ProgramBuilder._X86,"windows",null);
        builder.createMemory(".text","0x1000",0x400);
        builder.withTransaction(()->builder.getProgram().getMemory().getBlock(".text").setExecute(true));
    }

    @After public void close() { builder.dispose(); }

    private Function function(String address,String code) throws Exception {
        builder.setBytes(address,code);
        builder.disassemble(address,code.split(" ").length);
        builder.createFunction(address);
        return builder.getProgram().getFunctionManager().getFunctionAt(builder.addr(address));
    }

    private Function x64Entry(String prefix, String initializer) throws Exception {
        builder.dispose();
        builder=new ProgramBuilder("test-startup",ProgramBuilder._X64,"windows",null);
        builder.createMemory(".text","0x1000",0x400);
        builder.withTransaction(()->builder.getProgram().getMemory().getBlock(".text").setExecute(true));
        function("0x1100",initializer);
        // Keep the relative call at 0x1004. The conditional jump is after initialization.
        return function("0x1000",prefix+" e8 f7 00 00 00 85 c0 74 01 90 c3");
    }

    @Test public void x64SystemTableMayBeReadOnEitherSideOfTheFirstDirectCall() throws Exception {
        assertTrue(FirmwareUefiTypes.x64StartupTableRead(
            x64Entry("48 83 ec 28","48 8b 42 60 4c 8d 04 24 ff 50 08 c3")));
        assertTrue(FirmwareUefiTypes.x64StartupTableRead(
            x64Entry("48 8b 42 58","48 89 c8 c3")));
    }

    @Test public void x64RequiresUnmodifiedSystemTableAndAnActualPointerLoad() throws Exception {
        for (String code:new String[]{
            "31 d2 48 8b 42 60 c3", // EDX clobbers the incoming pointer
            "48 8d 42 60 c3",       // address calculation
            "48 8b 41 60 c3",       // RCX is not the system table
            "48 8b 42 48 c3",       // different field
            "48 8b 44 ca 60 c3",    // indexed addressing
            "8b 42 60 c3",          // short read
            "75 04 48 8b 42 60 c3"  // conditional path
        }) assertFalse(code,FirmwareUefiTypes.x64StartupTableRead(x64Entry("48 83 ec 28",code)));
        assertFalse(FirmwareUefiTypes.x64StartupTableRead(x64Entry("48 89 ca 90","48 8b 42 60 c3")));
    }

    @Test public void protectedInitializerCannotEstablishTheEntryPrototype() throws Exception {
        var entry=x64Entry("48 83 ec 28","48 8b 42 60 c3");
        var helper=builder.getProgram().getFunctionManager().getFunctionAt(builder.addr("0x1100"));
        builder.withTransaction(()->helper.setSignatureSource(SourceType.USER_DEFINED));
        assertFalse(FirmwareUefiTypes.x64StartupTableRead(entry));
    }

    @Test public void incomingExtraArgumentReadsBlockRefinement() throws Exception {
        assertFalse(FirmwareUefiTypes.x64StartupTableRead(x64Entry("4c 89 c0 90","48 8b 42 60 c3")));
        assertFalse(FirmwareUefiTypes.x64StartupTableRead(x64Entry("48 83 ec 28","48 8b 42 60 44 89 c8 c3")));
        assertFalse(FirmwareUefiTypes.x64StartupTableRead(x64Entry("48 83 ec 28","48 8b 42 60 49 8b 08 c3")));
    }

    @Test public void frameSetupAndLocalVariablesDoNotProveArguments() throws Exception {
        var p=builder.getProgram();
        function("0x1000","55 89 e5 8b 45 fc 8b 45 0c 5d c3");
        var refs=p.getReferenceManager();
        builder.withTransaction(()->{
            refs.addStackReference(builder.addr("0x1003"),1,-8,RefType.READ,SourceType.ANALYSIS);
            refs.addStackReference(builder.addr("0x1006"),1,8,RefType.READ,SourceType.ANALYSIS);
        });
        var list=p.getListing();
        assertFalse(FirmwareUefiTypes.readsIa32EntryArgument(list.getInstructionAt(builder.addr("0x1001"))));
        assertFalse(FirmwareUefiTypes.readsIa32EntryArgument(list.getInstructionAt(builder.addr("0x1003"))));
        assertTrue(FirmwareUefiTypes.readsIa32EntryArgument(list.getInstructionAt(builder.addr("0x1006"))));
    }

    @Test public void jumpingPastZeroIsNotAZeroReturn() throws Exception {
        assertFalse(FirmwareUefiTypes.hasIa32ZeroEpilogue(function("0x1000","85 c9 74 02 31 c0 c3")));
        assertFalse(FirmwareUefiTypes.hasIa32ZeroEpilogue(function("0x1100","85 c9 74 02 31 c0 5e c3")));
        assertFalse(FirmwareUefiTypes.hasIa32ZeroEpilogue(function("0x1200","31 c0 58 c3")));
    }

    @Test public void allPathsMayMergeAtTheZeroingInstruction() throws Exception {
        assertTrue(FirmwareUefiTypes.hasIa32ZeroEpilogue(function("0x1000","85 c9 74 01 90 31 c0 5e c3")));
        assertTrue(FirmwareUefiTypes.hasIa32ZeroEpilogue(function("0x1100","31 c0 c3")));
    }
}
