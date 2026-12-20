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
