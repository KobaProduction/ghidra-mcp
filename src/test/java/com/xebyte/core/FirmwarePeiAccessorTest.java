package com.xebyte.core;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.RefType;
import org.junit.BeforeClass;
import org.junit.Test;

import static org.junit.Assert.*;

public class FirmwarePeiAccessorTest {
    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    @Test public void accessorProofRejectsDifferentReturnAndStackCleanup() throws Exception {
        var builder=new ProgramBuilder("pi-accessor-proof",ProgramBuilder._X86,"windows",null);
        try {
            Program p=builder.getProgram();
            builder.createMemory(".text","0x1000",0x200);
            builder.withTransaction(()->p.getMemory().getBlock(".text").setExecute(true));
            String valid="55 89 e5 83 ec 0c 8d 45 f4 89 45 fc 8b 45 fc 0f 01 08 8b 45 f6 8b 40 fc c9 c3";
            String wrong=valid.replace("8b 40 fc","8b 40 f8");
            String cleanup=valid.substring(0,valid.length()-2)+"c2 04 00";
            for(String[] pair:new String[][]{{"0x1000",valid},{"0x1040",wrong},{"0x1080",cleanup}}) {
                builder.setBytes(pair[0],pair[1]);builder.disassemble(pair[0],pair[1].split(" ").length);builder.createFunction(pair[0]);
            }
            assertTrue(FirmwarePeiAccessor.proved(p.getFunctionManager().getFunctionAt(builder.addr("0x1000"))));
            assertFalse(FirmwarePeiAccessor.proved(p.getFunctionManager().getFunctionAt(builder.addr("0x1040"))));
            assertFalse(FirmwarePeiAccessor.proved(p.getFunctionManager().getFunctionAt(builder.addr("0x1080"))));
        }finally{builder.dispose();}
    }

    @Test public void descriptorWithoutTerminatorAtAddressLimitDoesNotWrap() throws Exception {
        var builder=new ProgramBuilder("test-descriptor-limit",ProgramBuilder._X86,"windows",null);
        try {
            var p=builder.getProgram();
            builder.createMemory(".data","0x1000",16);
            builder.setBytes("0x1000","78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc");
            builder.createMemory(".tail","0xfffffff4",12);
            builder.setBytes("0xfffffff4","10 00 00 00 00 10 00 00 00 00 00 00");
            assertTrue(FirmwareServiceEvidence.nativeDescriptors(p,builder.addr("0xfffffff4")).isEmpty());
        } finally { builder.dispose(); }
    }

    @Test public void descriptorListRequiresCompleteTerminationAndRejectsKnownWrites() throws Exception {
        var builder=new ProgramBuilder("ppi-list-proof",ProgramBuilder._X86,"windows",null);
        try {
            Program p=builder.getProgram();
            builder.createMemory(".data","0x1000",0x200);
            builder.setBytes("0x1000","10 00 00 00 40 10 00 00 00 00 00 00 10 00 00 80 50 10 00 00 60 10 00 00");
            builder.setBytes("0x1040","78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc");
            builder.setBytes("0x1050","61 df e4 8b ca 93 d2 11 aa 0d 00 e0 98 03 2b 8c");
            var base=builder.addr("0x1000");
            var rows=FirmwareServiceEvidence.nativeDescriptors(p,base);
            assertEquals(2,rows.size());assertNull(rows.getFirst().interfaceAddress());
            assertEquals(builder.addr("0x1060"),rows.getLast().interfaceAddress());
            builder.setBytes("0x100c","10 00 00 00");
            assertTrue(FirmwareServiceEvidence.nativeDescriptors(p,base).isEmpty());
            builder.setBytes("0x100c","10 00 00 80");
            builder.withTransaction(()->p.getReferenceManager().addMemoryReference(builder.addr("0x1100"),
                builder.addr("0x100c"),RefType.WRITE,SourceType.USER_DEFINED,0));
            assertTrue(FirmwareServiceEvidence.nativeDescriptors(p,base).isEmpty());
        }finally{builder.dispose();}
    }
    @Test public void referencedPointerRunStopsAtUnknownTargetAndKnownWrite() throws Exception {
        var builder=new ProgramBuilder("ppi-slot-run-proof",ProgramBuilder._X86,"windows",null);
        try {
            Program p=builder.getProgram();
            builder.createMemory(".data","0x1000",0x100);
            builder.createMemory(".text","0x2000",0x100);
            builder.withTransaction(()->p.getMemory().getBlock(".text").setExecute(true));
            builder.setBytes("0x1000","00 20 00 00 10 20 00 00 20 20 00 00");
            for(String at:new String[]{"0x2000","0x2010","0x2020"}) {
                builder.setBytes(at,"c3");builder.disassemble(at,1);
            }
            builder.createFunction("0x2000");builder.createFunction("0x2010");
            for(String at:new String[]{"0x1000","0x1004","0x1008"})
                builder.applyDataType(at,new ghidra.program.model.data.PointerDataType(
                    ghidra.program.model.data.VoidDataType.dataType,4));
            builder.withTransaction(()->{
                for(String[] pair:new String[][]{{"0x1000","0x2000"},{"0x1004","0x2010"},{"0x1008","0x2020"}})
                    p.getReferenceManager().addMemoryReference(builder.addr(pair[0]),builder.addr(pair[1]),
                        RefType.DATA,SourceType.USER_DEFINED,0);
            });
            var base=builder.addr("0x1000");
            var run=FirmwareServiceEvidence.referencedPointerRun(p,base);
            assertEquals(2,run.size());
            assertNotEquals(run.get(0).get("target_rva"),run.get(1).get("target_rva"));
            builder.withTransaction(()->p.getReferenceManager().addMemoryReference(builder.addr("0x2000"),
                builder.addr("0x1004"),RefType.WRITE,SourceType.USER_DEFINED,0));
            assertEquals(1,FirmwareServiceEvidence.referencedPointerRun(p,base).size());
            assertNull(p.getFunctionManager().getFunctionAt(builder.addr("0x2020")));
        }finally{builder.dispose();}
    }
}
