package com.xebyte.core;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.reloc.Relocation;
import org.junit.BeforeClass;
import org.junit.Test;

import static org.junit.Assert.*;

public class FirmwareWriteEvidenceTest {
    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    @Test public void relativeAbsoluteAndIndirectStoresHaveDifferentEvidence() throws Exception {
        var b=new ProgramBuilder("test-write-origin",ProgramBuilder._X64,"windows",null);
        try {
            var p=b.getProgram();
            b.createMemory(".text","0x1000",0x200);
            b.withTransaction(()->p.getMemory().getBlock(".text").setExecute(true));
            b.setBytes("0x1000","89 05 fa 00 00 00 c3"); // [RIP + disp32]
            b.setBytes("0x1020","89 04 25 00 11 00 00 c3"); // absolute
            b.setBytes("0x1040","89 47 08 c3"); // register + displacement
            b.disassemble("0x1000",7);
            b.disassemble("0x1020",8);
            b.disassemble("0x1040",4);
            var to=b.addr("0x1100");
            var base=p.getImageBase();
            assertEquals("pc_relative",FirmwareWriteEvidence.classify(p,b.addr("0x1000"),to));
            assertEquals("fixed_in_encoding",FirmwareWriteEvidence.classify(p,b.addr("0x1020"),to));
            assertEquals("unresolved",FirmwareWriteEvidence.classify(p,b.addr("0x1040"),to));
            assertEquals("unresolved",FirmwareWriteEvidence.classify(p,b.addr("0x1000"),to.add(1)));
            assertEquals(base,p.getImageBase());
            assertNotNull(FirmwareGuidDiscovery.staticConflict(p,to,16));
            assertEquals(false,FirmwareWriteEvidence.summarize(p,to).get("runtime_target_verified"));
            b.withTransaction(()->p.getRelocationTable().add(b.addr("0x1023"),Relocation.Status.APPLIED,
                1,new long[0],new byte[4],null));
            assertEquals("relocation_present",FirmwareWriteEvidence.classify(p,b.addr("0x1020"),to));
            assertNotNull(FirmwareGuidDiscovery.staticConflict(p,to,16));
        } finally { b.dispose(); }
    }

    @Test public void absoluteIa32WriteAtNonzeroImageBaseRemainsBlocked() throws Exception {
        var b=new ProgramBuilder("test-absolute-ia32",ProgramBuilder._X86,"windows",null);
        try {
            var p=b.getProgram();
            try (var tx=p.openTransaction("synthetic image base")) {
                p.setImageBase(b.addr("0x200000"),true);
            }
            b.createMemory(".text","0x202000",0x200);
            b.withTransaction(()->p.getMemory().getBlock(".text").setExecute(true));
            b.setBytes("0x202000","a3 00 21 20 00 c3");
            b.disassemble("0x202000",6);
            var to=b.addr("0x202100");
            assertEquals("fixed_in_encoding",FirmwareWriteEvidence.classify(p,b.addr("0x202000"),to));
            assertNotNull(FirmwareGuidDiscovery.staticConflict(p,to,16));
            assertEquals(b.addr("0x200000"),p.getImageBase());
        } finally { b.dispose(); }
    }

    @Test public void mappedZeroIsStorageButNotAnAbiArgument() throws Exception {
        for (String language:new String[]{ProgramBuilder._X86,ProgramBuilder._X64}) {
            var b=new ProgramBuilder("test-null-pointer",language,"windows",null);
            try {
                var p=b.getProgram();
                b.createMemory(".header","0x0",0x100);
                var value=new ghidra.program.model.pcode.Varnode(
                    p.getAddressFactory().getConstantSpace().getAddress(0),p.getDefaultPointerSize());
                assertNull(FirmwareServiceEvidence.constantAddress(p,value));
                assertNull(FirmwareServiceEvidence.storageAddress(p,value));
                assertEquals(b.addr("0x0"),FirmwareServiceEvidence.storeTarget(p,value));
            } finally { b.dispose(); }
        }
    }
}
