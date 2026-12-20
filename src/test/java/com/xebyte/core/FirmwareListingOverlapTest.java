package com.xebyte.core;

import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import org.junit.BeforeClass;
import org.junit.Test;
import static org.junit.Assert.*;

public class FirmwareListingOverlapTest {
    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    @Test public void isolatedInstructionsRemainUntouchedAndRequireEvidence() throws Exception {
        var b=new ProgramBuilder("test-isolated-range",ProgramBuilder._X86,"windows",null);
        try {
            var p=b.getProgram();
            b.createMemory(".text","0x1000",0x200);
            b.withTransaction(()->p.getMemory().getBlock(".text").setExecute(true));
            b.setBytes("0x1000","90 c3");
            b.disassemble("0x1000",2);
            var start=b.addr("0x1000");
            assertTrue(FirmwareGuidDiscovery.isolatedRange(p,start,16,false));
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start,16,true));
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start,1,false));
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start.add(1),16,false));
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start,25,false));
            assertNotNull(p.getListing().getInstructionAt(start));
            b.createFunction("0x1000");
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start,16,false));
        } finally { b.dispose(); }
    }

    @Test public void rejectsFlowTargetsWritesAndTruncatedRanges() throws Exception {
        var b=new ProgramBuilder("test-protected-range",ProgramBuilder._X86,"windows",null);
        try {
            var p=b.getProgram();
            b.createMemory(".text","0x1000",0x200);
            var start=b.addr("0x1000");
            b.withTransaction(()->{
                p.getReferenceManager().addMemoryReference(b.addr("0x1100"),start.add(7),
                    RefType.WRITE,SourceType.USER_DEFINED,0);
                p.getReferenceManager().addMemoryReference(b.addr("0x1104"),start.add(32),
                    RefType.UNCONDITIONAL_JUMP,SourceType.ANALYSIS,0);
            });
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start,16,false));
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,start.add(32),12,false));
            assertFalse(FirmwareGuidDiscovery.isolatedRange(p,b.addr("0x11fc"),16,false));
        } finally { b.dispose(); }
    }
}
