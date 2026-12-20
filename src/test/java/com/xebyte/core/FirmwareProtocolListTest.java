package com.xebyte.core;

import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import org.junit.Test;
import static org.junit.Assert.assertEquals;

public class FirmwareProtocolListTest {
    private final AddressSpace constants =
        new GenericAddressSpace("const", 64, AddressSpace.TYPE_CONSTANT, 0);

    private int count(int width, long... values) {
        Varnode[] inputs = new Varnode[values.length];
        for (int i = 0; i < inputs.length; i++) {
            inputs[i] = new Varnode(constants.getAddress(values[i]), 8);
        }
        return FirmwareServiceEvidence.protocolCount(
            new PcodeOp(constants.getAddress(1), 0, PcodeOp.CALLIND, inputs), width);
    }

    @Test public void acceptsMarkersAndMultiplePairs() {
        assertEquals(1, count(8, 1, 2, 3, 0, 0));
        assertEquals(3, count(8, 1, 2, 3, 4, 5, 0, 7, 8, 0));
    }

    @Test public void rejectsTruncatedOrAmbiguousLists() {
        assertEquals(0, count(8, 1, 2, 0));
        assertEquals(0, count(8, 1, 2, 3, 4));
        assertEquals(0, count(8, 1, 2, 3, 4, 5));
        assertEquals(0, count(8, 1, 2, 3, 4, 0, 6, 0));
        assertEquals(0, count(4, 1, 2, 3, 4, 0));
        long[] oversized = new long[37];
        java.util.Arrays.fill(oversized, 0, 36, 1L);
        assertEquals(0, count(8, oversized));
    }

    private boolean fits(String kind, Object... observations) {
        String text=JsonHelper.toJson(JsonHelper.mapOf("kind",kind,"observations",observations));
        return FirmwareServiceEvidence.fitsCallBudget(text,text.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
    }

    @Test public void groupedRecordsKeepIndividualUtf8Limits() {
        String kind="typed_static_service_call_list";
        var small=java.util.Map.of("data","a".repeat(9000));
        var oversized=java.util.Map.of("data","я".repeat(8200));
        org.junit.Assert.assertTrue(fits(kind,small,small));
        org.junit.Assert.assertFalse(fits(kind,small,oversized));
        org.junit.Assert.assertFalse(fits("typed_static_service_call",small,small));
        Object[] rows=new Object[17];
        java.util.Arrays.fill(rows,small);
        org.junit.Assert.assertFalse(fits(kind,rows));
        org.junit.Assert.assertTrue(fits(kind,java.util.Arrays.copyOf(rows,16)));
        long[] valid=new long[35];
        java.util.Arrays.fill(valid,0,34,1L);
        assertEquals(16,count(8,valid));
    }
}
