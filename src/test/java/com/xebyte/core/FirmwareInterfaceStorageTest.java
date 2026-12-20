package com.xebyte.core;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

/** Storage destinations are not evidence of initialized source bytes. */
public class FirmwareInterfaceStorageTest {
    private final Program program=mock(Program.class);
    private final AddressFactory factory=mock(AddressFactory.class);
    private final AddressSpace ram=mock(AddressSpace.class);
    private final Address address=mock(Address.class);
    private final Memory memory=mock(Memory.class);
    private final MemoryBlock block=mock(MemoryBlock.class);
    private final AddressSetView initialized=mock(AddressSetView.class);
    private final Varnode constant=mock(Varnode.class);

    @Before public void setup(){
        when(program.getDefaultPointerSize()).thenReturn(8);
        when(program.getAddressFactory()).thenReturn(factory);
        when(factory.getDefaultAddressSpace()).thenReturn(ram);
        when(ram.getAddress(0x1080L)).thenReturn(address);
        when(program.getMemory()).thenReturn(memory);
        when(memory.getBlock(address)).thenReturn(block);
        when(memory.getLoadedAndInitializedAddressSet()).thenReturn(initialized);
        when(block.isLoaded()).thenReturn(true);
        when(constant.getSize()).thenReturn(8);
        when(constant.isConstant()).thenReturn(true);
        when(constant.getOffset()).thenReturn(0x1080L);
    }

    @Test public void mappedUninitializedTableIsAStorageDestinationNotReadablePointerEvidence(){
        assertSame(address,FirmwareServiceEvidence.storageAddress(program,constant));
        assertNull(FirmwareServiceEvidence.constantAddress(program,constant));
        when(initialized.contains(address)).thenReturn(true);
        assertSame(address,FirmwareServiceEvidence.constantAddress(program,constant));
    }

    @Test public void mappedImageHeaderDoesNotTurnNullArgumentsIntoPointers(){
        when(constant.getOffset()).thenReturn(0L);
        when(ram.getAddress(0L)).thenReturn(address);
        when(initialized.contains(address)).thenReturn(true);
        assertSame(address,FirmwareServiceEvidence.storeTarget(program,constant));
        assertNull(FirmwareServiceEvidence.constantAddress(program,constant));
        assertNull(FirmwareServiceEvidence.storageAddress(program,constant));
    }

    @Test public void invalidStorageSpacesCannotSupplyAConstructedInterface(){
        when(block.isOverlay()).thenReturn(true);
        when(initialized.contains(address)).thenReturn(true);
        assertNull(FirmwareServiceEvidence.constantAddress(program,constant));
        assertNull(FirmwareServiceEvidence.storageAddress(program,constant));
        when(block.isOverlay()).thenReturn(false);
        when(block.isExternalBlock()).thenReturn(true);
        assertNull(FirmwareServiceEvidence.constantAddress(program,constant));
        assertNull(FirmwareServiceEvidence.storageAddress(program,constant));
        when(block.isExternalBlock()).thenReturn(false);
        when(block.isLoaded()).thenReturn(false);
        assertNull(FirmwareServiceEvidence.storageAddress(program,constant));
        when(memory.getBlock(address)).thenReturn(null);
        assertNull(FirmwareServiceEvidence.storageAddress(program,constant));
    }

    @Test public void onlyPointerWidthAndConcreteCopyChainsAreAccepted(){
        Varnode copy=mock(Varnode.class);
        PcodeOp def=mock(PcodeOp.class);
        when(copy.getSize()).thenReturn(8);
        when(copy.getDef()).thenReturn(def);
        when(def.getOpcode()).thenReturn(PcodeOp.COPY);
        when(def.getNumInputs()).thenReturn(1);
        when(def.getInput(0)).thenReturn(constant);
        assertSame(address,FirmwareServiceEvidence.storageAddress(program,copy));
        when(def.getOpcode()).thenReturn(PcodeOp.LOAD);
        assertNull(FirmwareServiceEvidence.storageAddress(program,copy));
        when(def.getOpcode()).thenReturn(PcodeOp.CAST);
        when(constant.getSize()).thenReturn(4);
        assertNull(FirmwareServiceEvidence.storageAddress(program,copy));
        assertNull(FirmwareServiceEvidence.storageAddress(program,constant));
    }

    @Test public void nativeZeroBasePointerExpressionDoesNotPermitArbitraryArithmetic(){
        Varnode expr=mock(Varnode.class);
        Varnode base=mock(Varnode.class);
        PcodeOp def=mock(PcodeOp.class);
        when(expr.getSize()).thenReturn(8);
        when(expr.getDef()).thenReturn(def);
        when(base.isConstant()).thenReturn(true);
        when(base.getSize()).thenReturn(8);
        when(def.getOpcode()).thenReturn(PcodeOp.PTRSUB);
        when(def.getNumInputs()).thenReturn(2);
        when(def.getInput(0)).thenReturn(base);
        when(def.getInput(1)).thenReturn(constant);
        assertSame(address,FirmwareServiceEvidence.storageAddress(program,expr));
        when(base.getOffset()).thenReturn(1L);
        assertNull(FirmwareServiceEvidence.storageAddress(program,expr));
    }
}
