package com.xebyte.core;

import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.pcode.PcodeOp;

import java.util.Map;
import java.util.TreeMap;

/** Describe the encoding of a conflicting write, never its runtime destination.
 * A fixed operand can still be relocated by a loader. No result here permits
 * clearing a reference, rebasing a program or accepting a mutable GUID. */
final class FirmwareWriteEvidence {
    private static final int MAX_WRITES=16;

    // Require one unambiguous memory destination in native instruction p-code.
    // Register-based stores and multiple destinations need additional evidence.
    private static Address destination(PcodeOp[] ops,AddressSpace space) {
        Address result=null;
        for (var op:ops) {
            Address target;
            if (op.getOpcode()==PcodeOp.STORE) {
                if (op.getNumInputs()!=3 || !op.getInput(0).isConstant() ||
                    (int)op.getInput(0).getOffset()!=space.getSpaceID() ||
                    !op.getInput(1).isConstant()) return null;
                target=space.getAddress(op.getInput(1).getOffset());
            } else {
                var out=op.getOutput();
                if (out==null || !out.isAddress()) continue;
                target=out.getAddress();
                if (!target.getAddressSpace().equals(space)) return null;
            }
            if (result!=null) return null;
            result=target;
        }
        return result;
    }

    static String classify(Program p,Address from,Address to) {
        var space=p.getAddressFactory().getDefaultAddressSpace();
        if (!space.equals(from.getAddressSpace()) || !space.equals(to.getAddressSpace()) ||
            space.getAddressableUnitSize()!=1) return "unresolved";
        var ins=p.getListing().getInstructionAt(from);
        if (ins==null || ins.isLengthOverridden() || ins.isInDelaySlot()) return "unresolved";
        try {
            var span=new AddressSet(from,ins.getMaxAddress());
            if (p.getRelocationTable().getRelocations(span).hasNext()) return "relocation_present";
            if (!to.equals(destination(ins.getPcode(false),space))) return "unresolved";
            // Re-evaluate the exact instruction bytes at another aligned PC.
            // Nothing is written to the listing or the memory map.
            long delta=ins.getLength();
            if (delta<=0 || delta%p.getLanguage().getInstructionAlignment()!=0) return "unresolved";
            var pc=from.addNoWrap(delta);
            var buffer=new ByteMemBufferImpl(pc,ins.getBytes(),p.getLanguage().isBigEndian());
            var shifted=new PseudoInstruction(p.getAddressFactory(),pc,ins.getPrototype(),buffer,ins);
            if (shifted.getLength()!=ins.getLength()) return "unresolved";
            var moved=destination(shifted.getPcode(false),space);
            if (to.equals(moved)) return "fixed_in_encoding";
            if (to.addNoWrap(delta).equals(moved)) return "pc_relative";
        } catch (Exception unsupported) {
            // An unsupported decode or address overflow must not break discovery.
        }
        return "unresolved";
    }

    static Map<String,Object> summarize(Program p,Address start) {
        var counts=new TreeMap<String,Integer>();
        int visited=0,writes=0;
        boolean bounded=false;
        outer: for (int i=0;i<16;i++) {
            var target=start.add(i);
            for (var ref:p.getReferenceManager().getReferencesTo(target)) {
                if (++visited>4096) { bounded=true; break outer; }
                if (!ref.getReferenceType().isWrite()) continue;
                if (writes>=MAX_WRITES) { bounded=true; break outer; }
                counts.merge(classify(p,ref.getFromAddress(),target),1,Integer::sum);
                writes++;
            }
        }
        if (counts.isEmpty()) return Map.of();
        return JsonHelper.mapOf("image_base",p.getImageBase().toString(),"counts",counts,
            "bounded",bounded,"runtime_target_verified",false);
    }

    private FirmwareWriteEvidence() {}
}
