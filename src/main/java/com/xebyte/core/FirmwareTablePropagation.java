package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.*;
import ghidra.util.task.TaskMonitor;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Map;
import java.util.TreeMap;

/**
 * Bounded adapter pass over Ghidra's native decompiler SSA. Only copies of
 * verified entry parameters and loads of exact fields of their verified
 * service-table structures are propagated. No general pointer inference.
 */
final class FirmwareTablePropagation {
    private static final int MAX_OPS=32_768, MAX_TARGETS=128, MAX_DEPTH=16;
    private static final String SYSTEM="/UefiSpec.h/EFI_SYSTEM_TABLE";
    private static final String BOOT="/UefiSpec.h/EFI_BOOT_SERVICES";
    private static final String RUNTIME="/UefiSpec.h/EFI_RUNTIME_SERVICES";
    private static final String PEI="/PiPeiCis.h/EFI_PEI_SERVICES";
    private record Origin(DataType type, String proof) {}
    private record Slot(Address address, Address write, Origin origin) {}

    private static DataType unwrap(DataType t) { return FirmwareServiceEvidence.unwrap(t); }
    private static boolean accepted(DataType t, int width) {
        if (t==null || t.getLength()!=width) return false;
        if (!(unwrap(t) instanceof Pointer ptr)) return false;
        DataType target=ptr.getDataType();
        if (target==null) return false;
        if (java.util.Set.of(SYSTEM,BOOT,RUNTIME,PEI).contains(target.getPathName())) return true;
        return unwrap(target) instanceof Pointer nested && nested.getDataType()!=null
            && PEI.equals(nested.getDataType().getPathName()) && target.getLength()==width;
    }

    private static boolean ram(Program p,Varnode space) {
        return space.isConstant() &&
            (int)space.getOffset()==p.getAddressFactory().getDefaultAddressSpace().getSpaceID();
    }

    /** Follow native SSA definitions back to the verified parameter, not a
     * type guessed by decompiler propagation or a coincidentally named global. */
    private static Origin trace(Program p, Function entry,Varnode v,int depth) {
        int n=p.getDefaultPointerSize();
        if (v==null || v.getSize()!=n || depth>MAX_DEPTH) return null;
        if (v.isInput() && v.getHigh() instanceof HighParam && entry.getParameterCount()>1) {
            var parameter=entry.getParameter(1);
            var storage=parameter.getVariableStorage().getVarnodes();
            // The high-level argument slot can be renumbered when an
            // earlier parameter is unused. Anchor to the native ABI storage.
            if(storage.length==1 && storage[0].getAddress().equals(v.getAddress()) &&
                    storage[0].getSize()==v.getSize()) {
                var t=parameter.getDataType();
                return accepted(t,n)?new Origin(t,"entry_parameter_1"):null;
            }
        }
        var def=v.getDef();
        if (def==null) return null;
        if ((def.getOpcode()==PcodeOp.COPY || def.getOpcode()==PcodeOp.CAST) && def.getNumInputs()==1)
            return trace(p,entry,def.getInput(0),depth+1);
        if (def.getOpcode()!=PcodeOp.LOAD || def.getNumInputs()!=2 || !ram(p,def.getInput(0))) return null;
        Varnode location=def.getInput(1);
        if (location==null || location.getSize()!=n) return null;
        long offset=0;
        var addressDef=location.getDef();
        if (addressDef!=null && (addressDef.getOpcode()==PcodeOp.PTRSUB || addressDef.getOpcode()==PcodeOp.INT_ADD)
                && addressDef.getNumInputs()==2 && addressDef.getInput(1).isConstant()) {
            offset=addressDef.getInput(1).getOffset();
            if (offset<0 || offset>4096) return null;
            location=addressDef.getInput(0);
        }
        Origin base=trace(p,entry,location,depth+1);
        if (base==null || !(unwrap(base.type()) instanceof Pointer pointer)) return null;
        DataType pointee=pointer.getDataType();
        if (offset==0 && accepted(pointee,n))
            return new Origin(pointee,base.proof()+"/dereference");
        if (!(unwrap(pointee) instanceof Structure structure) || !SYSTEM.equals(pointee.getPathName())) return null;
        var field=structure.getComponentAt((int)offset);
        if (field==null || field.getOffset()!=offset || field.getLength()!=n ||
                !java.util.Set.of("BootServices","RuntimeServices").contains(field.getFieldName()) ||
                !accepted(field.getDataType(),n)) return null;
        return new Origin(field.getDataType(),base.proof()+"/"+field.getFieldName());
    }

    private static Address destination(Program p,PcodeOp op) {
        if (op.getOpcode()==PcodeOp.STORE && op.getNumInputs()==3 && ram(p,op.getInput(0)))
            return FirmwareServiceEvidence.storeTarget(p,op.getInput(1));
        var out=op.getOutput();
        if ((op.getOpcode()==PcodeOp.COPY || op.getOpcode()==PcodeOp.LOAD) && out!=null &&
                out.isAddress() && out.getSize()==p.getDefaultPointerSize() &&
                out.getAddress().getAddressSpace().equals(p.getAddressFactory().getDefaultAddressSpace()))
            return out.getAddress();
        return null;
    }

    private static String slotState(Program p,Slot s) {
        var address=s.address();int n=p.getDefaultPointerSize();
        var block=p.getMemory().getBlock(address);
        if (block==null || block.isExecute() || !block.isLoaded() || !block.isInitialized() ||
                !block.isWrite() || block.isOverlay() || block.isExternalBlock() ||
                block.getEnd().subtract(address)<n-1) return "blocked";
        // Require an explicit native write/data reference at the very
        // instruction from which SSA obtained this assignment.
        boolean found=false;
        for(var ref:p.getReferenceManager().getReferencesFrom(s.write()))
            if(ref.isMemoryReference() && ref.getReferenceType().isWrite() &&
                    address.equals(ref.getToAddress())) found=true;
        if(!found) return "blocked";
        // A later reference to an interior byte invalidates the pointer even
        // after its type was saved. Only the original full-width store is allowed.
        int checked=0;
        for (int i=0;i<n;i++) {
            var a=address.add(i);
            if (p.getSymbolTable().isExternalEntryPoint(a) ||
                p.getListing().getInstructionContaining(a)!=null ||
                p.getFunctionManager().getFunctionContaining(a)!=null) return "blocked";
            for (var ref:p.getReferenceManager().getReferencesTo(a)) {
                if (++checked>4096 || ref.getReferenceType().isFlow()) return "blocked";
                if (ref.getReferenceType().isWrite() &&
                    (i!=0 || !ref.getFromAddress().equals(s.write()))) return "blocked";
            }
        }
        var listing=p.getListing();
        var old=listing.getDefinedDataAt(address);
        if(old!=null && old.getLength()==n && old.getDataType().isEquivalent(s.origin().type())) return "typed";
        for(int i=0;i<n;i++) {
            var a=address.add(i);
            if(FirmwareGuidDiscovery.occupied(p,address,n,a) ||
                    i>0 && (p.getSymbolTable().getPrimarySymbol(a)!=null ||
                    p.getReferenceManager().getReferenceCountTo(a)>0)) return "blocked";
        }
        return "eligible";
    }

    static Map<String,Object> run(Program p,boolean verifyOnly) throws Exception {
        var entry=FirmwareUefiTypes.run(p,true);
        if(entry.get("complete")!=Boolean.TRUE)
            return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
                "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Verified UEFI entry required");
        var e=(Map<?,?>)entry.get("evidence");
        var accessors=FirmwarePeiAccessor.run(p,e,verifyOnly);
        if(accessors.bounded())
            return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
                "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Native accessor proof budget reached");

        Address address=p.getAddressFactory().getAddressSpace((String)e.get("entry_space"))
            .getAddress((String)(e.containsKey("implementation_entry") ? e.get("implementation_entry") : e.get("entry")));
        Function function=p.getFunctionManager().getFunctionAt(address);
        var slots=new TreeMap<Address,Slot>();
        var arguments=new ArrayList<Map<String,Object>>();
        boolean argumentsBounded=false;
        var conflicts=new java.util.HashSet<Address>();
        var decompiler=new DecompInterface();
        try {
            decompiler.toggleCCode(false);
            if(!decompiler.openProgram(p)) throw new IllegalStateException("Native decompiler initialization failed");
            var result=decompiler.decompileFunction(function,10,TaskMonitor.DUMMY);
            if(!result.decompileCompleted() || result.getHighFunction()==null) {
                if(accessors.created()>0) throw new IllegalStateException("Native entry decompilation incomplete after accessor refinement");
                return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
                    "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Native entry decompilation incomplete");
            }
            var ops=result.getHighFunction().getPcodeOps();
            int scanned=0;
            while(ops.hasNext()) {
                if(++scanned>MAX_OPS || slots.size()+accessors.evidence().size()>MAX_TARGETS) {
                    if(accessors.created()>0)throw new IllegalStateException("Propagation budget reached after accessor refinement");
                    return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
                        "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Native propagation budget reached");
                }
                var op=ops.next();
                if(op.getParent()==null) continue;
                // Like UEFIHelper, follow entry arguments to direct callees.
                // Report proven SSA origins without rewriting callee signatures.
                if (op.getOpcode()==PcodeOp.CALL && op.getNumInputs()>1) {
                    var target=op.getInput(0).getAddress();
                    var callee=p.getFunctionManager().getFunctionAt(target);
                    if (callee==null || callee.isExternal() || callee.isThunk()) continue;
                    for (int i=1;i<op.getNumInputs();i++) {
                        if (arguments.size()>=16 || i>32) { argumentsBounded=true; break; }
                        var origin=trace(p,function,op.getInput(i),0);
                        if (origin!=null) arguments.add(JsonHelper.mapOf("call",op.getSeqnum().getTarget().toString(),
                            "callee",target.toString(),"argument_index",i-1,"type",origin.type().getPathName(),
                            "origin",origin.proof()));
                    }
                    continue;
                }
                Address to=destination(p,op);
                if(to==null) continue;
                // Terminal SSA copies of a RAM value back to its own address
                // do not represent another machine-level write.
                if(op.getOpcode()==PcodeOp.COPY && op.getInput(0).isAddress() &&
                    to.equals(op.getInput(0).getAddress())) continue;
                Varnode value=op.getOpcode()==PcodeOp.LOAD?op.getOutput():op.getInput(op.getOpcode()==PcodeOp.STORE?2:0);
                Origin origin=trace(p,function,value,0);
                if(origin==null) {conflicts.add(to);continue;}
                var candidate=new Slot(to,op.getSeqnum().getTarget(),origin);
                if(slots.putIfAbsent(to,candidate)!=null) conflicts.add(to);
                if(slots.size()+accessors.evidence().size()>MAX_TARGETS) {
                    if(accessors.created()>0)throw new IllegalStateException("Propagation budget reached after accessor refinement");
                    return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
                    "verify_only",verifyOnly,"complete",false,"changed",false,"reason","Native propagation budget reached");
                }
            }
        } finally {decompiler.dispose();}
        int changed=accessors.created(),typed=accessors.typed(),blocked=accessors.blocked(),eligible=accessors.eligible();
        var evidence=new ArrayList<Map<String,Object>>(accessors.evidence());
        for(var s:slots.values()) {
            String state=conflicts.contains(s.address())?"blocked":slotState(p,s);
            if("eligible".equals(state) && !verifyOnly) {
                FirmwareGuidDiscovery.define(p,s.address(),s.origin().type());
                if(!"typed".equals(slotState(p,s))) throw new IllegalStateException("Native service-table pointer readback failed");
                state="typed";changed++;
            }
            switch(state) {case "typed"->typed++;case "blocked"->blocked++;default->eligible++;}
            var row=JsonHelper.mapOf("address",s.address().toString(),"address_space",s.address().getAddressSpace().getName(),
                "write",s.write().toString(),"type",s.origin().type().getPathName(),"origin",s.origin().proof(),"state",state);
            if("blocked".equals(state)) {
                var block=p.getMemory().getBlock(s.address());
                if(conflicts.contains(s.address()))row.put("reason","conflicting assignments");
                else if(block!=null && (block.isExecute() || !block.isWrite()))
                    row.put("reason","requires writable non-executable storage");
                else row.put("reason","storage, references or unique write not verified");
            }
            evidence.add(row);
        }
        String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(
            JsonHelper.toJson(JsonHelper.mapOf("entry",entry.get("signature_sha256"),"slots",evidence)).getBytes(StandardCharsets.UTF_8)));
        return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
            "verify_only",verifyOnly,"complete",blocked==0 && eligible==0,"changed",changed>0,
            "created_count",changed,"typed_count",typed,"blocked_count",blocked,"eligible_count",eligible,
            "candidate_count",slots.size()+accessors.evidence().size(),"accessor_count",accessors.evidence().size(),
            "accessor_created_count",accessors.created(),"evidence_sha256",digest,"evidence_kind","native_entry_ssa_table_pointer",
            "runtime_verified",false,"samples",FirmwareGuidDiscovery.samples(evidence),
            "entry_call_arguments",JsonHelper.mapOf("samples",arguments,"bounded",argumentsBounded,"read_only",true));
    }
    private FirmwareTablePropagation(){}
}
