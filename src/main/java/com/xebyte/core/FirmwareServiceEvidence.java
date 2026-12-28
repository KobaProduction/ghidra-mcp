package com.xebyte.core;

import ghidra.app.decompiler.DecompInterface;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.FunctionDefinition;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionSignature;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import java.lang.ref.SoftReference;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/** Static, typed UEFI service-call observations. Never assert successful
 * execution or an interface method target from a GUID coincidence. */
final class FirmwareServiceEvidence {
    private static final String PREFIX = "BriareusFirmwareServices.v1.";
    private static final int MAX_ROWS = 2048;
    private static final int MAX_DESCRIPTORS = 16;
    private static final int MAX_RECORD_BYTES = 16 * 1024;
    // One map key represents a whole call. Allow one record per descriptor
    // plus one record for the shared envelope. Keep the v1 JSON and digest.
    private static final int MAX_CALL_BYTES = (MAX_DESCRIPTORS + 1) * MAX_RECORD_BYTES;
    private static final int MAX_BYTES = 4 * 1024 * 1024;
    private record Service(String family, String role, int argument, int arity, boolean descriptor) {}

    static String checkedRole(Map<String,Object> row) {
        var service = row.get("service") instanceof String name ? SERVICES.get(name) : null;
        if (service == null || !"typed_static_service_call".equals(row.get("kind"))
                || !service.family().equals(row.get("family")) || !service.role().equals(row.get("role")))
            throw new IllegalArgumentException("Invalid firmware service role");
        return service.role();
    }

    private static final Map<String,Service> SERVICES = Map.ofEntries(
        Map.entry("EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES", new Service("protocol","producer",1,1,false)),
        Map.entry("EFI_REGISTER_PROTOCOL_NOTIFY", new Service("protocol","observer",0,3,false)),
        Map.entry("EFI_PEI_NOTIFY_PPI", new Service("ppi","observer",1,2,true)),
        Map.entry("EFI_PEI_REINSTALL_PPI", new Service("ppi","producer",2,3,true)),
        Map.entry("EFI_LOCATE_PROTOCOL", new Service("protocol","consumer",0,3,false)),
        Map.entry("EFI_HANDLE_PROTOCOL", new Service("protocol","consumer",1,3,false)),
        Map.entry("EFI_OPEN_PROTOCOL", new Service("protocol","consumer",1,6,false)),
        Map.entry("EFI_INSTALL_PROTOCOL_INTERFACE", new Service("protocol","producer",1,4,false)),
        Map.entry("EFI_PEI_LOCATE_PPI", new Service("ppi","consumer",1,5,false)),
        Map.entry("EFI_PEI_INSTALL_PPI", new Service("ppi","producer",1,2,true)),
        Map.entry("EFI_REINSTALL_PROTOCOL_INTERFACE",new Service("protocol","producer",1,4,false)),
        Map.entry("EFI_CREATE_EVENT_EX",new Service("event_group","observer",4,6,false))
    );

    static DataType unwrap(DataType t) {
        for (int i=0;i<16 && t instanceof TypeDef alias;i++) t=alias.getBaseDataType();
        return t;
    }

    private static boolean named(DataType type, String name) {
        for (int i=0; type!=null && i<16; i++) {
            if (name.equals(type.getName())) return true;
            if (!(type instanceof TypeDef alias)) break;
            type=alias.getBaseDataType();
        }
        return false;
    }

    private static boolean pointerTo(DataType t, String name) {
        return unwrap(t) instanceof Pointer p && named(p.getDataType(),name);
    }

    /** Do not equate an arbitrary RAM varnode (a value loaded from memory)
     * with the address of that RAM cell. Only a pointer-sized constant or
     * transparent, same-sized COPY/CAST chain is accepted. */
    static Address constantAddress(Program p, Varnode value) {
        return concreteAddress(p,value,AddressUse.READABLE_POINTER);
    }

    static Address storageAddress(Program p,Varnode value) {
        return concreteAddress(p,value,AddressUse.STORAGE_POINTER);
    }

    // At image base zero a native STORE can address byte zero. A null ABI
    // argument cannot acquire a pointee merely because a header is mapped there.
    static Address storeTarget(Program p,Varnode value) {
        return concreteAddress(p,value,AddressUse.STORE_TARGET);
    }

    private enum AddressUse { READABLE_POINTER, STORAGE_POINTER, STORE_TARGET }

    /** Concrete pointer value, not a loaded value. Storage-only callers may
     * accept mapped, uninitialized data; code/GUID reads still need bytes. */
    private static Address concreteAddress(Program p,Varnode value,AddressUse use) {
        if (value==null || value.getSize()!=p.getDefaultPointerSize()) return null;
        for (int i=0;i<8;i++) {
            if (value.isConstant()) {
                try {
                    if (value.getOffset()==0 && use!=AddressUse.STORE_TARGET) return null;
                    Address a=p.getAddressFactory().getDefaultAddressSpace().getAddress(value.getOffset());
                    var block=p.getMemory().getBlock(a);
                    if (block==null || !block.isLoaded() || block.isOverlay() || block.isExternalBlock()) return null;
                    if (use==AddressUse.READABLE_POINTER &&
                        !p.getMemory().getLoadedAndInitializedAddressSet().contains(a)) return null;
                    return a;
                } catch (RuntimeException e) { return null; }
            }
            PcodeOp def=value.getDef();
            // The native decompiler represents an address constant as
            // PTRSUB(constant zero, constant address). Accept exactly
            // this representation, not an arbitrary computed pointer.
            if (def!=null && def.getOpcode()==PcodeOp.PTRSUB && def.getNumInputs()==2
                    && def.getInput(0).isConstant() && def.getInput(0).getOffset()==0
                    && def.getInput(1).isConstant() && def.getInput(1).getSize()==value.getSize()
                    && def.getInput(0).getSize()==value.getSize()) {
                value=def.getInput(1);
                continue;
            }
            if (def==null || (def.getOpcode()!=PcodeOp.COPY && def.getOpcode()!=PcodeOp.CAST)
                    || def.getNumInputs()!=1 || def.getInput(0).getSize()!=value.getSize()) return null;
            value=def.getInput(0);
        }
        return null;
    }

    private static Data definedAt(Program p, Address address, String type) {
        Data d=p.getListing().getDefinedDataContaining(address);
        for (int depth=0; d!=null && depth<16; depth++) {
            if (d.getAddress().equals(address) && d.isDefined() && named(d.getDataType(),type)) return d;
            if (d.isUnion() || (!d.isStructure() && !d.isArray())) return null;
            long offset=address.subtract(d.getAddress());
            if (offset<0 || offset>Integer.MAX_VALUE) return null;
            d=d.getComponentContaining((int)offset);
        }
        return null;
    }

    private static String guid(Program p, Address address) throws Exception {
        Data data=definedAt(p,address,"EFI_GUID");
        if(data==null || data.getLength()!=16 || !staticData(p,address,16)) return null;
        return guidBytes(p,address);
    }

    private static String guidBytes(Program p,Address address) throws Exception {
        if(p.getLanguage().isBigEndian() ||
            !p.getMemory().getLoadedAndInitializedAddressSet().contains(address,address.addNoWrap(15)))return null;
        byte[] bytes=new byte[16];
        if(p.getMemory().getBytes(address,bytes)!=16)return null;
        UUID id=FirmwareGuidCodec.decode(bytes,0);
        return id.equals(new UUID(0,0))?null:id.toString();
    }

    /** Evidence-only read of exact ABI argument data. No clearing, creation,
     * or replacement of user/analysis listing units. Reject known writes and
     * any decoded code or entry/flow target in the relevant range. */
    private static boolean staticData(Program p,Address start,int size) {
        return FirmwareGuidDiscovery.staticConflict(p,start,size)==null;
    }

    private static long scalarAt(Program p,Address address,int size) throws Exception {
        byte[] bytes=new byte[size];
        if(p.getMemory().getBytes(address,bytes)!=size)throw new IllegalStateException("Native ABI argument bytes incomplete");
        var b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        return size==4?Integer.toUnsignedLong(b.getInt()):b.getLong();
    }

    private static Address staticPointer(Program p,Address slot,int size) throws Exception {
        return staticPointer(p,slot,size,true);
    }

    private static Address staticPointer(Program p,Address slot,int size,boolean initialized) throws Exception {
        long value=scalarAt(p,slot,size);
        if(value==0)return null;
        var address=p.getAddressFactory().getDefaultAddressSpace().getAddress(value);
        var block=p.getMemory().getBlock(address);
        if(block==null || !block.isLoaded() || block.isOverlay() || block.isExternalBlock() ||
            (initialized && !p.getMemory().getLoadedAndInitializedAddressSet().contains(address)))return null;
        // A native reference, when present, must agree with the mapped bytes.
        for(var ref:p.getReferenceManager().getReferencesFrom(slot)){
            if(ref.isMemoryReference() && ref.getReferenceType().isData() &&
                !address.equals(ref.getToAddress()))return null;
        }
        return address;
    }

    record StaticDescriptor(Address address,Address guid,Address interfaceAddress) {}
    /** PI InstallPpi takes a terminated list, not necessarily a single entry.
     * A null interface can publish a marker GUID, never a method target.
     * Do not retain a valid prefix of an invalid or unterminated list. */
    static List<StaticDescriptor> nativeDescriptors(Program p,Address address) throws Exception {
        return descriptors(p,address,false,false);
    }

    private static List<StaticDescriptor> descriptors(Program p,Address address,boolean notify,boolean replace) throws Exception {
        int n=p.getDefaultPointerSize();
        if((n!=4 && n!=8) || p.getLanguage().isBigEndian())return List.of();
        var rows=new ArrayList<StaticDescriptor>();
        for(int i=0;i<MAX_DESCRIPTORS;i++){
            Address descriptor;
            try { descriptor=address.addNoWrap((long)i*3*n); }
            catch (ghidra.program.model.address.AddressOverflowException truncated) { return List.of(); }
            boolean overlap=!staticData(p,descriptor,3*n);
            if (overlap && (!notify || i!=0 ||
                    !FirmwareGuidDiscovery.isolatedRange(p,descriptor,3*n,true))) return List.of();
            long flags=scalarAt(p,descriptor,n);
            if (notify) {
                long mode = flags & 0x60L;
                if ((flags & ~0x80000061L)!=0 || (mode!=0x20 && mode!=0x40)) return List.of();
            } else if((flags&~0x80000011L)!=0 || (flags&0x10)==0)return List.of();
            Address g=staticPointer(p,descriptor.addNoWrap(n),n);
            Address slot=descriptor.addNoWrap(2*n);
            long rawInterface=scalarAt(p,slot,n);
            Address iface=rawInterface==0?null:staticPointer(p,slot,n,false);
            if(g==null || (rawInterface!=0 && iface==null) ||
                (!staticData(p,g,16) && !FirmwareGuidDiscovery.referencedBytes(p,g)) || guidBytes(p,g)==null)return List.of();
            // Disassembly over a notification needs independent corroboration.
            // Never use this path for publishing an interface or a partial list.
            if (overlap && ((flags&0x80000000L)==0 || !FirmwareGuidDiscovery.knownGuid(p,g) ||
                    iface==null || p.getFunctionManager().getFunctionAt(iface)==null)) return List.of();
            if (notify && (iface==null || !p.getMemory().getBlock(iface).isExecute() ||
                    p.getListing().getInstructionAt(iface)==null)) return List.of();
            if(rawInterface==0)for(var ref:p.getReferenceManager().getReferencesFrom(slot)){
                if(ref.isMemoryReference() && ref.getReferenceType().isData())return List.of();
            }
            rows.add(new StaticDescriptor(descriptor,g,iface));
            if(replace || (flags&0x80000000L)!=0)return List.copyOf(rows);
        }
        return List.of();
    }

    private static Data field(Data descriptor,String name) {
        Data match=null;
        if (descriptor==null || descriptor.getNumComponents()>64) return null;
        for (int i=0;i<descriptor.getNumComponents();i++) {
            Data field=descriptor.getComponent(i);
            if (field!=null && name.equals(field.getFieldName())) {
                if (match!=null) return null;
                match=field;
            }
        }
        return match;
    }

    private static Address pointerValue(Data d) {
        if (d==null || !d.isDefined() || !(unwrap(d.getDataType()) instanceof Pointer)
                || !(d.getValue() instanceof Address a) || a.getOffset()==0) return null;
        boolean found=false;
        for (var ref:d.getValueReferences()) {
            if (ref.isMemoryReference() && ref.getReferenceType().isData()) {
                if (!a.equals(ref.getToAddress())) return null;
                found=true;
            }
        }
        return found?a:null;
    }

    /** Only a fully defined single, terminating PPI descriptor. Lists and
     * runtime-built descriptors remain unresolved rather than guessed. */
    private static Address descriptorGuid(Program p,Address address) {
        Data d=definedAt(p,address,"EFI_PEI_PPI_DESCRIPTOR");
        if (d==null || d.getLength()!=3*p.getDefaultPointerSize() || !staticData(p,address,d.getLength())) return null;
        Data flags=field(d,"Flags");
        if (flags==null || !(flags.getValue() instanceof Scalar scalar)) return null;
        long value=scalar.getUnsignedValue();
        if ((value & ~1L)!=0x80000010L) return null;
        return pointerValue(field(d,"Guid"));
    }

    /** The method ABI is explicit and native, not inferred from a GUID.
     * Unknown conventions and incompatible method signatures stay unresolved. */
    private static String abi(Program p,FunctionSignature signature) {
        String cc=p.getDefaultPointerSize()==4?"__cdecl":"__fastcall";
        if (!"windows".equals(p.getCompilerSpec().getCompilerSpecID().toString()) ||
                !cc.equals(signature.getCallingConventionName()) || signature.hasVarArgs() ||
                signature.getArguments().length>16) return null;
        var types=new ArrayList<String>();
        var returnType=signature.getReturnType();
        if(!(unwrap(returnType) instanceof ghidra.program.model.data.VoidDataType) && !abiScalar(p,returnType)) return null;
        types.add(returnType.getPathName()+":"+returnType.getLength());
        for(var arg:signature.getArguments()) {
            if(!abiScalar(p,arg.getDataType())) return null;
            types.add(arg.getDataType().getPathName()+":"+arg.getDataType().getLength());
        }
        return p.getLanguageID()+":"+cc+":"+String.join(";",types);
    }

    private static boolean abiScalar(Program p,DataType type) {
        DataType base=unwrap(type);
        return (base instanceof Pointer && type.getLength()==p.getDefaultPointerSize()) ||
            (base instanceof ghidra.program.model.data.AbstractIntegerDataType &&
                java.util.Set.of(1,2,4,8).contains(type.getLength()));
    }

    private static FunctionDefinition method(DataType type) {
        return unwrap(type) instanceof Pointer ptr && unwrap(ptr.getDataType()) instanceof FunctionDefinition def?def:null;
    }

    private static Map<String,Object> publication(Program p,Address interfaceAddress) {
        var data=p.getListing().getDefinedDataAt(interfaceAddress);
        if(data==null || !(unwrap(data.getDataType()) instanceof Structure structure) ||
            data.getNumComponents()>64 || structure.getLength()>4096 ||
            !staticData(p,interfaceAddress,structure.getLength())) return null;
        var methods=new ArrayList<Map<String,Object>>();
        for(int i=0;i<data.getNumComponents();i++) {
            var component=data.getComponent(i);
            if(component==null || component.getLength()!=p.getDefaultPointerSize()) continue;
            var def=method(component.getDataType());
            if(def==null) continue;
            String key=abi(p,def);
            Address target=pointerValue(component);
            Function f=target==null?null:p.getFunctionManager().getFunctionAt(target);
            if(key==null || f==null || f.isExternal() || f.isThunk() || f.getSignatureSource()==SourceType.DEFAULT ||
                    !key.equals(abi(p,f.getSignature()))) continue;
            var block=p.getMemory().getBlock(target);
            if(block==null || !block.isInitialized() || !block.isExecute() || p.getListing().getInstructionAt(target)==null) continue;
            methods.add(JsonHelper.mapOf("slot_offset",component.getAddress().subtract(interfaceAddress),
                "slot",address(p,component.getAddress()),"target",address(p,target),
                "abi",key,"method",def.getName()));
            if(methods.size()>=16) break;
        }
        if(methods.isEmpty()) return null;
        return JsonHelper.mapOf("interface",address(p,interfaceAddress),"type",structure.getPathName(),
            "size",structure.getLength(),"methods",methods,"kind","typed_static_interface_table");
    }

    /** A same-basic-block construction witness: every slot in a fully
     * typed function-pointer table has a concrete native store before the
     * publication call. Unknown calls/stores invalidate the preceding witness.
     * This proves the values on the observed path, not runtime installation,
     * lifetime, or a unique provider. It does not change the listing. */
    private static Map<String,Object> constructedPublication(Program p,Function caller,
            PcodeOp publish,Address tableAddress) {
        var data=p.getListing().getDefinedDataAt(tableAddress);
        int n=p.getDefaultPointerSize();
        if(data==null || (n!=4 && n!=8) || p.getLanguage().isBigEndian() ||
            !(unwrap(data.getDataType()) instanceof Structure structure) ||
            publish.getParent()==null || data.getNumComponents()==0 ||
            data.getNumComponents()>16 || structure.getLength()!=data.getNumComponents()*n)
            return null;
        var block=p.getMemory().getBlock(tableAddress);
        try {
            if(block==null || !block.isLoaded() || !block.isWrite() || block.isExecute() ||
                block.isOverlay() || block.isExternalBlock() ||
                !block.contains(tableAddress.addNoWrap(structure.getLength()-1)))return null;
            // Do not interpret defined code or a mixed/partial structure as a table.
            if(p.getFunctionManager().getFunctionContaining(tableAddress)!=null)return null;
            var slots=new TreeMap<Address,FunctionDefinition>();
            for(int i=0;i<data.getNumComponents();i++){
                Data component=data.getComponent(i);
                if(component==null || component.getLength()!=n ||
                    !component.getAddress().equals(tableAddress.addNoWrap((long)i*n)))return null;
                var def=method(component.getDataType());
                if(def==null || abi(p,def)==null)return null;
                slots.put(component.getAddress(),def);
            }
            var methods=new TreeMap<Address,Map<String,Object>>();
            var it=publish.getParent().getIterator();
            int scanned=0;
            boolean found=false;
            while(it.hasNext()){
                if(++scanned>4096)return null;
                var op=it.next();
                if(op==publish){found=true;break;}
                if(op.getOpcode()==PcodeOp.CALL || op.getOpcode()==PcodeOp.CALLIND ||
                    op.getOpcode()==PcodeOp.CALLOTHER){
                    methods.clear();continue;
                }
                Address destination=null;
                Varnode value=null;
                int size=0;
                if(op.getOpcode()==PcodeOp.STORE){
                    if(!op.getInput(0).isConstant()){methods.clear();continue;}
                    if((int)op.getInput(0).getOffset()!=tableAddress.getAddressSpace().getSpaceID()){
                        methods.clear();continue;
                    }
                    destination=storeTarget(p,op.getInput(1));
                    value=op.getInput(2);size=value.getSize();
                    if(destination==null){methods.clear();continue;}
                }else if(op.getOutput()!=null && op.getOutput().isAddress() &&
                    op.getOutput().getAddress().getAddressSpace().equals(tableAddress.getAddressSpace())){
                    destination=op.getOutput().getAddress();size=op.getOutput().getSize();
                    // High pcode represents the call's own memory effect
                    // before the CALL op. It is not an earlier native write.
                    if(callEffect(op,publish,destination))continue;
                    if(op.getOpcode()==PcodeOp.COPY && op.getNumInputs()==1){
                        value=op.getInput(0);
                        if(value.isAddress() && destination.equals(value.getAddress()) && value.getSize()==size)continue;
                    }else if(op.getOpcode()==PcodeOp.PTRSUB && op.getNumInputs()==2 &&
                        op.getInput(0).isConstant() && op.getInput(0).getOffset()==0 &&
                        op.getInput(0).getSize()==size && op.getInput(1).isConstant() &&
                        op.getInput(1).getSize()==size){
                        // Native high pcode emits PTRSUB(0, address) directly
                        // into a RAM varnode for some immediate pointer stores.
                        value=op.getInput(1);
                    }
                }else continue;
                if(size<=0){methods.clear();continue;}
                Address end=destination.addNoWrap(size-1);
                boolean overlap=false;
                for(var slot:slots.keySet()){
                    if(destination.compareTo(slot.addNoWrap(n-1))<=0 && end.compareTo(slot)>=0){
                        methods.remove(slot);overlap=true;
                    }
                }
                if(!overlap || size!=n || value==null || !slots.containsKey(destination))continue;
                Address target=constantAddress(p,value);
                var function=target==null?null:p.getFunctionManager().getFunctionAt(target);
                var targetBlock=target==null?null:p.getMemory().getBlock(target);
                String key=abi(p,slots.get(destination));
                if(function==null || function.isExternal() || function.isThunk() ||
                    function.getSignatureSource()==SourceType.DEFAULT || !key.equals(abi(p,function.getSignature())) ||
                    targetBlock==null || !targetBlock.isInitialized() || !targetBlock.isExecute() ||
                    p.getListing().getInstructionAt(target)==null)continue;
                Address write=op.getSeqnum().getTarget();
                var insn=p.getListing().getInstructionAt(write);
                Address call=publish.getSeqnum().getTarget();
                if(insn==null || !caller.getBody().contains(write) || insn.getFlowType().isCall() ||
                    write.compareTo(publish.getParent().getStart())<0 ||
                    write.compareTo(publish.getParent().getStop())>0 || write.compareTo(call)>=0)continue;
                boolean nativeWrite=false;
                var refs=p.getReferenceManager().getReferencesFrom(write);
                if(refs.length>4096)return null;
                for(var ref:refs)
                    if(ref.isMemoryReference() && ref.getReferenceType().isWrite() &&
                        destination.equals(ref.getToAddress()))nativeWrite=true;
                if(!nativeWrite)continue;
                // The exact machine store must be the last known write to
                // this slot in the native interval ending at publication.
                // Do not accept a high-pcode store scheduled past a clobber.
                boolean laterWrite=false;
                int inspected=0;
                for(int byteOffset=0;byteOffset<n;byteOffset++){
                    var writes=p.getReferenceManager().getReferencesTo(destination.addNoWrap(byteOffset));
                    while(writes.hasNext()){
                        if(++inspected>4096)return null;
                        var ref=writes.next();
                        if(ref.getReferenceType().isWrite() && ref.getFromAddress().compareTo(write)>0 &&
                            ref.getFromAddress().compareTo(call)<0)laterWrite=true;
                    }
                }
                if(laterWrite)continue;
                methods.put(destination,JsonHelper.mapOf("slot_offset",destination.subtract(tableAddress),
                    "slot",address(p,destination),"target",address(p,target),
                    "abi",key,"method",slots.get(destination).getName(),"write",address(p,write),
                    "evidence_kind","native_same_block_pointer_store"));
            }
            if(!found || methods.size()!=slots.size())return null;
            return JsonHelper.mapOf("interface",address(p,tableAddress),"type",structure.getPathName(),
                "size",structure.getLength(),"methods",new ArrayList<>(methods.values()),
                "kind","typed_constructed_interface_table","runtime_success_verified",false);
        }catch(Exception e){return null;}
    }

    private static Varnode strip(Varnode v) {
        for(int i=0;i<8;i++) {
            if(v==null) return null;
            var d=v.getDef();
            if(d==null || !(d.getOpcode()==PcodeOp.COPY || d.getOpcode()==PcodeOp.CAST) ||
                d.getNumInputs()!=1 || d.getInput(0).getSize()!=v.getSize()) return v;
            v=d.getInput(0);
        }
        return null;
    }

    private static boolean ram(Program p,PcodeOp load) {
        return load.getOpcode()==PcodeOp.LOAD && load.getNumInputs()==2 && load.getInput(0).isConstant() &&
            (int)load.getInput(0).getOffset()==p.getAddressFactory().getDefaultAddressSpace().getSpaceID();
    }

    private static boolean callEffect(PcodeOp op,PcodeOp call,Address output) {
        return op.getOpcode()==PcodeOp.INDIRECT && op.getNumInputs()==2 &&
            op.getOutput()!=null && op.getOutput().isAddress() &&
            output.equals(op.getOutput().getAddress()) &&
            op.getSeqnum().getTarget().equals(call.getSeqnum().getTarget()) &&
            op.getInput(1).getOffset()==Integer.toUnsignedLong(call.getSeqnum().getTime());
    }

    /** Restricted single-basic-block use of one exact LocatePpi/LocateProtocol
     * output slot. Other calls or writes between the two invalidate this proof.
     * The result is conditional on successful publication/lookup at runtime.
     */
    private static List<Map<String,Object>> interfaceUses(Program p,Function caller,PcodeOp locate,Address output) {
        var data=p.getListing().getDefinedDataAt(output);
        if(data==null || data.getLength()!=p.getDefaultPointerSize() ||
            !(unwrap(data.getDataType()) instanceof Pointer pointer) ||
            !(unwrap(pointer.getDataType()) instanceof Structure structure) || structure.getLength()>4096 ||
            locate.getParent()==null) return List.of();
        var rows=new ArrayList<Map<String,Object>>();
        var iter=locate.getParent().getIterator();
        boolean after=false;
        var available=java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<PcodeOp,Boolean>());
        int count=0;
        while(iter.hasNext()) {
            if(++count>4096) return List.of();
            var op=iter.next();
            if(op==locate) {after=true;continue;}
            if(!after) continue;
            if(op.getOpcode()==PcodeOp.CALLIND) {
                var dest=strip(op.getInput(0));
                var load=dest==null?null:dest.getDef();
                if(load==null || !ram(p,load) || !available.contains(load)) break;
                Varnode addr=strip(load.getInput(1));
                if(addr==null) break;
                long offset=0;
                var add=addr.getDef();
                if(add!=null && (add.getOpcode()==PcodeOp.PTRSUB || add.getOpcode()==PcodeOp.INT_ADD) &&
                        add.getNumInputs()==2 && add.getInput(1).isConstant()) {
                    offset=add.getInput(1).getOffset();addr=strip(add.getInput(0));
                }
                if(addr==null || offset<0 || offset>=structure.getLength()) break;
                // Native high pcode can represent the global pointer as a RAM
                // input value or an explicit LOAD from the exact output slot.
                boolean from=false;
                if(addr.isAddress() && addr.getAddress().equals(output) &&
                    addr.getSize()==p.getDefaultPointerSize() &&
                    (addr.getDef()==null || callEffect(addr.getDef(),locate,output))) {
                    var first=locate.getSeqnum().getTarget();
                    var last=load.getSeqnum().getTarget();
                    var refs=p.getReferenceManager().getReferencesTo(output);
                    int inspected=0;
                    while(refs.hasNext() && ++inspected<=4096) {
                        var ref=refs.next();
                        var read=ref.getFromAddress();
                        if(ref.getReferenceType().isRead() && read.compareTo(first)>0 && read.compareTo(last)<=0 &&
                            read.compareTo(locate.getParent().getStart())>=0 && read.compareTo(locate.getParent().getStop())<=0) from=true;
                    }
                    if(inspected>4096) from=false;
                }
                var fromLoad=addr.getDef();
                if(!from && fromLoad!=null && ram(p,fromLoad) && available.contains(fromLoad))
                    from=output.equals(constantAddress(p,fromLoad.getInput(1)));
                if(!from) break;
                var field=structure.getComponentAt((int)offset);
                var def=field==null?null:method(field.getDataType());
                if(def==null || field.getOffset()!=offset || field.getLength()!=p.getDefaultPointerSize() ||
                    op.getNumInputs()!=def.getArguments().length+1) break;
                String key=abi(p,def);
                var actual=dest.getHigh()==null?null:method(dest.getHigh().getDataType());
                if(actual==null || key==null || !key.equals(abi(p,actual))) break;
                var insn=p.getListing().getInstructionAt(op.getSeqnum().getTarget());
                if(key!=null && insn!=null && insn.getFlowType().isCall() && insn.getFlowType().isComputed() &&
                        caller.getBody().contains(insn.getAddress())) {
                    rows.add(JsonHelper.mapOf("kind","conditional_located_interface_method",
                        "output_slot",address(p,output),"call",address(p,insn.getAddress()),
                        "slot_offset",offset,"type",structure.getPathName(),"size",structure.getLength(),
                        "abi",key,"method",def.getName(),"runtime_success_verified",false));
                }
                break;
            }
            // INDIRECT is the decompiler's SSA call-effect marker, not a
            // native intervening store. Only accept the marker of this call
            // or of the subsequent computed call at its own instruction.
            if(op.getOpcode()==PcodeOp.INDIRECT) {
                if(callEffect(op,locate,output)) {available.add(op);continue;}
                var at=p.getListing().getInstructionAt(op.getSeqnum().getTarget());
                if(at!=null && at.getFlowType().isCall() && at.getFlowType().isComputed()
                    && op.getSeqnum().getTarget().compareTo(locate.getSeqnum().getTarget())>0) continue;
                break;
            }
            if(op.getOpcode()==PcodeOp.CALL || op.getOpcode()==PcodeOp.STORE ||
                (op.getOutput()!=null && op.getOutput().isAddress() &&
                    op.getOutput().getAddress().getAddressSpace().equals(p.getAddressFactory().getDefaultAddressSpace()))) break;
            available.add(op);
        }
        return rows;
    }

    private record TypedSignature(String name, FunctionSignature signature, String evidence) {}

    private static TypedSignature signature(Program p, PcodeOp op) {
        Varnode destination=op.getInput(0);
        if (destination==null) return null;
        if (op.getOpcode()==PcodeOp.CALL) {
            Function f=p.getFunctionManager().getFunctionAt(destination.getAddress());
            if (f==null || f.getSignatureSource()==SourceType.DEFAULT || !SERVICES.containsKey(f.getName())) return null;
            return new TypedSignature(f.getName(),f.getSignature(),"native_typed_direct_call");
        }
        if (op.getOpcode()!=PcodeOp.CALLIND || destination.getHigh()==null) return null;
        DataType t=destination.getHigh().getDataType();
        if (!(unwrap(t) instanceof Pointer pointer)) return null;
        DataType pointee=pointer.getDataType();
        DataType base=unwrap(pointee);
        if (!(base instanceof FunctionDefinition def)) return null;
        String name=SERVICES.containsKey(pointee.getName())?pointee.getName():def.getName();
        if (!SERVICES.containsKey(name)) return null;
        return new TypedSignature(name,def,"native_typed_indirect_call");
    }

    private static boolean canonicalService(Program p,TypedSignature signature,boolean pei) {
        if(!"native_typed_indirect_call".equals(signature.evidence()) ||
            !(signature.signature() instanceof FunctionDefinition actual))return false;
        String slot=pei ? switch(signature.name()) {
            case "EFI_PEI_NOTIFY_PPI" -> "NotifyPpi";
            case "EFI_PEI_REINSTALL_PPI" -> "ReInstallPpi";
            case "EFI_PEI_INSTALL_PPI" -> "InstallPpi";
            case "EFI_PEI_LOCATE_PPI" -> "LocatePpi";
            default -> null;
        } : switch(signature.name()) {
            case "EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES" -> "InstallMultipleProtocolInterfaces";
            case "EFI_REGISTER_PROTOCOL_NOTIFY" -> "RegisterProtocolNotify";
            case "EFI_LOCATE_PROTOCOL" -> "LocateProtocol";
            case "EFI_HANDLE_PROTOCOL" -> "HandleProtocol";
            case "EFI_OPEN_PROTOCOL" -> "OpenProtocol";
            case "EFI_INSTALL_PROTOCOL_INTERFACE" -> "InstallProtocolInterface";
            case "EFI_REINSTALL_PROTOCOL_INTERFACE" -> "ReinstallProtocolInterface";
            case "EFI_CREATE_EVENT_EX" -> "CreateEventEx";
            default -> null;
        };
        if(slot==null)return false;
        DataType type=p.getDataTypeManager().getDataType(pei?"/PiPeiCis.h/EFI_PEI_SERVICES":"/UefiSpec.h/EFI_BOOT_SERVICES");
        if(!(unwrap(type) instanceof Structure table))return false;
        for(var component:table.getDefinedComponents())if(slot.equals(component.getFieldName())){
            FunctionDefinition expected=method(component.getDataType());
            return expected!=null && expected.getName().equals(actual.getName()) && expected.isEquivalent(actual);
        }
        return false;
    }

    private static Map<String,Object> address(Program p, Address a) {
        var result=new LinkedHashMap<>(ServiceUtils.addressToJson(a,p));
        result.put("address_space",a.getAddressSpace().getName());
        if (a.getAddressSpace().equals(p.getImageBase().getAddressSpace()) && a.compareTo(p.getImageBase())>=0)
            result.put("rva",Long.toUnsignedString(a.subtract(p.getImageBase()),16));
        return result;
    }

    static int protocolCount(PcodeOp op, int width) {
        // CALLIND target, handle, (GUID, interface)+, NULL. Reject an
        // incomplete tail instead of recording a plausible prefix.
        int last=op.getNumInputs()-1;
        if (last<4 || last>2+2*MAX_DESCRIPTORS || (last&1)!=0 || op.getInput(1).getSize()!=width ||
                !op.getInput(last).isConstant() || op.getInput(last).getOffset()!=0 ||
                op.getInput(last).getSize()!=width) return 0;
        for (int i=2;i<last;i+=2) {
            var id=op.getInput(i);
            if (id.getSize()!=width || op.getInput(i+1).getSize()!=width ||
                    (id.isConstant() && id.getOffset()==0)) return 0;
        }
        return (last-2)/2;
    }

    private static List<Map<String,Object>> multipleProtocols(Program p, Function caller,
            PcodeOp op, TypedSignature signature, Service service) throws Exception {
        int count=protocolCount(op,p.getDefaultPointerSize());
        var result=new ArrayList<Map<String,Object>>();
        for (int i=0;i<count;i++) {
            var guidAddress=constantAddress(p,op.getInput(2+2*i));
            if (guidAddress==null || (!staticData(p,guidAddress,16) &&
                    !FirmwareGuidDiscovery.abiGuidBytes(p,guidAddress))) return List.of();
            String id=guidBytes(p,guidAddress);
            if (id==null) return List.of();
            var value=op.getInput(3+2*i);
            boolean marker=value.isConstant() && value.getOffset()==0;
            Address iface=marker?null:storageAddress(p,value);
            var row=serviceRow(p,caller,op,signature,service,guidAddress,guidAddress,id,
                definedAt(p,guidAddress,"EFI_GUID")!=null?"native_defined_efi_guid":"native_abi_guid_argument_bytes");
            row.put("descriptor_index",i);
            row.put("descriptor_count",count);
            row.put("interface_state",marker?"null_marker":iface==null?"unresolved":"mapped");
            if(iface!=null) addReferencedPublication(p,caller,op,row,iface);
            result.add(row);
        }
        return result;
    }

    private record Forwarder(TypedSignature signature, Address site, int slot) {}

    // Only accept an unchanged input to a single indirect service call in
    // a straight-line wrapper. A variable sharing the parameter's storage
    // after a write is not evidence that the original input was forwarded.
    private static boolean possibleForwarder(Function f) {
        return !f.isThunk() && !f.hasVarArgs() && f.getBody().getNumAddresses()<=128;
    }

    private static Forwarder forwarder(Program p, Function f, PcodeOp op, TypedSignature signature) {
        if (op.getOpcode()!=PcodeOp.CALLIND || !possibleForwarder(f)) return null;
        Varnode value=op.getInput(SERVICES.get(signature.name()).argument()+1);
        if (!value.isInput() || value.getSize()!=p.getDefaultPointerSize() ||
                !(value.getHigh() instanceof ghidra.program.model.pcode.HighParam param) ||
                param.getSlot()<0 || param.getSlot()>=16) return null;
        int indirect=0;
        var it=p.getListing().getInstructions(f.getBody(),true);
        while (it.hasNext()) {
            var flow=it.next().getFlowType();
            if (flow.isJump() || flow.isConditional()) return null;
            if (flow.isCall() && flow.isComputed()) indirect++;
        }
        return indirect==1 ? new Forwarder(signature,op.getSeqnum().getTarget(),param.getSlot()) : null;
    }

    private static List<Map<String,Object>> forwarded(Program p, Function caller, PcodeOp op,
            Map<Address,Forwarder> wrappers, Map<String,Integer> diagnostics) throws Exception {
        if (op.getOpcode()!=PcodeOp.CALL) return List.of();
        Address target=op.getInput(0).getAddress();
        var wrapper=wrappers.get(target);
        if (wrapper==null) return List.of();
        var ins=p.getListing().getInstructionAt(op.getSeqnum().getTarget());
        if (ins==null || !ins.getFlowType().isCall() || ins.getFlowType().isComputed() ||
                !caller.getBody().contains(ins.getAddress()) || ins.getFlows().length!=1 ||
                !target.equals(ins.getFlows()[0])) return List.of();
        int index=wrapper.slot()+1;
        Address argument=index<op.getNumInputs()?constantAddress(p,op.getInput(index)):null;
        if (argument==null) {
            diagnostics.merge("wrapper_argument_unresolved",1,Integer::sum);
            return List.of();
        }
        var signature=wrapper.signature();
        var rows=resolveArgument(p,caller,op,diagnostics,signature,argument,true,false,true);
        for (var row:rows) {
            row.put("evidence_kind","native_typed_pei_wrapper");
            row.put("wrapper_entry",address(p,target));
            row.put("service_call",address(p,wrapper.site()));
            row.put("wrapper_parameter_index",wrapper.slot());
        }
        if (!rows.isEmpty()) diagnostics.merge("resolved_wrapper_calls",1,Integer::sum);
        return rows;
    }

    private static List<Map<String,Object>> observations(Program p,Function caller,PcodeOp op,
            Map<String,Integer> diagnostics,boolean verifiedPei,boolean verifiedBoot,
            Map<Address,Forwarder> wrappers) throws Exception {
        if (op.getOpcode()!=PcodeOp.CALL && op.getOpcode()!=PcodeOp.CALLIND) return List.of();
        TypedSignature signature=signature(p,op);
        if (signature==null) {diagnostics.merge("unsupported_or_untyped_call",1,Integer::sum);return List.of();}
        diagnostics.merge("typed_"+signature.name(),1,Integer::sum);
        Service service=SERVICES.get(signature.name());
        var args=signature.signature().getArguments();
        boolean notify="EFI_PEI_NOTIFY_PPI".equals(signature.name());
        boolean replace="EFI_PEI_REINSTALL_PPI".equals(signature.name());
        if ("EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES".equals(signature.name())) {
            Address site=op.getSeqnum().getTarget();
            var ins=p.getListing().getInstructionAt(site);
            if (!verifiedBoot || !canonicalService(p,signature,false) ||
                    !signature.signature().hasVarArgs() || args.length!=1 ||
                    !pointerTo(args[0].getDataType(),"EFI_HANDLE") || ins==null ||
                    !ins.getFlowType().isCall() || !caller.getBody().contains(site)) {
                diagnostics.merge("multiple_signature_unverified",1,Integer::sum);
                return List.of();
            }
            var records=multipleProtocols(p,caller,op,signature,service);
            if(records.isEmpty()) diagnostics.merge("protocol_list_unresolved",1,Integer::sum);
            return records;
        }
        if (signature.signature().hasVarArgs() || args.length!=service.arity() || op.getNumInputs()!=service.arity()+1
                || !pointerTo(args[service.argument()].getDataType(),notify?"EFI_PEI_NOTIFY_DESCRIPTOR":service.descriptor()?"EFI_PEI_PPI_DESCRIPTOR":"EFI_GUID")) {
            diagnostics.merge("signature_or_arity_mismatch",1,Integer::sum);return List.of();
        }
        Address call=op.getSeqnum().getTarget();
        var instruction=p.getListing().getInstructionAt(call);
        if (instruction==null || !instruction.getFlowType().isCall() || !caller.getBody().contains(call)) {
            diagnostics.merge("native_call_unverified",1,Integer::sum);return List.of();
        }
        Address argument=constantAddress(p,op.getInput(service.argument()+1));
        boolean nativePei=verifiedPei && canonicalService(p,signature,true);
        if(verifiedPei && !nativePei)diagnostics.merge("canonical_service_signature_unverified",1,Integer::sum);
        if ((notify || replace) && !nativePei) return List.of();
        if ("EFI_REGISTER_PROTOCOL_NOTIFY".equals(signature.name()) &&
                !(verifiedBoot && canonicalService(p,signature,false))) return List.of();
        if (argument==null) {
            var wrapper=nativePei && "ppi".equals(service.family()) ?
                forwarder(p,caller,op,signature) : null;
            if (wrapper!=null) {
                wrappers.put(caller.getEntryPoint(),wrapper);
                diagnostics.merge("pei_forwarders",1,Integer::sum);
            } else diagnostics.merge("argument_address_unresolved",1,Integer::sum);
            return List.of();
        }
        return resolveArgument(p,caller,op,diagnostics,signature,argument,nativePei,verifiedBoot,false);
    }

    private static List<Map<String,Object>> resolveArgument(Program p,Function caller,PcodeOp op,
            Map<String,Integer> diagnostics,TypedSignature signature,Address argument,
            boolean nativePei,boolean verifiedBoot,boolean forwarded) throws Exception {
        Service service=SERVICES.get(signature.name());
        boolean notify="EFI_PEI_NOTIFY_PPI".equals(signature.name());
        boolean replace="EFI_PEI_REINSTALL_PPI".equals(signature.name());
        if(nativePei && service.descriptor()){
            var descriptors=descriptors(p,argument,notify,replace);
            if(!descriptors.isEmpty()){
                var result=new ArrayList<Map<String,Object>>();
                for(int i=0;i<descriptors.size();i++){
                    var d=descriptors.get(i);
                    var row=serviceRow(p,caller,op,signature,service,argument,d.guid(),guidBytes(p,d.guid()),
                        definedAt(p,d.guid(),"EFI_GUID")!=null?"native_defined_efi_guid":"native_abi_guid_argument_bytes");
                    row.put("descriptor",address(p,d.address()));
                    row.put("descriptor_index",i);
                    row.put("descriptor_count",descriptors.size());
                    row.put("descriptor_evidence_kind","native_abi_initialized_descriptor");
                    if (notify && !staticData(p,d.address(),3*p.getDefaultPointerSize()))
                        row.put("descriptor_listing_overlap",true);
                    if (notify) {
                        row.put("notification_callback",address(p,d.interfaceAddress()));
                    } else {
                        row.put("interface_state",d.interfaceAddress()==null?"null_marker":"mapped");
                        addReferencedPublication(p,caller,op,row,d.interfaceAddress());
                    }
                    result.add(row);
                }
                return result;
            }
            // A canonical, statically addressed descriptor list must be
            // verified in full. Do not substitute an isolated typed prefix.
            diagnostics.merge("descriptor_unresolved",1,Integer::sum);
            return List.of();
        }

        Address guidAddress=service.descriptor()?descriptorGuid(p,argument):argument;
        if(guidAddress==null) {diagnostics.merge("descriptor_unresolved",1,Integer::sum);return List.of();}
        String id=guid(p,guidAddress);
        String guidEvidence="native_defined_efi_guid";
        if(id==null && (nativePei || (verifiedBoot && canonicalService(p,signature,false))) &&
                (staticData(p,guidAddress,16) || FirmwareGuidDiscovery.abiGuidBytes(p,guidAddress))) {
            id=guidBytes(p,guidAddress);guidEvidence="native_abi_guid_argument_bytes";
        }
        if(id==null) {diagnostics.merge("guid_unresolved",1,Integer::sum);return List.of();}
        var row=serviceRow(p,caller,op,signature,service,argument,guidAddress,id,guidEvidence);
        if(service.descriptor()) {
            row.put("descriptor",address(p,argument));
            row.put("descriptor_evidence_kind","native_defined_descriptor");
        }
        Address published=null,output=null;
        if ("EFI_PEI_INSTALL_PPI".equals(signature.name()))
            published=pointerValue(field(definedAt(p,argument,"EFI_PEI_PPI_DESCRIPTOR"),"Ppi"));
        else if ("EFI_INSTALL_PROTOCOL_INTERFACE".equals(signature.name()) ||
                 "EFI_REINSTALL_PROTOCOL_INTERFACE".equals(signature.name()))
            published=storageAddress(p,op.getInput(4));
        else if (!forwarded && "EFI_PEI_LOCATE_PPI".equals(signature.name())) output=storageAddress(p,op.getInput(5));
        else if ("EFI_LOCATE_PROTOCOL".equals(signature.name()) ||
                 "EFI_HANDLE_PROTOCOL".equals(signature.name()) ||
                 "EFI_OPEN_PROTOCOL".equals(signature.name()))
            output=storageAddress(p,op.getInput(3));
        addPublication(p,caller,op,row,published);
        if(output!=null) {
            var uses=interfaceUses(p,caller,op,output);
            if(!uses.isEmpty()) row.put("interface_uses",uses);
        }
        return List.of(row);
    }

    private static Map<String,Object> serviceRow(Program p,Function caller,PcodeOp op,
            TypedSignature signature,Service service,Address argument,Address guidAddress,String id,String evidence) {
        return JsonHelper.mapOf("kind","typed_static_service_call","evidence_kind",signature.evidence(),
                "service",signature.name(),"family",service.family(),"role",service.role(),
                "guid",id,"call",address(p,op.getSeqnum().getTarget()),"caller",address(p,caller.getEntryPoint()),
                "guid_address",address(p,guidAddress),"argument",address(p,argument),
                "signature",signature.signature().getPrototypeString(),"guid_evidence_kind",evidence,
                "runtime_success_verified",false);
    }

    /** A run of already-defined native pointer data, each with a matching
     * DATA reference and an existing function entry. Adjacent runs can
     * overlap: this is not an assertion of the interface structure extent.
     * Never create a reference, disassemble, or overwrite a signature. */
    static List<Map<String,Object>> referencedPointerRun(Program p,Address start) throws Exception {
        int n=p.getDefaultPointerSize();
        if(n!=4 && n!=8)return List.of();
        var rows=new ArrayList<Map<String,Object>>();
        for(int i=0;i<64;i++){
            Address at=start.addNoWrap((long)i*n);
            if(!staticData(p,at,n))break;
            var data=p.getListing().getDefinedDataAt(at);
            if(data==null || data.getLength()!=n)break;
            Address target=pointerValue(data);
            if(target==null || !target.equals(staticPointer(p,at,n)))break;
            var f=p.getFunctionManager().getFunctionAt(target);
            var block=p.getMemory().getBlock(target);
            if(f==null || f.isExternal() || block==null || !block.isLoaded() ||
                !block.isInitialized() || !block.isExecute() || block.isOverlay() ||
                p.getListing().getInstructionAt(target)==null)break;
            // The enclosing observation already retains the native program
            // identity, image base and address space. Encode only same-space
            // RVAs here, so overlapping pointer runs stay inside row bounds.
            Address base=p.getImageBase();
            if(!at.getAddressSpace().equals(base.getAddressSpace()) ||
                !target.getAddressSpace().equals(base.getAddressSpace()) ||
                at.compareTo(base)<0 || target.compareTo(base)<0)break;
            rows.add(JsonHelper.mapOf("slot_rva",Long.toUnsignedString(at.subtract(base),16),
                "target_rva",Long.toUnsignedString(target.subtract(base),16)));
        }
        return List.copyOf(rows);
    }

    /** Exact public standard contracts, not board-specific addresses.
     * The installed archive supplies the declaration/layout; the observed
     * data refs independently supply mapped target identities. In particular
     * an archive's unknown calling convention is not a verified target ABI. */
    private static Map<String,Object> standardPcdContract(Program p,String guid,
            List<Map<String,Object>> run) throws Exception {
        String path=switch(guid){
            case "06e81c58-4ad7-44bc-8390-f10265f72480" -> "/Pcd.h/PCD_PPI";
            case "01f34d25-4de2-23ad-3ff3-36353ff323f1" -> "/PiPcd.h/EFI_PEI_PCD_PPI";
            default -> null;
        };
        if(path==null || run.isEmpty())return null;
        int n=p.getDefaultPointerSize();
        if(n!=4 && n!=8)return null;
        var archiveFile=ghidra.framework.Application.getModuleDataFile(
            "ghidra-firmware-utils",n==4?"uefi_ia32.gdt":"uefi_x64.gdt");
        try(var archive=ghidra.program.model.data.FileDataTypeManager.openFileArchive(archiveFile,false)){
            var type=archive.getDataType(path);
            if(!(unwrap(type) instanceof Structure structure))return null;
            var components=structure.getDefinedComponents();
            if(components.length==0 || components.length>64 ||
                structure.getLength()!=components.length*n || run.size()<components.length)return null;
            var methods=new ArrayList<Map<String,Object>>();
            for(int i=0;i<components.length;i++){
                var c=components[i];
                FunctionDefinition definition=method(c.getDataType());
                if(c.getOffset()!=i*n || c.getLength()!=n || c.getFieldName()==null ||
                    definition==null)return null;
                methods.add(JsonHelper.mapOf("slot_offset",c.getOffset(),"field",c.getFieldName(),
                    "declaration",definition.getPathName()));
            }
            return JsonHelper.mapOf("archive_type",path,"size",structure.getLength(),
                "methods",methods,"target_abi_verified",false);
        }
    }

    private static void addPublication(Program p,Function caller,PcodeOp op,Map<String,Object> row,Address published) {
        if(published!=null) {
            row.put("interface_address",address(p,published));
            var table=constructedPublication(p,caller,op,published);
            if(table==null)table=publication(p,published);
            if(table!=null)row.put("interface_publication",table);
        }
    }

    private static void addReferencedPublication(Program p,Function caller,PcodeOp op,Map<String,Object> row,Address published) throws Exception {
        addPublication(p,caller,op,row,published);
        if(published==null)return;
        var run=referencedPointerRun(p,published);
        if(run.isEmpty())return;
        var standard=standardPcdContract(p,(String)row.get("guid"),run);
        row.put("referenced_pointer_run",JsonHelper.mapOf("kind","native_defined_pointer_data_run",
            "slots",run,"bounded",run.size()==64,"interface_extent_verified",false,
            "target_abi_verified",false,"resolved_call",false));
        if(standard!=null)row.put("standard_interface_contract",standard);
    }

    private static boolean hasRelevantCall(Program p,Function f,long deadline) {
        var it=p.getListing().getInstructions(f.getBody(),true);
        while (it.hasNext()) {
            if (expired(deadline)) return false;
            var instruction=it.next();
            if (!instruction.getFlowType().isCall()) continue;
            if (instruction.getFlowType().isComputed()) return true;
            for (Address target:instruction.getFlows()) {
                Function callee=p.getFunctionManager().getFunctionAt(target);
                if (callee!=null && SERVICES.containsKey(callee.getName())) return true;
            }
        }
        return false;
    }

    private static String name(String scope) {
        if (scope==null || !scope.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("Invalid scope SHA-256");
        return PREFIX+scope;
    }

    record Snapshot(Map<Address,String> rows, int count, String digest) {}

    static boolean fitsCallBudget(String text, int bytes) {
        if (bytes<=MAX_RECORD_BYTES) return true;
        if (bytes>MAX_CALL_BYTES) return false;
        // Parse the original number tokens without the Double conversion
        // performed by the generic map reader, so byte limits are stable.
        var envelope=com.google.gson.JsonParser.parseString(text).getAsJsonObject();
        var kind=envelope.get("kind");
        if (kind==null || !kind.isJsonPrimitive() ||
                !"typed_static_service_call_list".equals(kind.getAsString())) return false;
        var list=envelope.remove("observations");
        if (list==null || !list.isJsonArray() ||
                list.getAsJsonArray().size()<2 || list.getAsJsonArray().size()>MAX_DESCRIPTORS ||
                JsonHelper.toJson(envelope).getBytes(StandardCharsets.UTF_8).length>MAX_RECORD_BYTES)
            return false;
        for (var entry:list.getAsJsonArray())
            if (JsonHelper.toJson(entry).getBytes(StandardCharsets.UTF_8).length>MAX_RECORD_BYTES)
                return false;
        return true;
    }

    private static Snapshot snapshot(Map<Address,String> rows) throws Exception {
        int count=0,bytes=0;
        var hash=MessageDigest.getInstance("SHA-256");
        for (var item:rows.entrySet()) {
            byte[] data=item.getValue().getBytes(StandardCharsets.UTF_8);
            bytes=Math.addExact(bytes,data.length);
            if (bytes>MAX_BYTES || !fitsCallBudget(item.getValue(),data.length))
                throw new IllegalArgumentException("Static service evidence byte bound exceeded");
            count=Math.addExact(count,logicalRows(item.getValue()).size());
            if (count>MAX_ROWS)
                throw new IllegalArgumentException("Static service evidence output bound exceeded");
            hash.update(item.getKey().toString().getBytes(StandardCharsets.UTF_8));
            hash.update((byte)0);hash.update(data);hash.update((byte)0);
        }
        return new Snapshot(rows,count,HexFormat.of().formatHex(hash.digest()));
    }

    private static List<Map<String,Object>> logicalRows(String text) {
        var row=JsonHelper.parseJson(text);
        if("typed_static_service_call".equals(row.get("kind")))return List.of(row);
        if(!"typed_static_service_call_list".equals(row.get("kind")) ||
            !(row.get("observations") instanceof List<?> entries) || entries.size()<2 || entries.size()>MAX_DESCRIPTORS)
            throw new IllegalStateException("Invalid multi-descriptor native evidence row");
        var result=new ArrayList<Map<String,Object>>();
        Object firstCall=null, firstService=null;
        for(int i=0;i<entries.size();i++){
            if(!(entries.get(i) instanceof Map<?,?> raw))throw new IllegalStateException("Invalid descriptor observation");
            var item=JsonHelper.parseJson(JsonHelper.toJson(raw));
            if(!"typed_static_service_call".equals(item.get("kind")) ||
                !(item.get("service") instanceof String operation) ||
                !java.util.Set.of("EFI_PEI_INSTALL_PPI","EFI_PEI_NOTIFY_PPI",
                    "EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES").contains(operation) ||
                (firstService!=null && !firstService.equals(operation)) ||
                !(item.get("descriptor_index") instanceof Number index) || index.intValue()!=i ||
                !(item.get("descriptor_count") instanceof Number count) || count.intValue()!=entries.size() ||
                !java.util.Objects.equals(row.get("program_identity"),item.get("program_identity")) ||
                !(item.get("call") instanceof Map<?,?>) ||
                (firstCall!=null && !firstCall.equals(item.get("call"))))
                throw new IllegalStateException("Inconsistent multi-descriptor native evidence");
            firstCall=item.get("call");firstService=item.get("service");result.add(item);
        }
        return result;
    }

    static Snapshot read(Program p,String scope,String expectedDigest) throws Exception {
        var manager=p.getUsrPropertyManager();
        String key=name(scope);
        if (manager.getPropertyMap(key)!=null && manager.getStringPropertyMap(key)==null)
            throw new IllegalStateException("Unexpected static service evidence map type");
        var map=manager.getStringPropertyMap(key);
        Map<Address,String> rows=new TreeMap<>();
        if (map!=null) {
            var it=map.getPropertyIterator();
            int bytes=0;
            while(it.hasNext()) {
                Address a=it.next();String row=map.getString(a);
                if (row==null || row.length()>MAX_CALL_BYTES || rows.size()>=MAX_ROWS)
                    throw new IllegalStateException("Invalid static service evidence row");
                bytes=Math.addExact(bytes,row.length());
                if (bytes>MAX_BYTES) throw new IllegalStateException("Static service evidence map exceeds bound");
                rows.put(a,row);
            }
        }
        Snapshot result=snapshot(rows);
        if (expectedDigest!=null && !expectedDigest.equals(result.digest()))
            throw new IllegalStateException("Static service evidence digest changed");
        return result;
    }

    private static boolean expired(long deadline) {
        return System.nanoTime()-deadline>=0;
    }

    static Map<String,Object> analyze(Program p,String scope,boolean dryRun) throws Exception {
        String key=name(scope);
        var identity=FirmwareGuidRelations.identity(p);
        Map<Address,String> rows=new TreeMap<>();
        Map<String,Integer> diagnostics=new TreeMap<>();
        var entry=FirmwareUefiTypes.run(p,true);
        boolean verifiedPei=entry.get("complete")==Boolean.TRUE && entry.get("evidence") instanceof Map<?,?> e &&
            java.util.Set.of("PEI","PEI_CORE").contains(e.get("phase"));
        boolean verifiedBoot=entry.get("complete")==Boolean.TRUE && entry.get("evidence") instanceof Map<?,?> e &&
            java.util.Set.of("DXE","SMM_CORE","SMM_TRADITIONAL","SMM_DXE_COMBINED","UEFI_APPLICATION").contains(e.get("phase"));
        int decompiled=0,failures=0,outputBytes=0,outputRows=0;
        String limitReason=null, firstFailure=null;
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(45);
        var decompiler=new DecompInterface();
        try {
            decompiler.toggleCCode(false);
            if (!decompiler.openProgram(p)) throw new IllegalStateException("Native decompiler initialization failed");
            var wrappers=new TreeMap<Address,Forwarder>();
            var callers=new TreeMap<Address,Function>();
            // PcodeOp can retain the complete decompiler graph. Reuse short PEI callers
            // opportunistically, but allow GC to reclaim them before the second pass.
            var pending=new TreeMap<Address,SoftReference<List<PcodeOp>>>();
            for (int pass=0;pass<2 && limitReason==null;pass++) {
              if (pass==1) {
                for (Address target:wrappers.keySet()) {
                    var refs=p.getReferenceManager().getReferencesTo(target);
                    while (refs.hasNext()) {
                        if (expired(deadline)) {limitReason="service_time_limit";break;}
                        var ref=refs.next();
                        if (!ref.getReferenceType().isCall()) continue;
                        var parent=p.getFunctionManager().getFunctionContaining(ref.getFromAddress());
                        if (parent!=null) callers.put(parent.getEntryPoint(),parent);
                    }
                    if (limitReason!=null) break;
                }
                if (limitReason!=null) break;
              }
              Iterable<Function> functions=pass==0?p.getFunctionManager().getFunctions(true):callers.values();
              for (Function f:functions) {
                if (expired(deadline)) {limitReason="service_time_limit";break;}
                boolean relevant=pass==1 || hasRelevantCall(p,f,deadline);
                if (expired(deadline)) {limitReason="service_time_limit";break;}
                if (!relevant) continue;
                Address entryPoint=f.getEntryPoint();
                if (pass==0 && verifiedPei && !possibleForwarder(f)) {
                    callers.put(entryPoint,f);
                    continue;
                }
                var cached=pass==1 ? pending.remove(entryPoint) : null;
                var prior=cached==null ? null : cached.get();
                List<PcodeOp> directCalls=pass==0 && verifiedPei ? new ArrayList<>() : null;
                java.util.Iterator<? extends PcodeOp> ops;
                if (prior!=null) {
                    ops=prior.iterator();
                    diagnostics.merge("reused_wrapper_callers",1,Integer::sum);
                } else {
                    decompiled++;
                    int seconds=(int)Math.max(1,Math.min(5,TimeUnit.NANOSECONDS.toSeconds(deadline-System.nanoTime())));
                    var result=decompiler.decompileFunction(f,seconds,TaskMonitor.DUMMY);
                    if (!result.decompileCompleted() || result.getHighFunction()==null) {
                        if (failures++==0) firstFailure=entryPoint.toString(true);
                        continue;
                    }
                    ops=result.getHighFunction().getPcodeOps();
                }
                while(ops.hasNext()) {
                    if (expired(deadline)) {limitReason="service_time_limit";break;}
                    PcodeOp op=ops.next();
                    if (directCalls!=null && op.getOpcode()==PcodeOp.CALL) {
                        var callee=p.getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
                        if (callee!=null && possibleForwarder(callee)) directCalls.add(op);
                    }
                    var observations=pass==1 ? forwarded(p,f,op,wrappers,diagnostics) :
                        List.<Map<String,Object>>of();
                    // Replayed callers already contributed their direct observations.
                    if (cached==null && observations.isEmpty())
                        observations=observations(p,f,op,diagnostics,verifiedPei,verifiedBoot,wrappers);
                    if(observations.isEmpty())continue;
                    Address call=op.getSeqnum().getTarget();
                    for(var row:observations){
                        row.put("program_identity",identity);
                        if(row.get("interface_publication") instanceof Map<?,?> publication)
                            diagnostics.merge("typed_constructed_interface_table".equals(publication.get("kind"))?
                                "constructed_interface_publications":"static_interface_publications",1,Integer::sum);
                        if(row.get("interface_uses") instanceof List<?> uses)
                            diagnostics.merge("typed_interface_uses",uses.size(),Integer::sum);
                    }
                    String text=JsonHelper.toJson(observations.size()==1?observations.getFirst():
                        JsonHelper.mapOf("kind","typed_static_service_call_list","program_identity",identity,
                            "observations",observations));
                    String old=rows.get(call);
                    if (old!=null) {
                        if (!old.equals(text))
                            throw new IllegalStateException("Ambiguous typed service call at one native instruction");
                        continue;
                    }
                    int bytes=text.getBytes(StandardCharsets.UTF_8).length;
                    if (bytes>MAX_BYTES-outputBytes || observations.size()>MAX_ROWS-outputRows ||
                            !fitsCallBudget(text,bytes)) {
                        diagnostics.merge("service_output_limit",1,Integer::sum);
                        limitReason="service_output_limit";
                        break;
                    }
                    outputBytes+=bytes;
                    outputRows+=observations.size();
                    rows.put(call,text);
                }
                if (limitReason!=null) break;
                if (directCalls!=null) pending.put(entryPoint,new SoftReference<>(directCalls));
              }
            }
        } finally { decompiler.dispose(); }
        if (limitReason==null && expired(deadline)) limitReason="service_time_limit";
        boolean bounded=limitReason!=null;
        boolean complete=!bounded && failures==0;
        Snapshot next=snapshot(rows);
        Snapshot old=read(p,scope,null);
        boolean changed=!next.rows().equals(old.rows());
        // Do not replace previously saved evidence with an incomplete scan.
        if (!dryRun && complete && changed) {
            var manager=p.getUsrPropertyManager();
            if (manager.getPropertyMap(key)!=null) manager.removePropertyMap(key);
            if (!rows.isEmpty()) {
                var map=manager.createStringPropertyMap(key);
                for (var row:rows.entrySet()) map.add(row.getKey(),row.getValue());
            }
            read(p,scope,next.digest());
        }
        return JsonHelper.mapOf("success",true,"program_identity",identity,"scope_sha256",scope,
            "dry_run",dryRun,"complete",complete,"bounded",bounded,"decompile_failures",failures,
            "limit_reason",limitReason,"first_failed_entry",firstFailure,
            "decompiled_functions",decompiled,"diagnostics",diagnostics,"observation_count",next.count(),"evidence_sha256",next.digest(),
            "changed",changed,"persisted",!dryRun&&complete,
            "kind","typed_static_service_call","runtime_success_verified",false);
    }

    static List<Map<String,Object>> records(Program p,String scope,String digest) throws Exception {
        List<Map<String,Object>> rows=new ArrayList<>();
        var identity=FirmwareGuidRelations.identity(p);
        for(String row:read(p,scope,digest).rows().values()) {
            for(var decoded:logicalRows(row)) {
                if(!"typed_static_service_call".equals(decoded.get("kind")) || !identity.equals(decoded.get("program_identity")))
                    throw new IllegalStateException("Static service evidence identity changed");
                rows.add(decoded);
            }
        }
        return rows;
    }
    private static Address recordedAddress(Program p,Object encoded) {
        var space=p.getAddressFactory().getDefaultAddressSpace();
        if (!(encoded instanceof Map<?,?> m) || !space.getName().equals(m.get("address_space")) ||
            !(m.get("address") instanceof String hex) || !hex.matches("[0-9a-fA-F]{1,16}"))
            throw new IllegalStateException("Invalid saved firmware address");
        return space.getAddress(Long.parseUnsignedLong(hex,16));
    }

    // The digest covers the saved rows, not their current listing.
    // Keep historical reads available, but require fresh arguments for linking.
    static List<Map<String,Object>> linkRecords(Program p,String scope,String digest) throws Exception {
        var rows=records(p,scope,digest);
        record ListKey(Address first,boolean notifyPpi,boolean replace) {}
        var lists=new java.util.HashMap<ListKey,List<StaticDescriptor>>();
        for (var row:rows) {
            var at=recordedAddress(p,row.get("guid_address"));
            String current;
            if ("native_defined_efi_guid".equals(row.get("guid_evidence_kind"))) {
                current=guid(p,at);
            } else {
                current=staticData(p,at,16) || FirmwareGuidDiscovery.abiGuidBytes(p,at) ? guidBytes(p,at) : null;
            }
            if (current==null || !current.equals(row.get("guid")))
                throw new IllegalStateException("Stale service GUID at "+at+"; refresh service evidence");
            if (row.containsKey("descriptor")) {
                var descriptor=recordedAddress(p,row.get("descriptor"));
                if ("native_defined_descriptor".equals(row.get("descriptor_evidence_kind"))) {
                    if (!at.equals(descriptorGuid(p,descriptor)))
                        throw new IllegalStateException("Stale typed PPI descriptor at "+descriptor);
                } else {
                    // Revalidate the whole list once. A changed terminator
                    // can invalidate an otherwise unchanged first descriptor.
                    var key=new ListKey(recordedAddress(p,row.get("argument")),
                        "EFI_PEI_NOTIFY_PPI".equals(row.get("service")),
                        "EFI_PEI_REINSTALL_PPI".equals(row.get("service")));
                    var list=lists.get(key);
                    if (list==null) {
                        list=descriptors(p,key.first(),key.notifyPpi(),key.replace());
                        lists.put(key,list);
                    }
                    if (!(row.get("descriptor_count") instanceof Number count) || count.intValue()!=list.size() ||
                        !(row.get("descriptor_index") instanceof Number index) || index.intValue()<0 ||
                        index.intValue()>=list.size() || !descriptor.equals(list.get(index.intValue()).address()) ||
                        !at.equals(list.get(index.intValue()).guid()))
                        throw new IllegalStateException("Stale PPI descriptor at "+descriptor);
                }
            }
        }
        return rows;
    }
    private FirmwareServiceEvidence() {}
}
