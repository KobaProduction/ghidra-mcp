package com.xebyte.core;

import ghidra.app.util.opinion.PeLoader;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

/**
 * Conservative headless entry typing using the installed EDK II archives.
 * Unlike the upstream script, never clears instructions/data or renames a
 * function. FFS provenance, a native header entry and a verified target ABI
 * are prerequisites; ambiguous phases and protected signatures are unresolved.
 */
final class FirmwareUefiTypes {
    private static final String PROVENANCE = "Briareus Firmware Provenance v1";
    private static final String PEIM = "/PiPeiCis.h/functions/EFI_PEIM_ENTRY_POINT2";
    private static final String DXE = "/UefiSpec.h/functions/EFI_IMAGE_ENTRY_POINT";
    private static final String PEI_CORE = "/PiPeiCis.h/functions/EFI_PEI_CORE_ENTRY_POINT";
    private static final String DXE_CORE = "/DxeCoreEntryPoint.h/functions/_ModuleEntryPoint";
    private static final String SEC_HANDOFF = "/PiPeiCis.h/EFI_SEC_PEI_HAND_OFF";
    private static final String GUID = "/UefiBaseType.h/EFI_GUID";
    private static final String PPI = "/PiPeiCis.h/EFI_PEI_PPI_DESCRIPTOR";
    private static final String PEI_SERVICES = "/PiPeiCis.h/EFI_PEI_SERVICES";
    private static final String SYSTEM = "/UefiSpec.h/EFI_SYSTEM_TABLE";
    private static final String BOOT = "/UefiSpec.h/EFI_BOOT_SERVICES";
    private static final String RUNTIME = "/UefiSpec.h/EFI_RUNTIME_SERVICES";

    private record Context(String phase, String archive, String definition, String convention,
                           int pointerSize, long rva, Address entry, Function function) {}

    private static Map<String,Object> unresolved(Program p, String reason, boolean verifyOnly) {
        return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
            "verify_only",verifyOnly,"complete",false,"changed",false,"state","unresolved","reason",reason);
    }

    private static DataType unwrap(DataType t) {
        for (int i=0;i<16 && t instanceof TypeDef alias;i++) t=alias.getBaseDataType();
        return t;
    }

    private static boolean pointer(DataType type, int size, int depth, String targetPath) {
        for (int i=0;i<depth;i++) {
            if (type==null || type.getLength()!=size || !(unwrap(type) instanceof Pointer p)) return false;
            type=p.getDataType();
        }
        return type!=null && targetPath.equals(type.getPathName());
    }

    private static void require(boolean value,String reason) {
        if (!value) throw new IllegalArgumentException(reason);
    }

    private static ByteBuffer header(Program p, MemoryBlock block, long offset, int size) throws Exception {
        require(block!=null && block.isInitialized() && offset>=0 && offset<=block.getSize()-size,
            "Missing or truncated native executable headers");
        byte[] bytes=new byte[size];
        require(p.getMemory().getBytes(block.getStart().add(offset),bytes)==size,"Truncated executable header");
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
    }

    static Map<String,Object> provenance(Program p) throws Exception {
        String raw=p.getOptions(Program.PROGRAM_INFO).getString(PROVENANCE,null);
        require(raw!=null && raw.length()<=4*1024*1024,"Verified native FFS provenance required");
        var provenance=JsonHelper.parseJson(raw);
        require(provenance.get("schema") instanceof Number n && n.intValue()==1,
            "Unsupported firmware provenance schema");
        require(provenance.get("container_sha256") instanceof String digest && digest.matches("[0-9a-f]{64}"),
            "Missing container identity");
        require(provenance.get("section") instanceof Map<?,?>,"Missing native section provenance");
        Map<?,?> section=(Map<?,?>)provenance.get("section");
        require("native_executable_section_candidate".equals(section.get("kind")) &&
            section.get("sha256") instanceof String sha && sha.matches("[0-9a-f]{64}") &&
            sha.equalsIgnoreCase(p.getExecutableSHA256()),"Section digest differs from imported program");
        String container=(String)provenance.get("container_sha256");
        require(section.get("path") instanceof String nativePath && !nativePath.isEmpty() && nativePath.length()<=4096,
            "Missing native section path");
        String sectionPath=(String)section.get("path");
        String key=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(sectionPath.getBytes(StandardCharsets.UTF_8)));
        String expectedPath="/firmware/"+container.substring(0,32)+"/"+container.substring(32)+"/"+
            key.substring(0,32)+"/module-"+key.substring(32);
        if(provenance.get("existing_binding") instanceof Map<?,?> binding) {
            require(p.getDomainFile().getPathname().equals(binding.get("path")) &&
                p.getDomainFile().getFileID().equals(binding.get("domain_file_id")) &&
                p.getLanguageID().toString().equals(binding.get("language")) &&
                section.get("sha256").equals(binding.get("original_file_sha256")),
                "Existing binding differs from verified native program identity");
        } else {
            require(expectedPath.equals(p.getDomainFile().getPathname()),"Program path differs from native firmware provenance");
        }
        require(section.get("owner") instanceof Map<?,?>,"Missing FFS owner");
        Map<?,?> owner=(Map<?,?>)section.get("owner");
        require(owner.get("ffs_guid") instanceof String guid && guid.matches("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),"Missing FFS GUID");
        return provenance;
    }

    private static Context context(Program p) throws Exception {
        var provenance=provenance(p);
        Map<?,?> section=(Map<?,?>)provenance.get("section");
        Map<?,?> owner=(Map<?,?>)section.get("owner");
        String phase,definition;
        switch (String.valueOf(owner.get("file_type"))) {
            case "PEI Module" -> {phase="PEI";definition=PEIM;}
            case "PEI Core" -> {phase="PEI_CORE";definition=PEI_CORE;}
            case "DXE Core" -> {phase="DXE_CORE";definition=DXE_CORE;}
            // PI traditional MM drivers (not standalone MM or MM foundation)
            // use EFI_IMAGE_ENTRY_POINT during initialization.
            case "SMM Core" -> {phase="SMM_CORE";definition=DXE;}
            case "SEC Core" -> throw new IllegalArgumentException(
                "SEC startup entry: no standard C image-entry ABI established");
            case "SMM Module" -> {phase="SMM_TRADITIONAL";definition=DXE;}
            case "Combined SMM Module/DXE Driver" -> {phase="SMM_DXE_COMBINED";definition=DXE;}
            case "DXE Driver" -> {phase="DXE";definition=DXE;}
            case "Application" -> {phase="UEFI_APPLICATION";definition=DXE;}
            default -> throw new IllegalArgumentException("FFS phase not supported unambiguously: "+owner.get("file_type"));
        }
        require(provenance.get("depex_sections") instanceof List<?>,"Missing native DEPEX provenance");
        for (Object dep:(List<?>)provenance.get("depex_sections")) {
            require(dep instanceof Map<?,?>,"Malformed DEPEX provenance");
            var d=(Map<?,?>)dep;
            require(owner.equals(d.get("owner")),"DEPEX owner differs from executable owner");
            String depType=String.valueOf(d.get("section_type"));
            require(("PEI".equals(phase) && "PEI Dependency Section".equals(depType)) ||
                (("DXE".equals(phase) || "SMM_DXE_COMBINED".equals(phase)) && "DXE Dependency Section".equals(depType)) ||
                (("SMM_TRADITIONAL".equals(phase) || "SMM_DXE_COMBINED".equals(phase)) && "SMM Dependency Section".equals(depType)),
                "FFS phase contradicts native DEPEX section");
        }
        int size=p.getDefaultPointerSize();
        String language=p.getLanguageID().toString();
        require((size==4 && "x86:LE:32:default".equals(language)) ||
            (size==8 && "x86:LE:64:default".equals(language)),"Unsupported UEFI language");
        require("windows".equals(p.getCompilerSpec().getCompilerSpecID().toString()),"Unverified native compiler spec");
        String convention=size==4?"__cdecl":"__fastcall";
        require(p.getCompilerSpec().getCallingConvention(convention)!=null,"Required UEFI calling convention unavailable");
        int machine,subsystem;
        long rva;
        if ("PE32 Image Section".equals(section.get("section_type")) &&
                "ghidra.app.util.opinion.PeLoader".equals(provenance.get("loader")) &&
                PeLoader.PE_NAME.equals(p.getExecutableFormat())) {
            MemoryBlock block=p.getMemory().getBlock(PeLoader.HEADERS);
            ByteBuffer dos=header(p,block,0,64);
            require(Short.toUnsignedInt(dos.getShort(0))==0x5a4d,"Invalid PE DOS header");
            long ntOffset=Integer.toUnsignedLong(dos.getInt(0x3c));
            ByteBuffer nt=header(p,block,ntOffset,24+70);
            require(nt.getInt(0)==0x4550 && Short.toUnsignedInt(nt.getShort(20))>=70,"Invalid PE header");
            machine=Short.toUnsignedInt(nt.getShort(4));
            require(Short.toUnsignedInt(nt.getShort(24))==(size==4?0x10b:0x20b),"PE optional header width differs from program");
            rva=Integer.toUnsignedLong(nt.getInt(24+16));
            subsystem=Short.toUnsignedInt(nt.getShort(24+68));
        } else if ("TE Image Section".equals(section.get("section_type")) &&
                "firmware.uefi_te.TELoader".equals(provenance.get("loader")) &&
                "Terse Executable (TE)".equals(p.getExecutableFormat())) {
            ByteBuffer te=header(p,p.getMemory().getBlock("Headers"),0,40);
            require(Short.toUnsignedInt(te.getShort(0))==0x5a56,"Invalid TE header");
            machine=Short.toUnsignedInt(te.getShort(2));
            subsystem=Byte.toUnsignedInt(te.get(5));
            rva=Integer.toUnsignedLong(te.getInt(8));
        } else throw new IllegalArgumentException("Native executable format differs from FFS provenance");
        require(machine==(size==4?0x14c:0x8664) && subsystem>=10 && subsystem<=12 && rva!=0,
            "Executable machine, EFI subsystem or entry RVA not verified");
        Address entry=p.getImageBase().addNoWrap(rva);
        MemoryBlock block=p.getMemory().getBlock(entry);
        require(block!=null && block.isInitialized() && block.isExecute() &&
            p.getSymbolTable().isExternalEntryPoint(entry),"Header entry is not a registered executable entry");
        Function function=p.getFunctionManager().getFunctionAt(entry);
        require(function!=null && !function.isExternal() &&
            p.getListing().getInstructionAt(entry)!=null,"No decoded native function at verified entry");
        if (function.isThunk()) {
            require(PEIM.equals(definition) || DXE.equals(definition), "Unsupported core thunk");
            function = directEntryTarget(p, function);
        }
        return new Context(phase,size==4?"uefi_ia32.gdt":"uefi_x64.gdt",definition,convention,size,rva,entry,function);
    }

    // A single, unshared, direct jump preserves the image entry arguments.
    // Never propagate an entry signature through an import or a shared helper.
    private static Function directEntryTarget(Program p, Function thunk) {
        Address entry = thunk.getEntryPoint();
        var jump = p.getListing().getInstructionAt(entry);
        var target = thunk.getThunkedFunction(false);
        require(target != null && !target.isThunk() && !target.isExternal() &&
            jump.getMnemonicString().equals("JMP") && jump.getFlowType().isUnConditional() &&
            !jump.getFlowType().isComputed() && !jump.hasFallthrough() &&
            jump.getFlows().length == 1 && jump.getFlows()[0].equals(target.getEntryPoint()) &&
            thunk.getBody().getNumAddresses() == jump.getLength(),
            "Entry thunk is not a single direct jump");
        Address address = target.getEntryPoint();
        var block = p.getMemory().getBlock(address);
        require(block != null && block.isInitialized() && block.isExecute() &&
            p.getListing().getInstructionAt(address) != null &&
            !p.getSymbolTable().isExternalEntryPoint(address), "Unverified thunk destination");
        int count = 0;
        for (var ref : p.getReferenceManager().getReferencesTo(address)) {
            require(ref.getFromAddress().equals(entry) && ref.getReferenceType().isJump(),
                "Shared thunk destination; existing signature preserved");
            count++;
        }
        require(count == 1, "Missing direct entry reference");
        return target;
    }

    private static DataType requireType(DataTypeManager manager,String path) {
        DataType t=manager.getDataType(path);
        require(t!=null,"Missing native type "+path);
        return t;
    }

    private static Structure structure(DataTypeManager manager,String path,int length) {
        DataType t=unwrap(requireType(manager,path));
        require(t instanceof Structure && t.getLength()==length,"Incompatible native type layout "+path);
        return (Structure)t;
    }

    private static DataTypeComponent field(Structure structure,String name,int offset,int size) {
        var fields=java.util.Arrays.stream(structure.getDefinedComponents())
            .filter(c -> name.equals(c.getFieldName())).toList();
        require(fields.size()==1,"Missing or ambiguous field "+name);
        var field=fields.getFirst();
        require(field.getOffset()==offset && field.getLength()==size && field.getDataType().getLength()==size,
            "Incompatible field layout "+name);
        return field;
    }

    private static void serviceSlot(DataType type,int size,String name,int arity) {
        require(type.getLength()==size && unwrap(type) instanceof Pointer,"Invalid native service pointer");
        DataType target=unwrap(((Pointer)unwrap(type)).getDataType());
        require(target instanceof FunctionDefinition def && name.equals(def.getName()) &&
            def.getArguments().length==arity && !def.hasVarArgs(),"Invalid native service definition "+name);
    }

    static boolean hasProvenance(Program p) {
        return p.getOptions(Program.PROGRAM_INFO).getString(PROVENANCE,null)!=null;
    }

    private static DataType validateGuid(DataTypeManager m) {
        var guid=structure(m,GUID,16);
        field(guid,"Data1",0,4);
        field(guid,"Data2",4,2);
        field(guid,"Data3",6,2);
        field(guid,"Data4",8,8);
        return requireType(m,GUID);
    }

    // At reference-analysis time the entry is decoded but signature propagation
    // is still pending. Import only the archive's GUID type, never the entry ABI.
    static DataType initialGuidType(Program p) throws Exception {
        Context c;
        try { c=context(p); }
        catch (IllegalArgumentException unsupported) { return null; }
        var m=p.getDataTypeManager();
        generic.jar.ResourceFile file;
        try { file=Application.getModuleDataFile("ghidra-firmware-utils",c.archive()); }
        catch (java.io.FileNotFoundException unavailable) { return null; }
        try (var archive=FileDataTypeManager.openFileArchive(file,false)) {
            var nativeType=validateGuid(archive);
            var existing=m.getDataType(GUID);
            if (existing!=null) return existing.isEquivalent(nativeType) ? existing : null;
            m.resolve(nativeType,DataTypeConflictHandler.KEEP_HANDLER);
            return validateGuid(m);
        }
    }

    // EFI_SYSTEM_TABLE layout, also checked against the installed archive before applying.
    private static int bootOffset(int width) { return width==4 ? 60 : 96; }
    private static int runtimeOffset(int width) { return width==4 ? 56 : 88; }

    private static FunctionDefinition validateTypes(Program p,Context c) {
        int n=c.pointerSize();
        var m=p.getDataTypeManager();
        require(m.getDataOrganization().getPointerSize()==n,"Native datatype pointer size mismatch");
        validateGuid(m);
        if (PEIM.equals(c.definition()) || PEI_CORE.equals(c.definition())) {
            var desc=structure(m,PPI,3*n);
            field(desc,"Flags",0,n);
            require(pointer(field(desc,"Guid",n,n).getDataType(),n,1,GUID),"Invalid descriptor Guid");
            require(pointer(field(desc,"Ppi",2*n,n).getDataType(),n,1,"/void"),"Invalid descriptor Ppi");
            var pei=structure(m,PEI_SERVICES,n==4?136:248);
            serviceSlot(field(pei,"InstallPpi",24,n).getDataType(),n,"EFI_PEI_INSTALL_PPI",2);
            serviceSlot(field(pei,"LocatePpi",24+2*n,n).getDataType(),n,"EFI_PEI_LOCATE_PPI",5);
        } else {
            var st=structure(m,SYSTEM,n==4?72:120);
            structure(m,BOOT,n==4?200:376);
            structure(m,RUNTIME,n==4?80:136);
            require(pointer(field(st,"BootServices",bootOffset(n),n).getDataType(),n,1,BOOT),"Invalid BootServices pointer");
            require(pointer(field(st,"RuntimeServices",runtimeOffset(n),n).getDataType(),n,1,RUNTIME),"Invalid RuntimeServices pointer");
        }
        DataType entry=requireType(m,c.definition());
        require(entry instanceof FunctionDefinition,"Missing entry function definition");
        var def=(FunctionDefinition)entry;
        var args=def.getArguments();
        require(!def.hasVarArgs(),"Variadic native entry prototype");
        if (PEI_CORE.equals(c.definition())) {
            require(args.length==2 && unwrap(def.getReturnType()) instanceof VoidDataType &&
                pointer(args[0].getDataType(),n,1,SEC_HANDOFF) &&
                pointer(args[1].getDataType(),n,1,PPI),"Incompatible PEI core prototype");
        } else if (DXE_CORE.equals(c.definition())) {
            require(args.length==1 && unwrap(def.getReturnType()) instanceof VoidDataType &&
                pointer(args[0].getDataType(),n,1,"/void"),"Incompatible DXE core prototype");
        } else {
            require(args.length==2 && def.getReturnType().getLength()==n &&
                "EFI_STATUS".equals(def.getReturnType().getName()) && args[0].getDataType().getLength()==n,
                "Incompatible entry prototype");
            require(PEIM.equals(c.definition()) ?
                "/PiPeiCis.h/EFI_PEI_FILE_HANDLE".equals(args[0].getDataType().getPathName()) &&
                    pointer(args[1].getDataType(),n,2,PEI_SERVICES) :
                "/UefiBaseType.h/EFI_HANDLE".equals(args[0].getDataType().getPathName()) &&
                    pointer(args[1].getDataType(),n,1,SYSTEM),"Incompatible entry arguments");
        }
        return def;
    }

    private static boolean compatible(Function f, FunctionDefinition definition, String convention) {
        if (f.hasCustomVariableStorage() || f.hasVarArgs() || f.getParameterCount()!=definition.getArguments().length ||
            !convention.equals(f.getCallingConventionName()) || !f.getReturnType().isEquivalent(definition.getReturnType())) return false;
        for (int i=0;i<definition.getArguments().length;i++) {
            if (!f.getParameter(i).getDataType().isEquivalent(definition.getArguments()[i].getDataType())) return false;
        }
        return true;
    }

    /** Refine only native default primitive placeholders, not named structs,
     * analyst signatures, typedefs, or nested pointer interpretations. */
    private static boolean defaultPlaceholder(Parameter parameter) {
        if (parameter.getSource()!=SourceType.DEFAULT) return false;
        DataType type=parameter.getDataType();
        if (type instanceof AbstractIntegerDataType) return true;
        if (!(type instanceof Pointer pointer)) return false;
        DataType target=pointer.getDataType();
        return target!=null && (Undefined.isUndefined(target) || target instanceof AbstractIntegerDataType);
    }

    private static boolean inferredStatus(Function f,Context c) {
        return (DXE.equals(c.definition()) || PEIM.equals(c.definition())) &&
            f.getSignatureSource()==SourceType.ANALYSIS &&
            f.getReturn().getSource()==SourceType.ANALYSIS &&
            f.getReturnType() instanceof AbstractIntegerDataType &&
            f.getReturnType().getLength()==c.pointerSize();
    }

    // A frame setup such as MOV EBP,ESP reads the register, not an
    // argument. Use the stack offset relative to function entry as
    // recovered by Ghidra, including any pushes before the load.
    static boolean readsIa32EntryArgument(Instruction inst) {
        if (!"MOV".equals(inst.getMnemonicString()) || inst.getNumOperands()!=2 ||
                inst.getRegister(0)==null || inst.getRegister(0).getBitLength()!=32 ||
                inst.getRegister(1)!=null) return false;
        int word=inst.getProgram().getDefaultPointerSize();
        if (word!=4) return false;
        for (var ref:inst.getOperandReferences(1)) {
            if (ref instanceof ghidra.program.model.symbol.StackReference stack &&
                    ref.getReferenceType().isRead() && !ref.getReferenceType().isWrite() &&
                    (stack.getStackOffset()==word || stack.getStackOffset()==2*word))
                return true;
        }
        return false;
    }

    private static boolean systemTableLoad(Instruction inst) {
        if (!"MOV".equals(inst.getMnemonicString()) || inst.getNumOperands()!=2 ||
                inst.getRegister(0)==null || inst.getRegister(0).getBitLength()!=64 ||
                inst.getRegister(1)!=null) return false;
        Object[] parts=inst.getOpObjects(1);
        if (parts.length!=2) return false;
        boolean base=false, slot=false;
        for (Object part:parts) {
            if (part instanceof ghidra.program.model.lang.Register reg) base="RDX".equals(reg.getName());
            if (part instanceof ghidra.program.model.scalar.Scalar displacement) {
                long offset=displacement.getSignedValue();
                slot=offset==bootOffset(8) || offset==runtimeOffset(8);
            }
        }
        return base && slot;
    }

    // Only the straight-line prefix matters for incoming volatile argument registers.
    // Follow at most one direct initializer, with the original SystemTable still in RDX.
    static boolean x64StartupTableRead(Function entry) {
        var p=entry.getProgram();
        var function=entry;
        var at=entry.getEntryPoint();
        boolean originalRdx=true, tableRead=false;
        for (int i=0; i<64 && at!=null && function.getBody().contains(at); i++) {
            var inst=p.getListing().getInstructionAt(at);
            if (inst==null || inst.getFlowOverride()!=FlowOverride.NONE || inst.isFallThroughOverridden() ||
                    inst.getFlowType().isJump()) return false;
            for (Object input:inst.getInputObjects()) {
                if (input instanceof ghidra.program.model.lang.Register reg) {
                    var name=reg.getBaseRegister().getName();
                    if ("R8".equals(name) || "R9".equals(name)) return false;
                }
            }
            if (inst.getFlowType().isCall()) {
                if (function!=entry) return tableRead;
                var flows=inst.getFlows();
                if (inst.getFlowType().isComputed() || flows.length!=1) return false;
                function=p.getFunctionManager().getFunctionAt(flows[0]);
                if (function==null || function.equals(entry) || function.isExternal() || function.isThunk() ||
                        function.hasVarArgs() || function.hasCustomVariableStorage() ||
                        !inferred(function.getSignatureSource())) return false;
                at=flows[0];
                continue;
            }
            if ("RET".equals(inst.getMnemonicString()))
                return function!=entry && inst.getNumOperands()==0 && tableRead;
            if (originalRdx && systemTableLoad(inst)) tableRead=true;
            for (Object output:inst.getResultObjects()) {
                if (output instanceof ghidra.program.model.lang.Register reg &&
                        "RDX".equals(reg.getBaseRegister().getName())) originalRdx=false;
            }
            at=inst.getFallThrough();
        }
        return false;
    }

    // Ghidra sometimes infers unused argument registers, or EDX:EAX as
    // an IA32 result. Only refine analysis defaults at a verified FFS entry.
    private static boolean inferredWrapper(Function f, Context c) {
        if (f.getSignatureSource()!=SourceType.ANALYSIS ||
            !java.util.Arrays.stream(f.getParameters()).allMatch(a -> a.getSource()==SourceType.DEFAULT) ||
            f.getParameterCount()>4) return false;
        boolean x64 = DXE.equals(c.definition()) && c.pointerSize()==8 &&
            "__fastcall".equals(f.getCallingConventionName()) && f.getParameterCount()>2;
        boolean ia32 = PEIM.equals(c.definition()) && c.pointerSize()==4 &&
            "__fastcall".equals(f.getCallingConventionName()) && f.getParameterCount()<=2;
        if (!ia32 && !x64) return false;
        if (x64 && x64StartupTableRead(f)) return true;
        var it=f.getProgram().getListing().getInstructions(f.getBody(),true);
        boolean call=false, stackRead=false;
        for(int i=0;it.hasNext() && i<64;i++) {
            var inst=it.next();
            if(inst.getFlowType().isJump() || inst.getFlowOverride()!=FlowOverride.NONE ||
                    inst.isFallThroughOverridden()) return false;
            if(inst.getMnemonicString().equals("RET"))
                return !it.hasNext() && inst.getNumOperands()==0 && call && (!ia32 || stackRead);
            if(inst.getFlowType().isCall()) {call=true; continue;}
            for(var input:inst.getInputObjects()) {
                if(!(input instanceof ghidra.program.model.lang.Register register)) continue;
                String name=register.getBaseRegister().getName();
                if (ia32 && !call && ("ECX".equals(name) || "EDX".equals(name))) return false;
                if (x64 && ("R8".equals(name) || "R9".equals(name))) return false;
            }
            if (ia32 && !call && readsIa32EntryArgument(inst)) stackRead=true;
        }
        return false;
    }

    private static boolean inferredIa32ZeroStatus(Function f, Context c) {
        if (!PEIM.equals(c.definition()) || c.pointerSize()!=4 || f.getParameterCount()!=0 ||
            f.getSignatureSource()!=SourceType.ANALYSIS || f.getReturn().getSource()!=SourceType.ANALYSIS ||
            !(f.getReturnType() instanceof AbstractIntegerDataType) || f.getReturnType().getLength()!=8)
            return false;
        return hasIa32ZeroEpilogue(f);
    }

    // Only the fall-through path may enter the instructions following
    // the zeroing XOR. Reject branches to the RET or to an intervening POP.
    private static Instruction soleFallThrough(Function f, Instruction inst) {
        Address at=inst.getAddress();
        var program=f.getProgram();
        if (at.equals(f.getEntryPoint()) || program.getSymbolTable().isExternalEntryPoint(at) ||
                inst.getFlowOverride()!=FlowOverride.NONE || inst.isFallThroughOverridden()) return null;
        for (var ref:program.getReferenceManager().getReferencesTo(at))
            if (ref.getReferenceType().isFlow()) return null;
        Address prev=inst.getFallFrom();
        if (prev==null || !f.getBody().contains(prev)) return null;
        var source=program.getListing().getInstructionAt(prev);
        if (source==null || !at.equals(source.getFallThrough()) ||
                source.getFlowOverride()!=FlowOverride.NONE || source.isFallThroughOverridden())
            return null;
        return source;
    }

    static boolean hasIa32ZeroEpilogue(Function f) {
        var instructions=f.getProgram().getListing().getInstructions(f.getBody(),true);
        int returns=0;
        while(instructions.hasNext()) {
            var inst=instructions.next();
            if (inst.getFlowType().isJump() && inst.getFlowType().isComputed()) return false;
            if(!inst.getFlowType().isTerminal()) continue;
            if(!"RET".equals(inst.getMnemonicString()) || inst.getNumOperands()!=0) return false;
            var zero=soleFallThrough(f,inst);
            if(zero!=null && "POP".equals(zero.getMnemonicString()) && zero.getRegister(0)!=null &&
                !"EAX".equals(zero.getRegister(0).getBaseRegister().getName())) {
                zero=soleFallThrough(f,zero);
            }
            if(zero==null || !"XOR".equals(zero.getMnemonicString()) || zero.getRegister(0)==null ||
                !"EAX".equals(zero.getRegister(0).getName()) ||
                !zero.getRegister(0).equals(zero.getRegister(1))) return false;
            returns++;
        }
        return returns==1;
    }

    private static boolean inferred(SourceType source) {
        return source==SourceType.DEFAULT || source==SourceType.ANALYSIS;
    }

    private static String signatureBlocker(Function f,Context c) {
        if (!inferred(f.getSignatureSource())) return "protected signature source";
        if (f.hasCustomVariableStorage() || f.hasVarArgs()) return "custom storage or variable arguments";
        if (!inferred(f.getReturn().getSource()) || f.getReturn().getComment()!=null)
            return "protected return value";
        boolean wrapper=inferredWrapper(f,c);
        String existing=f.getCallingConventionName();
        String defaultConvention=f.getProgram().getCompilerSpec().getDefaultCallingConvention().getName();
        if (existing!=null && !existing.equals("unknown") && !existing.equals("default") &&
            !existing.equals(defaultConvention) && !existing.equals(c.convention()) && !wrapper)
            return "incompatible calling convention";
        if (!wrapper && f.getParameterCount()>(DXE_CORE.equals(c.definition())?1:2))
            return "extra parameters without wrapper evidence";
        for (Parameter param:f.getParameters()) {
            if (!inferred(param.getSource()) || param.getComment()!=null) return "protected parameter";
            if (!(Undefined.isUndefined(param.getDataType()) || defaultPlaceholder(param)) ||
                    param.getDataType().getLength()!=c.pointerSize()) return "non-placeholder parameter or width mismatch";
        }
        if (!(Undefined.isUndefined(f.getReturnType()) || f.getReturnType() instanceof VoidDataType ||
                inferredStatus(f,c) || inferredIa32ZeroStatus(f,c))) return "incompatible result type";
        return null;
    }

    private static Map<String,Object> verified(Program p, Context c, FunctionDefinition def,
            boolean verifyOnly, boolean changed) throws Exception {
        require(compatible(c.function(),def,c.convention()),"Native signature readback differs");
        var evidence=JsonHelper.mapOf("phase",c.phase(),"archive",c.archive(),"definition",c.definition(),
            "calling_convention",c.convention(),"entry",c.entry().toString(),"entry_space",c.entry().getAddressSpace().getName(),
            "entry_rva",Long.toUnsignedString(c.rva(),16),"pointer_size",c.pointerSize(),
            "source_sha256",p.getExecutableSHA256(),"domain_file_id",p.getDomainFile().getFileID(),
            "provenance_sha256",HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(p.getOptions(Program.PROGRAM_INFO).getString(PROVENANCE,"").getBytes(StandardCharsets.UTF_8))),
            "prototype",c.function().getSignature().getPrototypeString());
        if (!c.function().getEntryPoint().equals(c.entry())) {
            evidence.put("implementation_entry", c.function().getEntryPoint().toString());
            evidence.put("entry_transfer", "direct_jump");
        }
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
            .digest(JsonHelper.toJson(evidence).getBytes(StandardCharsets.UTF_8)));
        return JsonHelper.mapOf("success",true,"program",p.getName(),"path",p.getDomainFile().getPathname(),
            "verify_only",verifyOnly,"complete",true,"changed",changed,"state",verifyOnly?"verified":changed?"applied":"already_typed",
            "entry_abi_verified",true,"service_call_abi_verified",false,"signature_sha256",sha,"evidence",evidence);
    }

    static Map<String,Object> run(Program p,boolean verifyOnly) throws Exception {
        Context c;
        try { c=context(p); }
        catch (IllegalArgumentException e) {return unresolved(p,e.getMessage(),verifyOnly);}
        // A compatible existing signature is preserved verbatim. Verification
        // does not resolve or create types, and no existing analysis is cleared.
        try {
            var existing=validateTypes(p,c);
            if (compatible(c.function(),existing,c.convention())) return verified(p,c,existing,verifyOnly,false);
        } catch (IllegalArgumentException ignored) {
            // Missing types on a new program are expected; conflicting layouts
            // are checked again after non-replacing resolution.
        }
        if (verifyOnly) return unresolved(p,"Entry signature or native types are not verified",true);
        String blocker=signatureBlocker(c.function(),c);
        if (blocker!=null) return unresolved(p,"Existing entry signature preserved ("+blocker+")",false);
        // Caller owns the transaction. An exception after resolution rolls back
        // the entire change; KEEP_HANDLER must never replace existing types.
        var archiveFile=Application.getModuleDataFile("ghidra-firmware-utils",c.archive());
        try (var archive=FileDataTypeManager.openFileArchive(archiveFile,false)) {
            var manager=p.getDataTypeManager();
            List<String> paths=(PEIM.equals(c.definition()) || PEI_CORE.equals(c.definition()))?List.of(GUID,PPI,PEI_SERVICES,c.definition()):
                List.of(GUID,SYSTEM,BOOT,RUNTIME,c.definition());
            for (String path:paths) manager.resolve(requireType(archive,path),DataTypeConflictHandler.KEEP_HANDLER);
            var definition=validateTypes(p,c);
            List<Parameter> params=new ArrayList<>();
            for (var arg:definition.getArguments()) params.add(new ParameterImpl(arg.getName(),arg.getDataType(),p));
            c.function().updateFunction(c.convention(),new ReturnParameterImpl(definition.getReturnType(),p),
                params,Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.ANALYSIS);
            return verified(p,c,definition,false,true);
        }
    }

    private FirmwareUefiTypes() {}
}
