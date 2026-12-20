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
        require(!function.isThunk(),"Verified entry is a thunk; target ABI not verified");
        return new Context(phase,size==4?"uefi_ia32.gdt":"uefi_x64.gdt",definition,convention,size,rva,entry,function);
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

    private static FunctionDefinition validateTypes(Program p,Context c) {
        int n=c.pointerSize();
        var m=p.getDataTypeManager();
        require(m.getDataOrganization().getPointerSize()==n,"Native datatype pointer size mismatch");
        var guid=structure(m,GUID,16);
        field(guid,"Data1",0,4);
        field(guid,"Data2",4,2);
        field(guid,"Data3",6,2);
        field(guid,"Data4",8,8);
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
            require(pointer(field(st,"BootServices",n==4?60:96,n).getDataType(),n,1,BOOT),"Invalid BootServices pointer");
            require(pointer(field(st,"RuntimeServices",n==4?56:88,n).getDataType(),n,1,RUNTIME),"Invalid RuntimeServices pointer");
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

    private static boolean untyped(Function f,Context c) {
        String existing=f.getCallingConventionName();
        String defaultConvention=f.getProgram().getCompilerSpec().getDefaultCallingConvention().getName();
        if (existing!=null && !existing.equals("unknown") && !existing.equals("default") &&
            !existing.equals(defaultConvention) && !existing.equals(c.convention())) return false;
        return (f.getSignatureSource()==SourceType.DEFAULT || f.getSignatureSource()==SourceType.ANALYSIS) &&
            !f.hasCustomVariableStorage() && !f.hasVarArgs() && f.getParameterCount()<=(DXE_CORE.equals(c.definition())?1:2) &&
            java.util.Arrays.stream(f.getParameters()).allMatch(param->
                (param.getSource()==SourceType.DEFAULT || param.getSource()==SourceType.ANALYSIS) &&
                param.getComment()==null && (Undefined.isUndefined(param.getDataType()) ||
                    defaultPlaceholder(param)) &&
                param.getDataType().getLength()==c.pointerSize()) &&
            (Undefined.isUndefined(f.getReturnType()) || f.getReturnType() instanceof VoidDataType || inferredStatus(f,c)) &&
            (f.getReturn().getSource()==SourceType.DEFAULT || f.getReturn().getSource()==SourceType.ANALYSIS) &&
            f.getReturn().getComment()==null;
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
        if (!untyped(c.function(),c)) return unresolved(p,"Existing entry signature preserved",false);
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
