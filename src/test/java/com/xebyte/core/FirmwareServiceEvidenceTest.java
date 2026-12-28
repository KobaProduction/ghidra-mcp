package com.xebyte.core;

import ghidra.base.project.GhidraProject;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

public class FirmwareServiceEvidenceTest {
    @Test public void scanContinuesBeyondTheFormerFunctionLimit() throws Exception {
        var project=GhidraProject.createProject(temp.getRoot().getAbsolutePath(),"test-large-service-scan",false);
        var builder=new ProgramBuilder("many-calls",ProgramBuilder._X64,"gcc",null);
        try {
            var p=builder.getProgram();
            int candidates=513;
            var text=builder.createMemory(".text","0x1000",candidates*4);
            builder.withTransaction(()->{
                text.setExecute(true);
                p.setExecutableSHA256("b".repeat(64));
            });
            for (int i=0;i<candidates;i++) {
                String at="0x"+Integer.toHexString(0x1000+i*4);
                builder.setBytes(at,"ff d0 c3");
                builder.disassemble(at,3);
                builder.createFunction(at);
            }
            project.getRootFolder().createFile("many-calls",p,TaskMonitor.DUMMY);
            var result=FirmwareServiceEvidence.analyze(p,SCOPE,true);
            assertEquals(result.toString(),true,result.get("complete"));
            assertEquals(candidates,result.get("decompiled_functions"));
            assertEquals(0,result.get("decompile_failures"));
            assertEquals(false,result.get("persisted"));
        } finally {
            builder.dispose();
            project.close();
        }
    }

    @Rule public TemporaryFolder temp=new TemporaryFolder();
    private static final String SCOPE="e".repeat(64);

    @BeforeClass public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    private void saveFixture(GhidraProject project,String name,boolean producer) throws Exception {
        ProgramBuilder builder=new ProgramBuilder(name,ProgramBuilder._X64,"gcc",null);
        try {
            Program p=builder.getProgram();
            builder.createMemory(".data","0x1000",0x100);
            builder.setBytes("0x1000","78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc");
            builder.applyDataType("0x1000",new StructureDataType("EFI_GUID",16));
            builder.createMemory(".text","0x2000",0x200);
            builder.withTransaction(() -> p.getMemory().getBlock(".text").setExecute(true));
            builder.setBytes("0x2000",producer
                    ? "31 ff be 00 10 00 00 31 d2 31 c9 e8 f0 00 00 00 c3"
                    : "bf 00 10 00 00 31 f6 31 d2 e8 f2 00 00 00 c3");
            builder.setBytes("0x2100","31 c0 c3");
            builder.disassemble("0x2100",3);
            builder.disassemble("0x2000",producer?17:15);
            builder.createFunction("0x2100");
            builder.createFunction("0x2000");
            new com.xebyte.headless.DirectThreadingStrategy().executeWrite(p,"fixture signature",() -> {
                Function callee=p.getFunctionManager().getFunctionAt(builder.addr("0x2100"));
                callee.setName(producer?"EFI_INSTALL_PROTOCOL_INTERFACE":"EFI_LOCATE_PROTOCOL",SourceType.USER_DEFINED);
                DataType guid=p.getListing().getDefinedDataAt(builder.addr("0x1000")).getDataType();
                List<Parameter> params=new ArrayList<>();
                for(int i=0;i<(producer?4:3);i++) {
                    DataType type=i==(producer?1:0)?new PointerDataType(guid,8)
                            :new PointerDataType(VoidDataType.dataType,8);
                    params.add(new ParameterImpl("arg"+i,type,p));
                }
                callee.updateFunction(null,new ReturnParameterImpl(IntegerDataType.dataType,p),params,
                    Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.USER_DEFINED);
                if (producer) p.getSymbolTable().addExternalEntryPoint(builder.addr("0x2100"));
                p.setExecutableSHA256((producer?"b":"a").repeat(64));
                return null;
            });
            project.getRootFolder().createFile(name,p,TaskMonitor.DUMMY);
        } finally {builder.dispose();}
    }

    private String saveAbiOnly(GhidraProject project, String name) throws Exception {
        var p = project.openProgram("/", name, false);
        try {
            var tx = new com.xebyte.headless.DirectThreadingStrategy();
            var saved = tx.executeWrite(p, "scan typed service",
                () -> FirmwareServiceEvidence.analyze(p, SCOPE, false));
            var evidence = FirmwareServiceEvidence.records(p, SCOPE, (String)saved.get("evidence_sha256"));
            assertEquals(1, evidence.size());
            // Replay the ABI-only representation at the same native call and GUID bytes.
            tx.executeWrite(p, "remove listing type", () -> {
                var at = p.getAddressFactory().getAddress("0x1000");
                p.getListing().clearCodeUnits(at, at.add(15), false);
                var row = new java.util.LinkedHashMap<>(evidence.getFirst());
                row.put("guid_evidence_kind", "native_abi_guid_argument_bytes");
                var map = p.getUsrPropertyManager().getStringPropertyMap("BriareusFirmwareServices.v1." + SCOPE);
                map.add(map.getPropertyIterator().next(), JsonHelper.toJson(row));
                return null;
            });
            assertEquals(List.of(), FirmwareGuidRelations.collect(p, SCOPE).get("observations"));
            project.save(p);
            return FirmwareServiceEvidence.read(p, SCOPE, null).digest();
        } finally {
            project.close(p);
        }
    }

    @Test public void abiOnlyPairIsPlannedAndVerifiedAfterReopen() throws Exception {
        String root = temp.getRoot().getAbsolutePath();
        var project = GhidraProject.createProject(root, "abi-pairs", false);
        project.setDeleteOnClose(false);
        String consumer, producer;
        try {
            saveFixture(project, "consumer.efi", false);
            saveFixture(project, "producer.efi", true);
            consumer = saveAbiOnly(project, "consumer.efi");
            producer = saveAbiOnly(project, "producer.efi");
        } finally { project.close(); }
        project = GhidraProject.openProject(root, "abi-pairs");
        try {
            var owner = new FirmwareRelationRun();
            var strategy = new com.xebyte.headless.DirectThreadingStrategy();
            var data = project.getProjectData();
            var args = JsonHelper.mapOf("services", false, "refresh", List.of(), "programs", List.of(
                JsonHelper.mapOf("path", "/consumer.efi"), JsonHelper.mapOf("path", "/producer.efi")));
            var disabled = owner.request(data, strategy, SCOPE, JsonHelper.toJson(args));
            assertEquals(0, disabled.get("pairs"));
            args.put("services", true);
            args.put("programs", List.of(
                JsonHelper.mapOf("path", "/consumer.efi", "service_sha256", consumer),
                JsonHelper.mapOf("path", "/producer.efi", "service_sha256", producer)));
            for (var refresh : List.of(List.of(), List.of("/producer.efi"))) {
                args.put("refresh", refresh);
                var plan = owner.request(data, strategy, SCOPE, JsonHelper.toJson(args));
                assertEquals(1, plan.get("pairs"));
                var step = JsonHelper.toJson(JsonHelper.mapOf("cursor", plan.get("cursor")));
                var result = owner.request(data, strategy, SCOPE, step);
                assertEquals(true, result.get("verified"));
                assertEquals(0, result.get("source"));
                assertEquals(List.of(List.of(1, 0, 1)), result.get("edges"));
                assertEquals(0, result.get("relation_count"));
                assertEquals(0, result.get("resolved_calls"));
                assertFalse(result.containsKey("cursor"));
            }
        } finally { project.close(); }
    }

    @Test public void typedGuidsAndDescriptorsRequireStableStorage() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        var project=GhidraProject.createProject(root,"test-mutable-arguments",false);
        project.setDeleteOnClose(false);
        try {
            saveFixture(project,"consumer.efi",false);
            saveInterfaceFixture(project,"publisher.efi",true,0);
        } finally { project.close(); }
        project=GhidraProject.openProject(root,"test-mutable-arguments");
        try {
            var tx=new com.xebyte.headless.DirectThreadingStrategy();
            for (String file:List.of("consumer.efi","publisher.efi")) {
                var p=project.openProgram("/",file,false);
                var before=tx.executeWrite(p,"save initial arguments",()->FirmwareServiceEvidence.analyze(p,SCOPE,false));
                assertEquals(before.toString(),1,before.get("observation_count"));
                String digest=(String)before.get("evidence_sha256");
                assertEquals(1,FirmwareServiceEvidence.linkRecords(p,SCOPE,digest).size());
                boolean descriptor=file.equals("publisher.efi");
                var dest=p.getAddressFactory().getAddress(descriptor?"0x1048":"0x1008");
                tx.executeWrite(p,"late write to typed argument",()->{
                    p.getReferenceManager().addMemoryReference(p.getAddressFactory().getAddress("0x2000"),
                        dest,ghidra.program.model.symbol.RefType.WRITE,SourceType.ANALYSIS,-1);
                    return null;
                });
                var after=FirmwareServiceEvidence.analyze(p,SCOPE,true);
                assertEquals(after.toString(),true,after.get("complete"));
                assertEquals(file+" "+after,0,after.get("observation_count"));
                assertThrows(IllegalStateException.class,()->FirmwareServiceEvidence.linkRecords(p,SCOPE,digest));
                assertNotNull(p.getListing().getDefinedDataContaining(dest));
            }
        } finally { project.close(); }
    }

    @Test public void savedNativeDescriptorListRechecksItsTerminator() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        var project=GhidraProject.createProject(root,"test-descriptor-cache",false);
        project.setDeleteOnClose(false);
        try { saveInterfaceFixture(project,"publisher.efi",true,0); }
        finally { project.close(); }
        project=GhidraProject.openProject(root,"test-descriptor-cache");
        try {
            var p=project.openProgram("/","publisher.efi",false);
            var tx=new com.xebyte.headless.DirectThreadingStrategy();
            var saved=tx.executeWrite(p,"save typed call",()->FirmwareServiceEvidence.analyze(p,SCOPE,false));
            var row=FirmwareServiceEvidence.records(p,SCOPE,(String)saved.get("evidence_sha256")).getFirst();
            var first=p.getAddressFactory().getAddress("0x1040");
            var second=first.add(24);
            // Replay the v1 native-list representation of the same PPI call.
            tx.executeWrite(p,"two descriptor fixture",()->{
                p.getMemory().setLong(first,0x10L);
                p.getMemory().setLong(second,0x80000010L);
                p.getMemory().setLong(second.add(8),0x1000L);
                var entries=new ArrayList<java.util.Map<String,Object>>();
                for(int i=0;i<2;i++) {
                    var item=new java.util.LinkedHashMap<>(row);
                    item.put("descriptor_index",i);
                    item.put("descriptor_count",2);
                    item.put("descriptor_evidence_kind","native_abi_initialized_descriptor");
                    var slot=first.add(24L*i);
                    item.put("descriptor",JsonHelper.mapOf("address",slot.toString(false),
                        "address_space",slot.getAddressSpace().getName()));
                    entries.add(item);
                }
                var envelope=JsonHelper.mapOf("kind","typed_static_service_call_list",
                    "program_identity",row.get("program_identity"),"observations",entries);
                var map=p.getUsrPropertyManager().getStringPropertyMap("BriareusFirmwareServices.v1."+SCOPE);
                map.add(map.getPropertyIterator().next(),JsonHelper.toJson(envelope));
                return null;
            });
            String digest=FirmwareServiceEvidence.read(p,SCOPE,null).digest();
            assertEquals(2,FirmwareServiceEvidence.linkRecords(p,SCOPE,digest).size());
            tx.executeWrite(p,"truncate descriptor list",()->{
                p.getMemory().setLong(second,0x10L);
                return null;
            });
            assertThrows(IllegalStateException.class,()->FirmwareServiceEvidence.linkRecords(p,SCOPE,digest));
            assertEquals(2,FirmwareServiceEvidence.read(p,SCOPE,digest).count());
        } finally { project.close(); }
    }

    @Test public void cachedCallsCannotLinkAfterGuidStorageChanges() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        var project=GhidraProject.createProject(root,"test-stale-guid",false);
        project.setDeleteOnClose(false);
        try {
            saveFixture(project,"consumer.efi",false);
            saveFixture(project,"producer.efi",true);
        } finally { project.close(); }
        project=GhidraProject.openProject(root,"test-stale-guid");
        try {
            var a=project.openProgram("/","consumer.efi",false);
            var b=project.openProgram("/","producer.efi",false);
            var tx=new com.xebyte.headless.DirectThreadingStrategy();
            var ca=tx.executeWrite(a,"save consumer",()->FirmwareServiceEvidence.analyze(a,SCOPE,false));
            var pb=tx.executeWrite(b,"save producer",()->FirmwareServiceEvidence.analyze(b,SCOPE,false));
            String ah=(String)ca.get("evidence_sha256"),bh=(String)pb.get("evidence_sha256");
            assertEquals(1,FirmwareGuidRelations.linkServices(a,b,SCOPE,ah,bh,true).get("relation_count"));
            tx.executeWrite(b,"late write to producer GUID",()->{
                b.getReferenceManager().addMemoryReference(b.getAddressFactory().getAddress("0x2000"),
                    b.getAddressFactory().getAddress("0x100f"),ghidra.program.model.symbol.RefType.WRITE,SourceType.ANALYSIS,-1);
                return null;
            });
            assertThrows(IllegalStateException.class,()->FirmwareGuidRelations.linkServices(a,b,SCOPE,ah,bh,true));
            assertEquals(0,FirmwareGuidRelations.link(a,b,SCOPE,true).get("relation_count"));
            assertEquals(1,FirmwareServiceEvidence.read(b,SCOPE,bh).count());
            tx.executeWrite(a,"change GUID bytes in place",()->{
                a.getMemory().setByte(a.getAddressFactory().getAddress("0x1000"),(byte)0x55);
                return null;
            });
            assertThrows(IllegalStateException.class,()->FirmwareServiceEvidence.linkRecords(a,SCOPE,ah));
        } finally { project.close(); }
    }

    @Test public void typedStaticServiceDependenciesAndNativeBindingsPersistWithoutInventedCalls() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        GhidraProject project=GhidraProject.createProject(root,"typed-services",false);
        project.setDeleteOnClose(false);
        try {saveFixture(project,"consumer.efi",false);saveFixture(project,"producer.efi",true);}
        finally {project.close();}
        project=GhidraProject.openProject(root,"typed-services");
        String digest;
        try {
            Program a=project.openProgram("/","consumer.efi",false);
            Program b=project.openProgram("/","producer.efi",false);
            var threading=new com.xebyte.headless.DirectThreadingStrategy();
            var preview=FirmwareServiceEvidence.analyze(a,SCOPE,true);
            assertEquals(preview.toString(),1,preview.get("observation_count"));
            assertEquals(0,FirmwareServiceEvidence.read(a,SCOPE,null).count());
            var ca=threading.executeWrite(a,"consumer evidence",()->FirmwareServiceEvidence.analyze(a,SCOPE,false));
            var pb=threading.executeWrite(b,"producer evidence",()->FirmwareServiceEvidence.analyze(b,SCOPE,false));
            assertEquals(ca.toString(),true,ca.get("complete"));
            assertEquals(pb.toString(),true,pb.get("complete"));
            assertEquals(ca.toString(),1,ca.get("observation_count"));
            assertEquals(pb.toString(),1,pb.get("observation_count"));
            String ah=(String)ca.get("evidence_sha256"),bh=(String)pb.get("evidence_sha256");
            var linked=threading.executeWrite(a,"static dependency",
                ()->FirmwareGuidRelations.linkServices(a,b,SCOPE,ah,bh,false));
            assertEquals(linked.toString(),1,linked.get("relation_count"));
            assertEquals(0,linked.get("resolved_calls"));
            assertEquals(0,FirmwareGuidRelations.linkServices(b,a,SCOPE,bh,ah,true).get("relation_count"));
            digest=(String)linked.get("relation_sha256");
            threading.executeWrite(a,"native import fixture",()->{
                var em=a.getExternalManager();
                em.addExtFunction("fixture_library","EFI_INSTALL_PROTOCOL_INTERFACE",null,SourceType.IMPORTED);
                em.setExternalPath("fixture_library","/producer.efi",true);
                return null;
            });
            var bindings=threading.executeWrite(a,"native import bindings",()->FirmwareGuidRelations.link(a,b,SCOPE,false));
            assertEquals(bindings.toString(),1,bindings.get("native_import_binding_count"));
            project.save(a);project.save(b);
        } finally {project.close();}
        project=GhidraProject.openProject(root,"typed-services");
        try {
            Program a=project.openProgram("/","consumer.efi",false);
            var graph=FirmwareGuidRelations.readServices(a,"/producer.efi",SCOPE);
            assertEquals(digest,graph.get("relation_sha256"));
            assertEquals(1,graph.get("relation_count"));
            assertEquals(0,graph.get("resolved_calls"));
            assertTrue(graph.toString().contains("runtime_success_verified=false"));
            assertEquals(1,FirmwareGuidRelations.read(a,"/producer.efi",SCOPE).get("native_import_binding_count"));
        } finally {project.close();}
    }
    private void saveInterfaceFixture(GhidraProject project,String name,boolean producer) throws Exception {
        saveInterfaceFixture(project,name,producer,0);
    }

    // construction=1: assigned method; construction=2: subsequent null write.
    private void saveInterfaceFixture(GhidraProject project,String name,boolean producer,int construction) throws Exception {
        var builder=new ProgramBuilder(name,ProgramBuilder._X64,"windows",null);
        try {
            Program p=builder.getProgram();
            builder.createMemory(".data","0x1000",0x300);
            builder.setBytes("0x1000","78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc");
            builder.createMemory(".text","0x2000",0x300);
            builder.withTransaction(()->p.getMemory().getBlock(".text").setExecute(true));
            String code=producer?"48 83 ec 28 31 c9 ba 40 10 00 00 e8 f0 00 00 00 48 83 c4 28 c3":
                "48 83 ec 38 31 c9 ba 00 10 00 00 45 31 c0 45 31 c9 48 c7 44 24 20 00 11 00 00 e8 e1 00 00 00 48 8b 04 25 00 11 00 00 ff 10 48 83 c4 38 c3";
            if(producer && construction!=0){
                builder.withTransaction(()->p.getMemory().getBlock(".data").setWrite(true));
                String writes="48 c7 04 25 80 10 00 00 00 22 00 00 ";
                if(construction==2)writes+="48 c7 04 25 80 10 00 00 00 00 00 00 ";
                code="48 83 ec 28 "+writes+"31 c9 ba 40 10 00 00 e8 "+
                    (construction==1?"e4":"d8")+" 00 00 00 48 83 c4 28 c3";
            }
            builder.setBytes("0x2000",code);
            builder.setBytes("0x2100","31 c0 c3");
            builder.setBytes("0x2200","31 c0 c3");
            builder.disassemble("0x2100",3);builder.createFunction("0x2100");
            builder.disassemble("0x2200",3);builder.createFunction("0x2200");
            builder.disassemble("0x2000",code.split(" ").length);builder.createFunction("0x2000");
            if(producer) {
                builder.setBytes("0x1040","10 00 00 80 00 00 00 00 00 10 00 00 00 00 00 00 80 10 00 00 00 00 00 00");
                builder.setBytes("0x1080",construction==1?"00 00 00 00 00 00 00 00":"00 22 00 00 00 00 00 00");
            }
            var threading=new com.xebyte.headless.DirectThreadingStrategy();
            threading.executeWrite(p,"synthetic native interface types",()->{
                var mgr=p.getDataTypeManager();
                var guid=mgr.resolve(new StructureDataType("EFI_GUID",16,mgr),DataTypeConflictHandler.KEEP_HANDLER);
                p.getListing().createData(builder.addr("0x1000"),guid);
                var def=new FunctionDefinitionDataType("FixtureMethod",mgr);
                def.setReturnType(UnsignedLongLongDataType.dataType);
                def.setCallingConvention("__fastcall");
                var iface=new StructureDataType("FIXTURE_PPI",0,mgr);
                iface.add(new PointerDataType(def,8,mgr),"Method",null);
                var resolved=mgr.resolve(iface,DataTypeConflictHandler.KEEP_HANDLER);
                var descriptor=new StructureDataType("EFI_PEI_PPI_DESCRIPTOR",0,mgr);
                descriptor.add(UnsignedLongLongDataType.dataType,"Flags",null);
                descriptor.add(new PointerDataType(guid,8,mgr),"Guid",null);
                descriptor.add(new PointerDataType(VoidDataType.dataType,8,mgr),"Ppi",null);
                var desc=mgr.resolve(descriptor,DataTypeConflictHandler.KEEP_HANDLER);
                if(producer) {
                    p.getListing().createData(builder.addr("0x1040"),desc);
                    p.getListing().createData(builder.addr("0x1080"),resolved);
                    for(String[] pair:construction!=1?new String[][]{{"0x1048","0x1000"},{"0x1050","0x1080"},{"0x1080","0x2200"}}:
                        new String[][]{{"0x1048","0x1000"},{"0x1050","0x1080"}})
                        p.getReferenceManager().addMemoryReference(builder.addr(pair[0]),builder.addr(pair[1]),
                            ghidra.program.model.symbol.RefType.DATA,SourceType.USER_DEFINED,0);
                    var method=p.getFunctionManager().getFunctionAt(builder.addr("0x2200"));
                    method.updateFunction("__fastcall",new ReturnParameterImpl(UnsignedLongLongDataType.dataType,p),
                        List.of(),Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.USER_DEFINED);
                } else {
                    p.getListing().clearCodeUnits(builder.addr("0x1100"),builder.addr("0x1107"),false);
                    p.getListing().createData(builder.addr("0x1100"),new PointerDataType(resolved,8,mgr));
                }
                Function callee=p.getFunctionManager().getFunctionAt(builder.addr("0x2100"));
                callee.setName(producer?"EFI_PEI_INSTALL_PPI":"EFI_PEI_LOCATE_PPI",SourceType.USER_DEFINED);
                List<Parameter> params=new ArrayList<>();
                for(int i=0;i<(producer?2:5);i++) {
                    DataType type=i==1?new PointerDataType(producer?desc:guid,8,mgr):
                        i==4?new PointerDataType(new PointerDataType(VoidDataType.dataType,8,mgr),8,mgr):
                        new PointerDataType(VoidDataType.dataType,8,mgr);
                    params.add(new ParameterImpl("arg"+i,type,p));
                }
                callee.updateFunction("__fastcall",new ReturnParameterImpl(UnsignedLongLongDataType.dataType,p),
                    params,Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.USER_DEFINED);
                p.setExecutableSHA256((producer?"d":"c").repeat(64));
                return null;
            });
            project.getRootFolder().createFile(name,p,TaskMonitor.DUMMY);
        } finally {builder.dispose();}
    }
    @Test public void constructedMethodPublicationLinksWithoutChangingNativeBytes() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        GhidraProject project=GhidraProject.createProject(root,"constructed-interface",false);
        project.setDeleteOnClose(false);
        try {
            saveInterfaceFixture(project,"consumer.efi",false);
            saveInterfaceFixture(project,"producer.efi",true,1);
            saveInterfaceFixture(project,"clobbered.efi",true,2);
        } finally {project.close();}
        project=GhidraProject.openProject(root,"constructed-interface");
        String digest;
        try {
            Program a=project.openProgram("/","consumer.efi",false);
            Program b=project.openProgram("/","producer.efi",false);
            Program c=project.openProgram("/","clobbered.efi",false);
            var threading=new com.xebyte.headless.DirectThreadingStrategy();
            var ca=threading.executeWrite(a,"consumer evidence",()->FirmwareServiceEvidence.analyze(a,SCOPE,false));
            var pb=threading.executeWrite(b,"constructed publication",()->FirmwareServiceEvidence.analyze(b,SCOPE,false));
            var pc=threading.executeWrite(c,"clobbered publication",()->FirmwareServiceEvidence.analyze(c,SCOPE,false));
            String ah=(String)ca.get("evidence_sha256"),bh=(String)pb.get("evidence_sha256"),ch=(String)pc.get("evidence_sha256");
            assertEquals(pb.toString(),1,pb.get("observation_count"));
            var prod=FirmwareServiceEvidence.records(b,SCOPE,bh).getFirst();
            assertTrue(prod.toString(),prod.containsKey("interface_publication"));
            assertTrue(prod.toString(),prod.toString().contains("typed_constructed_interface_table"));
            assertTrue(prod.toString(),prod.toString().contains("native_same_block_pointer_store"));
            assertEquals(0,b.getMemory().getLong(b.getAddressFactory().getDefaultAddressSpace().getAddress(0x1080)));
            // The clobbered fixture starts with a seemingly valid static
            // pointer. Neither the old bytes nor the earlier store may be
            // substituted for the actual overwritten publication value.
            assertEquals(0x2200,c.getMemory().getLong(c.getAddressFactory().getDefaultAddressSpace().getAddress(0x1080)));
            assertFalse(FirmwareServiceEvidence.records(c,SCOPE,ch).getFirst().containsKey("interface_publication"));
            var linked=threading.executeWrite(a,"constructed interface method",()->FirmwareGuidRelations.linkServices(a,b,SCOPE,ah,bh,false));
            assertEquals(linked.toString(),1,linked.get("interface_candidate_count"));
            assertEquals(0,linked.get("resolved_calls"));
            assertEquals(0,FirmwareGuidRelations.linkServices(a,c,SCOPE,ah,ch,true).get("interface_candidate_count"));
            digest=(String)linked.get("relation_sha256");
            project.save(a);project.save(b);project.save(c);
        }finally{project.close();}
        project=GhidraProject.openProject(root,"constructed-interface");
        try {
            Program a=project.openProgram("/","consumer.efi",false),b=project.openProgram("/","producer.efi",false);
            var saved=FirmwareGuidRelations.readServices(a,"/producer.efi",SCOPE);
            assertEquals(digest,saved.get("relation_sha256"));
            assertEquals(true,FirmwareGuidRelations.validate(a,b,SCOPE,true).get("current"));
            assertEquals(0,saved.get("resolved_calls"));
            assertTrue(saved.toString(),saved.toString().contains("producer_publication_kind=typed_constructed_interface_table"));
            assertTrue(saved.toString(),saved.toString().contains("native_same_block_pointer_store"));
        }finally{project.close();}
    }

    @Test public void actualNativePpiPublicationAndLocatedMethodCandidate() throws Exception {
        String root=temp.getRoot().getAbsolutePath();
        GhidraProject project=GhidraProject.createProject(root,"native-interface",false);
        project.setDeleteOnClose(false);
        try {saveInterfaceFixture(project,"consumer.efi",false);saveInterfaceFixture(project,"producer.efi",true);}
        finally {project.close();}
        project=GhidraProject.openProject(root,"native-interface");
        try {
            Program a=project.openProgram("/","consumer.efi",false),b=project.openProgram("/","producer.efi",false);
            var threading=new com.xebyte.headless.DirectThreadingStrategy();
            var ca=threading.executeWrite(a,"consumer evidence",()->FirmwareServiceEvidence.analyze(a,SCOPE,false));
            var pb=threading.executeWrite(b,"producer evidence",()->FirmwareServiceEvidence.analyze(b,SCOPE,false));
            assertEquals(ca.toString(),1,ca.get("observation_count"));assertEquals(pb.toString(),1,pb.get("observation_count"));
            String ah=(String)ca.get("evidence_sha256"),bh=(String)pb.get("evidence_sha256");
            var cons=FirmwareServiceEvidence.records(a,SCOPE,ah).getFirst();
            var prod=FirmwareServiceEvidence.records(b,SCOPE,bh).getFirst();
            assertTrue(prod.toString(),prod.containsKey("interface_publication"));
            if(!cons.containsKey("interface_uses")) {
                var d=new ghidra.app.decompiler.DecompInterface();
                try {
                    d.openProgram(a);
                    var f=a.getFunctionManager().getFunctionAt(a.getAddressFactory().getDefaultAddressSpace().getAddress(0x2000));
                    var r=d.decompileFunction(f,15,TaskMonitor.DUMMY);
                    var ops=r.getHighFunction().getPcodeOps();
                    while(ops.hasNext()) {
                        var op=ops.next();
                        System.out.println("FIXTURE Pcode: "+op.getSeqnum()+" "+op);
                        for(var v:op.getInputs()) System.out.println("   "+v+" def="+v.getDef()+" type="+(v.getHigh()==null?"null":v.getHigh().getDataType()));
                    }
                } finally {d.dispose();}
            }
            assertTrue(cons.toString(),cons.containsKey("interface_uses"));
            var linked=threading.executeWrite(a,"conditional interface method",
                ()->FirmwareGuidRelations.linkServices(a,b,SCOPE,ah,bh,false));
            assertEquals(linked.toString(),1,linked.get("interface_candidate_count"));
            assertEquals(0,linked.get("resolved_calls"));
            assertEquals(true,FirmwareGuidRelations.validate(a,b,SCOPE,true).get("current"));
            project.save(a);project.save(b);
            threading.executeWrite(a,"fixture change GUID",()->{
                a.getMemory().setByte(a.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000),(byte)0x79);
                return null;
            });
            assertEquals(false,FirmwareGuidRelations.validate(a,b,SCOPE,true).get("current"));
        } finally {project.close();}
    }
}
