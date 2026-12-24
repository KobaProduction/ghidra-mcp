package com.xebyte.headless;

import com.xebyte.core.AnalysisService;
import com.xebyte.core.JsonHelper;
import ghidra.GhidraApplicationLayout;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import org.junit.Test;
import org.junit.Rule;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

public class FirmwareContainerInventoryTest {
    private static GhidraMCPHeadlessServer systemScripts;

    @org.junit.BeforeClass public static void initializeAnalyzerScripts() throws Exception {
        if (!"1".equals(System.getenv("FIRMWARE_UTILS_FIXTURE"))) return;
        initializeGhidra();
        if (ghidra.app.script.GhidraScriptUtil.getBundleHost()==null) {
            systemScripts=new GhidraMCPHeadlessServer();
            systemScripts.initializeSystemAnalyzerBundles();
        }
    }

    @org.junit.AfterClass public static void releaseAnalyzerScripts() {
        if (systemScripts!=null) {
            systemScripts.stop();
            systemScripts=null;
        }
    }

    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private static byte[] fixture() { return fixture(new byte[]{'M','Z',0,0,0,0,0,0,0,0,0,0,0,0,0,0}); }
    private static byte[] fixture(byte[] executable) { return fixture(executable,0x10); }
    private static byte[] fixture(byte[] executable,int sectionType) {
        return FirmwareAutoSmoke.fixture(executable,sectionType);
    }

    private static void initializeGhidra() throws Exception {
        assumeTrue("1".equals(System.getenv("FIRMWARE_UTILS_FIXTURE")));
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        assertNotNull(install);
        if (!Application.isInitialized()) {
            var config = new HeadlessGhidraApplicationConfiguration(); config.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(install)), config);
        }
    }

    @Test public void compressedSectionsIncludeAlignedSiblings() throws Exception {
        initializeGhidra();
        FirmwareAutoSmoke.checkSectionStream(temp.getRoot().toPath(), true);
        FirmwareAutoSmoke.checkSectionStream(temp.getRoot().toPath(), false);
    }

    @Test public void actualNativeFvEnumerationAndDigest() throws Exception {
        initializeGhidra();
        byte[] image = fixture();
        File file = temp.newFile("firmware.bin"); Files.write(file.toPath(),image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var result = FirmwareContainerInventory.inventory(file,sha);
        assertEquals(result.toString(),true,result.get("native_traversal_complete"));
        assertEquals(false,result.get("corpus_complete"));
        assertEquals(sha,result.get("container_sha256"));
        var rows=(List<?>)result.get("sections");
        assertEquals(result.toString(),2,rows.size());
        var depex=rows.stream().map(r->(Map<?,?>)r).filter(r->"dispatch_expression".equals(r.get("kind"))).findFirst().orElseThrow();
        assertEquals("parsed",depex.get("depex_state"));
        assertEquals("12345678-1234-1234-1234-123456789abc",((Map<?,?>)depex.get("owner")).get("ffs_guid"));
        assertThrows(IllegalArgumentException.class,()->FirmwareContainerInventory.inventory(file,"0".repeat(64)));
    }
    // A minimal benign PE32+ EFI application: one executable section, a single return.
    private static byte[] peFixture() {
        byte[] bytes = new byte[1024];
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.put(0,(byte)'M').put(1,(byte)'Z').putInt(0x3c,0x80);
        b.position(0x80); b.putInt(0x4550).putShort((short)0x8664).putShort((short)1);
        b.putInt(0).putInt(0).putInt(0).putShort((short)0xf0).putShort((short)0x22);
        int o = b.position();
        b.putShort(o,(short)0x20b).putInt(o+4,0x200).putInt(o+16,0x1000).putInt(o+20,0x1000);
        b.putLong(o+24,0x400000L).putInt(o+32,0x1000).putInt(o+36,0x200);
        b.putShort(o+40,(short)6).putShort(o+48,(short)1).putInt(o+56,0x2000).putInt(o+60,0x200);
        b.putShort(o+68,(short)10).putLong(o+72,0x100000L).putLong(o+80,0x1000L);
        b.putLong(o+88,0x100000L).putLong(o+96,0x1000L).putInt(o+108,16);
        b.position(o+0xf0); b.put(new byte[]{'.','t','e','x','t',0,0,0});
        b.putInt(1).putInt(0x1000).putInt(0x200).putInt(0x200).putInt(0).putInt(0);
        b.putShort((short)0).putShort((short)0).putInt(0x60000020);
        b.put(0x200,(byte)0xc3);
        return bytes;
    }

    private static byte[] pe32Fixture() { return FirmwareAutoSmoke.pe32Fixture(); }

    private static byte[] teFixture() {
        byte[] bytes = new byte[512];
        var b = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.put((byte)'V').put((byte)'Z').putShort((short)0x8664);
        b.put((byte)1).put((byte)10).putShort((short)0x128);
        b.putInt(0x200).putInt(0x200).putLong(0x400000L).putLong(0).putLong(0);
        b.put(new byte[]{'.','t','e','x','t',0,0,0});
        b.putInt(1).putInt(0x200).putInt(1).putInt(0x200).putInt(0).putInt(0);
        b.putShort((short)0).putShort((short)0).putInt(0x60000020);
        b.put(0x100,(byte)0xc3);
        return bytes;
    }

    @Test public void temporarySectionStorageTracksImportAndExpires() throws Exception {
        assertEquals(256L << 20, FirmwareContainerInventory.cacheBudget(8L << 30));
        assertEquals(64L << 20, FirmwareContainerInventory.cacheBudget(512L << 20));
        initializeGhidra();
        byte[] image = fixture(peFixture());
        File file = temp.newFile("temporary.fv");
        Files.write(file.toPath(), image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot = FirmwareContainerInventory.prepare(file, sha);
        assertEquals(peFixture().length, snapshot.retainedBytes());
        snapshot.expireIdle(System.nanoTime() + java.util.concurrent.TimeUnit.MINUTES.toNanos(6));
        assertEquals(0, snapshot.retainedBytes());
        assertFalse(snapshot.inventory().isEmpty());
        var cancelled = FirmwareContainerInventory.prepare(file, sha);
        cancelled.releaseSections();
        cancelled.releaseSections();
        assertEquals(0, cancelled.retainedBytes());
    }

    @Test public void saveRunsQueuedHeadlessAnalysisInsideTransaction() throws Exception {
        initializeGhidra();
        byte[] image = fixture(peFixture());
        File file = temp.newFile("pending.fv");
        Files.write(file.toPath(), image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var prepared = FirmwareContainerInventory.prepare(file, sha);
        var row = ((List<?>)prepared.inventory().get("sections")).stream().map(r -> (Map<?,?>)r)
            .filter(r -> "native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner = new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(), "test-pending-analysis"));
        try {
            var result = FirmwareContainerInventory.importSection(owner, file, sha,
                (String)row.get("path"), (String)row.get("sha256"), prepared);
            var path = (String)result.get("path");
            var program = owner.openProgramFromProject(path);
            var service = new com.xebyte.core.ProgramScriptService(owner, new DirectThreadingStrategy());
            var manager = ghidra.app.plugin.core.analysis.AutoAnalysisManager.getAnalysisManager(program);
            var active = new java.util.concurrent.atomic.AtomicBoolean();
            var task = new ghidra.app.services.AbstractAnalyzer("Test pending save", "Test",
                    ghidra.app.services.AnalyzerType.BYTE_ANALYZER) {
                @Override public boolean added(Program p, ghidra.program.model.address.AddressSetView set,
                        TaskMonitor monitor, ghidra.app.util.importer.MessageLog log) {
                    active.set(p.getCurrentTransactionInfo() != null);
                    p.getOptions(Program.PROGRAM_INFO).setString("test pending", "saved");
                    return true;
                }
            };
            manager.scheduleOneTimeAnalysis(task, program.getMemory());
            var response = JsonHelper.parseJson(service.saveCurrentProgram(path).toJson());
            assertEquals(response.toString(), true, response.get("success"));
            assertTrue("pending analyzer had no transaction", active.get());
            assertNull(program.getCurrentTransactionInfo());
            assertTrue(owner.closeProgram(program));
            var reopened = owner.openProgramFromProject(path);
            assertEquals("saved", reopened.getOptions(Program.PROGRAM_INFO).getString("test pending", null));
        } finally { owner.closeProject(); }
    }

    @Test public void projectSaveCloseAndReopenInFreshWorker() throws Exception {
        initializeGhidra();
        byte[] image = fixture(peFixture());
        File file = temp.newFile("restart-persistence.fv");
        Files.write(file.toPath(), image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var prepared = FirmwareContainerInventory.prepare(file, sha);
        var row = ((List<?>) prepared.inventory().get("sections")).stream()
                .map(r -> (Map<?, ?>) r)
                .filter(r -> "native_executable_section_candidate".equals(r.get("kind")))
                .findFirst().orElseThrow();
        String projectName = "restart-persistence";
        var firstWorker = new HeadlessProgramProvider();
        assertTrue(firstWorker.createProject(temp.getRoot().getAbsolutePath(), projectName));
        String path;
        try {
            var imported = FirmwareContainerInventory.importSection(firstWorker, file, sha,
                    (String) row.get("path"), (String) row.get("sha256"), prepared);
            path = (String) imported.get("path");
            var program = firstWorker.openProgramFromProject(path);
            int tx = program.startTransaction("worker restart persistence marker");
            try {
                program.getOptions(Program.PROGRAM_INFO).setString("worker restart marker", "retained");
            } finally {
                program.endTransaction(tx, true);
            }
            var close = firstWorker.saveAndCloseProject();
            assertTrue(close.toJson(), close instanceof com.xebyte.core.Response.Ok);
            assertFalse(firstWorker.hasProject());
        } finally {
            if (firstWorker.hasProject()) firstWorker.closeProject();
        }
        var secondWorker = new HeadlessProgramProvider();
        assertTrue("saved project should be unlocked", secondWorker.openProject(
                new File(temp.getRoot(), projectName + ".gpr").getAbsolutePath()));
        try {
            assertEquals("no in-memory program survives worker restart", 0,
                    secondWorker.getAllOpenPrograms().length);
            var reopened = secondWorker.openProgramFromProject(path);
            assertEquals("retained", reopened.getOptions(Program.PROGRAM_INFO)
                    .getString("worker restart marker", null));
        } finally {
            secondWorker.closeProject();
        }
    }

    @Test public void actualNativeTeImport() throws Exception {
        initializeGhidra();
        byte[] image = fixture(teFixture(),0x12);
        File file = temp.newFile("real-te.fv"); Files.write(file.toPath(),image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var inventory = FirmwareContainerInventory.inventory(file,sha);
        var section = ((List<?>)inventory.get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"TE Image Section".equals(r.get("section_type"))).findFirst().orElseThrow();
        var owner = new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"firmware-te-import"));
        try {
            var imported = FirmwareContainerInventory.importSection(owner,file,sha,(String)section.get("path"),(String)section.get("sha256"));
            assertEquals(true,imported.get("verified"));
            assertEquals("x86:LE:64:default",imported.get("language"));
            var prepared = FirmwareContainerInventory.prepare(file, sha);
            var repeated = FirmwareContainerInventory.importSection(owner, file, sha,
                (String) section.get("path"), (String) section.get("sha256"), prepared);
            assertEquals(imported.get("domain_file_id"), repeated.get("domain_file_id"));
            assertEquals(true, repeated.get("reused"));
            assertEquals(0,owner.getAllOpenPrograms().length);
        } finally { owner.closeProject(); }
    }

    @Test public void preparedInventoryReuseChecksCurrentBytesAndPreservesNativeIdentity() throws Exception {
        initializeGhidra();
        byte[] image = fixture(peFixture());
        File file = temp.newFile("prepared.fv"); Files.write(file.toPath(),image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var prepared = FirmwareContainerInventory.prepare(file,sha);
        var row = ((List<?>)prepared.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        String path = (String)row.get("path"), sectionSha = (String)row.get("sha256");
        assertEquals(((Number) row.get("size_bytes")).longValue(), prepared.retainedBytes());
        assertThrows(UnsupportedOperationException.class, () -> prepared.inventory().clear());
        assertThrows(UnsupportedOperationException.class, row::clear);
        var owner = new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"prepared-firmware-import"));
        try {
            var rejected = FirmwareContainerInventory.prepare(file, sha);
            assertThrows(IllegalArgumentException.class,
                () -> FirmwareContainerInventory.importSection(owner,file,sha,path,"0".repeat(64),rejected));
            assertEquals(0, rejected.retainedBytes());
            var imported = FirmwareContainerInventory.importSection(owner,file,sha,path,sectionSha,prepared);
            assertEquals(0, prepared.retainedBytes());
            assertEquals(true,imported.get("native_inventory_reused"));
            assertEquals(true,imported.get("verified"));
            var saved = owner.loadProgramFromProject((String) imported.get("path"));
            assertNotNull(saved);
            try {
                assertEquals(path, saved.getExecutablePath());
                assertEquals(path, ghidra.formats.gfilesystem.FSRL.fromProgram(saved).getPath());
            } finally { owner.closeProgram(saved); }
            byte[] changed = image.clone(); changed[changed.length-1] ^= 1;
            Files.write(file.toPath(),changed);
            assertThrows(IllegalArgumentException.class,
                () -> FirmwareContainerInventory.importSection(owner,file,sha,path,sectionSha,prepared));
            Files.write(file.toPath(),image);
            File copy = temp.newFile("copy.fv"); Files.write(copy.toPath(),image);
            var repeated = FirmwareContainerInventory.importSection(owner,copy,sha,path,sectionSha,prepared);
            assertEquals(false,repeated.get("native_inventory_reused"));
            assertEquals(true,repeated.get("reused"));
            assertEquals(imported.get("domain_file_id"),repeated.get("domain_file_id"));
            assertEquals(0,owner.getAllOpenPrograms().length);
        } finally { owner.closeProject(); }
    }

    @Test public void actualNativePeImportAndIdempotentReadback() throws Exception {
        initializeGhidra();
        byte[] image = fixture(peFixture());
        File file = temp.newFile("real-pe.fv"); Files.write(file.toPath(),image);
        String sha = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var inventory = FirmwareContainerInventory.inventory(file,sha);
        var section = ((List<?>)inventory.get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        String path = (String)section.get("path"), sectionSha = (String)section.get("sha256");
        var owner = new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"firmware-import"));
        try {
            assertThrows(IllegalArgumentException.class,()->FirmwareContainerInventory.importSection(owner,file,sha,path,"0".repeat(64)));
            var imported = FirmwareContainerInventory.importSection(owner,file,sha,path,sectionSha);
            assertEquals(false,imported.get("reused"));
            assertEquals(true,imported.get("verified"));
            assertEquals(sectionSha,imported.get("source_sha256"));
            assertEquals(0,owner.getAllOpenPrograms().length);
            var repeated = FirmwareContainerInventory.importSection(owner,file,sha,path,sectionSha);
            assertEquals(true,repeated.get("reused"));
            assertEquals(imported.get("path"),repeated.get("path"));
            assertEquals(imported.get("domain_file_id"),repeated.get("domain_file_id"));
            assertEquals(0,owner.getAllOpenPrograms().length);
        } finally { owner.closeProject(); }
    }
    private void verifyTyping(byte[] exe, int sectionType, int ffsType, boolean protect) throws Exception {
        verifyTyping(exe,sectionType,ffsType,protect,false);
    }

    private void verifyTyping(byte[] exe, int sectionType, int ffsType, boolean protect, boolean conflict) throws Exception {
        verifyTyping(exe,sectionType,ffsType,protect,conflict,false);
    }

    private void verifyTyping(byte[] exe,int sectionType,int ffsType,boolean protect,boolean conflict,boolean placeholders) throws Exception {
        initializeGhidra();
        byte[] image=fixture(exe,sectionType);
        image[90]=(byte)ffsType;
        if (ffsType==7 || ffsType==12) image[99]=(byte)0x13;
        if (ffsType==10) image[99]=(byte)0x1c;
        if (ffsType==3 || ffsType==4 || ffsType==5 || ffsType==13) image[99]=(byte)0x19; // core fixture has no DEPEX
        File file=temp.newFile("typing.fv");
        Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var inventory=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)inventory.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"uefi-typing"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),inventory);
            String path=(String)imported.get("path");
            var threading=new DirectThreadingStrategy();
            var service=new AnalysisService(owner,threading,null);
            Program p=owner.openProgramFromProject(path);
            assertNotNull(p);
            var analysis=JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson());
            assertEquals(analysis.toString(),true,analysis.get("success"));
            var entry=p.getSymbolTable().getExternalEntryPointIterator().next();
            var f=p.getFunctionManager().getFunctionAt(entry);
            assertNotNull(f);
            threading.executeWrite(p,"preserve user name and comment",()->{
                f.setName("fixture_user_entry",SourceType.USER_DEFINED);
                f.setComment("keep this comment");
                if(placeholders) {
                    var fixtureProgram=f.getProgram();
                    var undefined=ghidra.program.model.data.Undefined.getUndefinedDataType(fixtureProgram.getDefaultPointerSize());
                    var pointer=new ghidra.program.model.data.PointerDataType(ghidra.program.model.data.IntegerDataType.dataType,fixtureProgram.getDefaultPointerSize());
                    f.updateFunction("__cdecl",new ghidra.program.model.listing.ReturnParameterImpl(
                        ghidra.program.model.data.IntegerDataType.dataType,fixtureProgram),
                        List.of(new ghidra.program.model.listing.ParameterImpl(null,undefined,fixtureProgram,SourceType.DEFAULT),
                            new ghidra.program.model.listing.ParameterImpl(null,pointer,fixtureProgram,SourceType.DEFAULT)),
                        ghidra.program.model.listing.Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.DEFAULT);
                    f.setSignatureSource(SourceType.ANALYSIS);
                    f.setReturnType(ghidra.program.model.data.IntegerDataType.dataType,SourceType.ANALYSIS);
                    assertEquals(SourceType.DEFAULT,f.getParameter(1).getSource());
                }
                if(protect) f.setSignatureSource(SourceType.USER_DEFINED);
                return null;
            });
            if (conflict) {
                var manager=p.getDataTypeManager();
                threading.executeWrite(p,"existing conflicting user type",()->{
                    var type=new ghidra.program.model.data.StructureDataType(
                        new ghidra.program.model.data.CategoryPath("/UefiBaseType.h"),"EFI_GUID",8,manager);
                    manager.resolve(type,ghidra.program.model.data.DataTypeConflictHandler.KEEP_HANDLER);
                    return null;
                });
            }
            String originalSignature=f.getSignature().getPrototypeString();
            int originalTypes=p.getDataTypeManager().getDataTypeCount(true);
            var before=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,true).toJson());
            assertEquals(before.toString(),false,before.get("complete"));
            assertEquals(originalTypes,p.getDataTypeManager().getDataTypeCount(true));
            var applied=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
            if (conflict) {
                assertTrue(applied.toString(),applied.containsKey("error"));
                assertEquals(originalSignature,f.getSignature().getPrototypeString());
                assertEquals(originalTypes,p.getDataTypeManager().getDataTypeCount(true));
                assertEquals(8,p.getDataTypeManager().getDataType("/UefiBaseType.h/EFI_GUID").getLength());
            } else if(protect || ffsType==8 || ffsType==3) {
                assertEquals(applied.toString(),"unresolved",applied.get("state"));
                assertEquals(originalSignature,f.getSignature().getPrototypeString());
                assertEquals(originalTypes,p.getDataTypeManager().getDataTypeCount(true));
            } else {
                assertEquals(applied.toString(),"applied",applied.get("state"));
                assertEquals(true,applied.get("entry_abi_verified"));
                assertEquals(false,applied.get("service_call_abi_verified"));
                var evidence=(Map<?,?>)applied.get("evidence");
                assertEquals(switch(ffsType) {
                    case 4->"PEI_CORE";case 5->"DXE_CORE";case 6->"PEI";
                    case 13->"SMM_CORE";case 7->"DXE";case 10->"SMM_TRADITIONAL";case 12->"SMM_DXE_COMBINED";
                    default->throw new AssertionError("Unexpected fixture phase");
                },evidence.get("phase"));
                assertEquals(p.getDefaultPointerSize()==4?"__cdecl":"__fastcall",f.getCallingConventionName());
                assertEquals(ffsType==5?1:2,f.getParameterCount());
                assertEquals(switch(ffsType) {
                    case 4->"EFI_SEC_PEI_HAND_OFF *";case 5->"void *";case 6->"EFI_PEI_FILE_HANDLE";
                    default->"EFI_HANDLE";
                },f.getParameter(0).getDataType().getName());
                if (ffsType==4 || ffsType==5)
                    assertTrue(f.getReturnType() instanceof ghidra.program.model.data.VoidDataType);
                assertEquals("fixture_user_entry",f.getName());
                assertEquals("keep this comment",f.getComment());
                int typeCount=p.getDataTypeManager().getDataTypeCount(true);
                p.getDomainFile().save(TaskMonitor.DUMMY);
                assertTrue(owner.closeProgram(p));
                p=owner.openProgramFromProject(path);
                assertNotNull(p);
                var readback=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,true).toJson());
                assertEquals(readback.toString(),"verified",readback.get("state"));
                assertEquals(applied.get("signature_sha256"),readback.get("signature_sha256"));
                var again=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
                assertEquals(again.toString(),"already_typed",again.get("state"));
                assertEquals(typeCount,p.getDataTypeManager().getDataTypeCount(true));
                var reopened=p.getFunctionManager().getFunctionAt(entry);
                assertEquals("fixture_user_entry",reopened.getName());
                assertEquals("keep this comment",reopened.getComment());
            }
        } finally {owner.closeProject();}
    }
    @Test public void traditionalSmmCoreUsesImageEntry() throws Exception {verifyTyping(peFixture(),0x10,13,false);}
    @Test public void secStartupPreservesSignature() throws Exception {verifyTyping(pe32Fixture(),0x10,3,false);}
    @Test public void actualPe32PeimTypingAndReadback() throws Exception {verifyTyping(pe32Fixture(),0x10,6,false);}
    @Test public void actualPeiCoreTypingAndReadback() throws Exception {verifyTyping(pe32Fixture(),0x10,4,false);}
    @Test public void actualDxeCoreTypingAndReadback() throws Exception {verifyTyping(peFixture(),0x10,5,false);}
    @Test public void actualTraditionalSmmTypingAndReadback() throws Exception {verifyTyping(peFixture(),0x10,10,false);}
    @Test public void actualCombinedSmmDxeTypingAndReadback() throws Exception {verifyTyping(peFixture(),0x10,12,false);}
    @Test public void refineDefaultPrimitivePointerSignature() throws Exception {verifyTyping(pe32Fixture(),0x10,6,false,false,true);}
    @Test public void protectedPrimitivePointerSignatureIsNotReplaced() throws Exception {verifyTyping(pe32Fixture(),0x10,6,true,false,true);}
    @Test public void actualPe32PlusDxeTypingAndReadback() throws Exception {verifyTyping(peFixture(),0x10,7,false);}
    @Test public void actualTePeimTypingAndReadback() throws Exception {verifyTyping(teFixture(),0x12,6,false);}
    @Test public void protectedSignatureIsNotReplaced() throws Exception {verifyTyping(peFixture(),0x10,7,true);}
    @Test public void conflictingNativeTypeIsNotReplaced() throws Exception {verifyTyping(peFixture(),0x10,7,false,true);}
    @Test public void ambiguousCombinedPhaseIsNotTyped() throws Exception {verifyTyping(peFixture(),0x10,8,false);}
    @Test public void referencedGuidDiscoveryPreservesConflictingAndUnreferencedData() throws Exception {verifyReferencedGuids(false);}
    @Test public void referencedGuidDiscoveryHandlesEmbeddedDataWithoutClaimingFlowTargets() throws Exception {verifyReferencedGuids(true);}
    @Test public void initialAnalysisProtectsReferencedGuidBeforeSpeculativeDisassembly() throws Exception {
        initializeGhidra();
        byte[] pe=pe32Fixture();
        var b=ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x178+8,0x200); // executable section virtual size
        // Two unrelated database entries begin with valid short instruction sequences.
        byte[] first=HexFormat.of().parseHex("98cb087abce9c341be19b302f3f1f523");
        byte[] second=HexFormat.of().parseHex("90c3098e301b5e41af5cd42ab0160f8c");
        b.position(0x200);
        for(int offset:new int[]{0x80,0xa0,0xc0,0x100})
            b.put((byte)0x68).putInt(0x401000+offset).put((byte)0x58);
        b.put((byte)0xe8).putInt(0x2c0-b.position()-4).put((byte)0xc3); // real call target
        b.position(0x280).put(first);
        b.position(0x2a0).put(second);
        b.position(0x2c0).put(second);
        b.position(0x2e0).put(first); // no reference
        b.position(0x300).put(first); // user-defined data
        byte[] image=fixture(pe);
        File file=temp.newFile("test-guid-order.fv");
        Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"test-guid-order"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),snapshot);
            String path=(String)imported.get("path");
            Program p=owner.openProgramFromProject(path);
            var threading=new DirectThreadingStrategy();
            var service=new AnalysisService(owner,threading,null);
            var entry=p.getImageBase().add(0x1000);
            threading.executeWrite(p,"protect existing data",()->{
                var addr=entry.add(0x100);
                p.getListing().createData(addr,ghidra.program.model.data.DWordDataType.dataType);
                p.getSymbolTable().createLabel(addr,"user_value",SourceType.USER_DEFINED);
                return null;
            });
            var analysis=JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson());
            assertEquals(analysis.toString(),true,analysis.get("success"));
            var applied=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
            assertEquals(applied.toString(),true,applied.get("complete"));
            var result=JsonHelper.parseJson(service.discoverFirmwareGuids(path,false).toJson());
            assertEquals(result.toString(),2,((Number)result.get("typed_count")).intValue());
            assertEquals(0,((Number)result.get("created_count")).intValue());
            assertNotNull(p.getListing().getInstructionAt(entry.add(0xc0)));
            assertNotNull(p.getFunctionManager().getFunctionAt(entry.add(0xc0)));
            assertEquals(4,p.getListing().getDefinedDataAt(entry.add(0x100)).getLength());
            assertEquals("user_value",p.getSymbolTable().getPrimarySymbol(entry.add(0x100)).getName());
            assertNull(p.getListing().getDefinedDataAt(entry.add(0xe0)));
            p.getDomainFile().save(TaskMonitor.DUMMY);
            assertTrue(owner.closeProgram(p));
            var reopened=owner.openProgramFromProject(path);
            for(int offset:new int[]{0x80,0xa0}) {
                var data=reopened.getListing().getDefinedDataAt(entry.add(offset));
                assertEquals("EFI_GUID",data.getDataType().getName());
                assertArrayEquals(offset==0x80?first:second,data.getBytes());
            }
            var verified=JsonHelper.parseJson(service.discoverFirmwareGuids(path,true).toJson());
            assertEquals(result.get("evidence_sha256"),verified.get("evidence_sha256"));
            threading.executeWrite(reopened,"late reference inside typed GUID",()->{
                reopened.getReferenceManager().addMemoryReference(entry,entry.add(0x87),
                    ghidra.program.model.symbol.RefType.WRITE,SourceType.ANALYSIS,-1);
                return null;
            });
            var changed=JsonHelper.parseJson(service.discoverFirmwareGuids(path,true).toJson());
            assertEquals(changed.toString(),1,((Number)changed.get("typed_count")).intValue());
            assertNotEquals(verified.get("evidence_sha256"),changed.get("evidence_sha256"));
            assertEquals("EFI_GUID",reopened.getListing().getDefinedDataAt(entry.add(0x80)).getDataType().getName());
            var blocked=((List<?>)changed.get("samples")).stream().map(r->(Map<?,?>)r)
                .filter(r->entry.add(0x80).toString().equals(r.get("address"))).findFirst().orElseThrow();
            assertTrue(blocked.toString(),blocked.get("reason").toString().contains(entry.add(0x87).toString()));
            var addressing=(Map<?,?>)blocked.get("write_addressing");
            assertEquals(false,addressing.get("runtime_target_verified"));
            assertEquals(1,((Number)((Map<?,?>)addressing.get("counts")).get("unresolved")).intValue());
            assertEquals(false,blocked.get("read_only_guid_candidate"));
        } finally { owner.closeProject(); }
    }

    private void verifyReferencedGuids(boolean executable) throws Exception {
        initializeGhidra();
        byte[] image=fixture(peFixture());
        image[90]=7; image[99]=0x13;
        File file=temp.newFile("guid-discovery.fv");
        Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"uefi-guid-discovery"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),snapshot);
            String path=(String)imported.get("path");
            var threading=new DirectThreadingStrategy();
            var service=new AnalysisService(owner,threading,null);
            Program p=owner.openProgramFromProject(path);
            assertNotNull(p);
            var analysis=JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson());
            assertEquals(analysis.toString(),true,analysis.get("success"));
            var applied=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
            assertEquals(applied.toString(),true,applied.get("complete"));
            var start=p.getImageBase().add(0x4000);
            var entry=p.getSymbolTable().getExternalEntryPointIterator().next();
            byte[] known=HexFormat.of().parseHex("61dfe48bca93d211aa0d00e098032b8c");
            threading.executeWrite(p,"synthetic GUID references",()->{
                var block=p.getMemory().createInitializedBlock(".fixture_data",start,0x10100,(byte)0,TaskMonitor.DUMMY,false);
                block.setExecute(executable);
                for (int offset:new int[]{0,32,64,96,128,160,0xfffd,0x100f0}) p.getMemory().setBytes(start.add(offset),known);
                var refs=p.getReferenceManager();
                for (int offset:new int[]{128,160}) {
                    var slot=start.add(offset);
                    refs.addMemoryReference(entry,slot,ghidra.program.model.symbol.RefType.READ,SourceType.ANALYSIS,-1);
                    refs.addMemoryReference(entry,slot.add(8),ghidra.program.model.symbol.RefType.READ,SourceType.ANALYSIS,-1);
                    var word=ghidra.program.model.data.Undefined.getUndefinedDataType(8);
                    p.getListing().createData(slot,word);
                    p.getListing().createData(slot.add(8),word);
                }
                p.getSymbolTable().createLabel(start.add(168),"protected_interior",SourceType.USER_DEFINED);
                p.getReferenceManager().addMemoryReference(entry,start,ghidra.program.model.symbol.RefType.DATA,SourceType.USER_DEFINED,-1);
                p.getReferenceManager().addMemoryReference(entry,start.add(32),ghidra.program.model.symbol.RefType.DATA,SourceType.USER_DEFINED,-1);
                if(executable) {
                    p.getReferenceManager().addMemoryReference(entry,start.add(96),ghidra.program.model.symbol.RefType.DATA,SourceType.USER_DEFINED,0);
                    p.getSymbolTable().addExternalEntryPoint(start.add(96));
                }
                p.getListing().createData(start.add(32),ghidra.program.model.data.DWordDataType.dataType);
                p.getSymbolTable().createLabel(start,"keep_guid_label",SourceType.USER_DEFINED);
                return null;
            });
            var preview=JsonHelper.parseJson(service.discoverFirmwareGuids(path,true).toJson());
            assertEquals(preview.toString(),executable?5:4,((Number)preview.get("candidate_count")).intValue());
            assertEquals(2,((Number)preview.get("eligible_count")).intValue());
            assertNull(p.getListing().getDefinedDataAt(start));
            var result=JsonHelper.parseJson(service.discoverFirmwareGuids(path,false).toJson());
            assertEquals(result.toString(),2,((Number)result.get("created_count")).intValue());
            assertEquals(executable?3:2,((Number)result.get("blocked_count")).intValue());
            var extra=(Map<?,?>)result.get("unreferenced_guids");
            assertEquals(true,extra.get("read_only"));
            assertEquals(false,extra.get("bounded"));
            for (int offset:new int[]{64,0xfffd,0x100f0}) {
                var at=start.add(offset);
                assertEquals(extra.toString(),1,((List<?>)extra.get("samples")).stream().map(r->(Map<?,?>)r)
                    .filter(r->at.toString().equals(r.get("address"))).count());
                assertNull(p.getListing().getDefinedDataAt(at));
            }
            assertEquals("EFI_GUID",p.getListing().getDefinedDataAt(start.add(128)).getDataType().getName());
            assertEquals(8,p.getListing().getDefinedDataAt(start.add(160)).getLength());
            assertEquals("protected_interior",p.getSymbolTable().getPrimarySymbol(start.add(168)).getName());
            assertEquals(false,result.get("complete"));
            var first = (Map<?,?>) ((List<?>) result.get("samples")).get(0);
            assertEquals("blocked", first.get("state"));
            assertNotNull(first.get("reason"));
            assertEquals(true,first.get("read_only_guid_candidate"));
            if (executable) {
                var guarded = ((List<?>)result.get("samples")).stream().map(r -> (Map<?,?>)r)
                    .filter(r -> start.add(96).toString().equals(r.get("address"))).findFirst().orElseThrow();
                assertEquals(false,guarded.get("read_only_guid_candidate"));
            }
            assertEquals("EFI_GUID",p.getListing().getDefinedDataAt(start).getDataType().getName());
            assertEquals(4,p.getListing().getDefinedDataAt(start.add(32)).getLength());
            assertNull(p.getListing().getDefinedDataAt(start.add(64)));
            assertNull(p.getListing().getDefinedDataAt(start.add(96)));
            assertEquals("keep_guid_label",p.getSymbolTable().getPrimarySymbol(start).getName());
            p.getDomainFile().save(TaskMonitor.DUMMY);
            assertTrue(owner.closeProgram(p));
            Program reopened=owner.openProgramFromProject(path);
            assertNotNull(reopened);
            var readback=JsonHelper.parseJson(service.discoverFirmwareGuids(path,true).toJson());
            var combined=JsonHelper.parseJson(service.verifyFirmwareEvidence(path).toJson());
            assertEquals(combined.toString(), readback, combined.get("guids"));
            assertEquals(Boolean.TRUE, ((Map<?,?>)combined.get("typing")).get("verify_only"));
            assertEquals(Boolean.TRUE, ((Map<?,?>)combined.get("tables")).get("verify_only"));
            assertFalse(reopened.isChanged());
            assertEquals(readback.toString(),result.get("evidence_sha256"),readback.get("evidence_sha256"));
            assertEquals(0,((Number)readback.get("created_count")).intValue());
            var repeated=JsonHelper.parseJson(service.discoverFirmwareGuids(path,false).toJson());
            assertEquals(result.get("evidence_sha256"),repeated.get("evidence_sha256"));
            assertEquals(false,repeated.get("changed"));
        } finally {owner.closeProject();}
    }
    private static byte[] ifdFixture(byte[] fv) {
        byte[] image=new byte[4096+fv.length];
        var b=ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        Arrays.fill(image,0,16,(byte)0xff);
        b.putInt(16,0x0ff0a55a).putInt(20,0x00040003);
        // Native parser: component map at 0x30, region table at 0x40.
        b.putShort(0x44,(short)1).putShort(0x46,(short)1);
        System.arraycopy(fv,0,image,4096,fv.length);
        return image;
    }

    @Test public void actualIfdBiosRegionInventoryAndImport() throws Exception {
        initializeGhidra();
        byte[] fv=fixture(peFixture());
        byte[] image=ifdFixture(fv);
        File file=temp.newFile("ifd.bin");
        Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var prepared=FirmwareContainerInventory.prepare(file,sha);
        assertEquals("ifd",prepared.inventory().get("container_filesystem_type"));
        var regions=(List<?>)prepared.inventory().get("flash_regions");
        assertEquals(2,regions.size());
        var bios=regions.stream().map(r->(Map<?,?>)r).filter(r->Boolean.TRUE.equals(r.get("selected_for_fv"))).findFirst().orElseThrow();
        assertEquals(4096L,bios.get("base"));
        assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(fv)),bios.get("sha256"));
        assertEquals(1,prepared.inventory().get("ffs_records_seen"));
        var row=((List<?>)prepared.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"ifd-import"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),prepared);
            assertEquals(true,imported.get("verified"));
            assertEquals("12345678-1234-1234-1234-123456789abc",imported.get("module_name"));
            assertEquals("00400000",imported.get("mapped_base"));
            var repeated=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),prepared);
            assertEquals(true,repeated.get("reused"));
            assertEquals(imported.get("domain_file_id"),repeated.get("domain_file_id"));
            assertArrayEquals(image,Files.readAllBytes(file.toPath()));
        } finally {owner.closeProject();}
    }

    // A native PE entry copies SystemTable and BootServices to two global slots.
    private static byte[] semanticPeFixture() {
        byte[] bytes=Arrays.copyOf(peFixture(),1536);
        var b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.putShort(0x86,(short)2);
        int o=0x98;
        b.putInt(o+8,0x200).putInt(o+56,0x3000);
        byte[] code=HexFormat.of().parseHex("488915f90f0000488b4260488905f60f000031c0c3");
        int first=o+0xf0;
        b.putInt(first+8,code.length);
        System.arraycopy(code,0,bytes,0x200,code.length);
        b.position(first+40);b.put(new byte[]{'.','d','a','t','a',0,0,0});
        b.putInt(0x200).putInt(0x2000).putInt(0x200).putInt(0x400).putInt(0).putInt(0);
        b.putShort((short)0).putShort((short)0).putInt(0xc0000040);
        return bytes;
    }

    @Test public void tableArgumentToDirectCalleeDoesNotReplaceSignature() throws Exception {
        initializeGhidra();
        byte[] pe=peFixture();
        var b=ByteBuffer.wrap(pe).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x188+8,0x200);
        // DXE entry forwards its second native argument in RCX to an internal function.
        b.position(0x200).put(HexFormat.of().parseHex("4883ec284889d1e8740000004883c428c3"));
        b.position(0x280).put(HexFormat.of().parseHex("4889c8c3"));
        byte[] image=fixture(pe);
        image[90]=7; image[99]=0x13;
        var file=temp.newFile("test-forwarded-table.fv");
        Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var prepared=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)prepared.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"test-forwarded-table"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),prepared);
            String path=(String)imported.get("path");
            Program p=owner.openProgramFromProject(path);
            var threading=new DirectThreadingStrategy();
            var service=new AnalysisService(owner,threading,null);
            assertEquals(true,JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson()).get("success"));
            assertEquals(true,JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson()).get("complete"));
            var callee=p.getFunctionManager().getFunctionAt(p.getImageBase().add(0x1080));
            assertNotNull(callee);
            threading.executeWrite(p,"synthetic callee signature",()->{
                var type=ghidra.program.model.data.UnsignedLongLongDataType.dataType;
                callee.updateFunction("__fastcall",new ghidra.program.model.listing.ReturnParameterImpl(type,p),
                    List.of(new ghidra.program.model.listing.ParameterImpl("original",type,p)),
                    ghidra.program.model.listing.Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,false,SourceType.USER_DEFINED);
                return null;
            });
            var signature=callee.getSignature().getPrototypeString();
            var result=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,false).toJson());
            var args=(Map<?,?>)result.get("entry_call_arguments");
            assertEquals(result.toString(),true,args.get("read_only"));
            var samples=(List<?>)args.get("samples");
            assertEquals(result.toString(),1,samples.size());
            var hit=(Map<?,?>)samples.getFirst();
            assertEquals(callee.getEntryPoint().toString(),hit.get("callee"));
            assertEquals(0,((Number)hit.get("argument_index")).intValue());
            assertTrue(hit.toString(),hit.get("type").toString().contains("EFI_SYSTEM_TABLE"));
            assertEquals(signature,callee.getSignature().getPrototypeString());
        } finally { owner.closeProject(); }
    }

    @Test public void nativeSsaTablePropagationPreservesLabelsAndSurvivesReopen() throws Exception {
        initializeGhidra();
        byte[] image=fixture(semanticPeFixture());
        image[90]=7;image[99]=0x13;
        File file=temp.newFile("tables.fv");Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var prepared=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)prepared.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"tables"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),prepared);
            String path=(String)imported.get("path");
            var threading=new DirectThreadingStrategy();
            var service=new AnalysisService(owner,threading,null);
            Program p=owner.openProgramFromProject(path);
            assertNotNull(p);
            var analysis=JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson());
            assertEquals(analysis.toString(),true,analysis.get("success"));
            var typed=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
            var diagnostic=p.getFunctionManager().getFunctionAt(p.getSymbolTable().getExternalEntryPointIterator().next());
            assertEquals(typed+"; signature="+diagnostic.getSignature().getPrototypeString()+"; source="+diagnostic.getSignatureSource()+
                "; return="+diagnostic.getReturn().getSource()+"; cc="+diagnostic.getCallingConventionName()+
                "; params="+Arrays.toString(Arrays.stream(diagnostic.getParameters()).map(v->v.getName()+":"+v.getSource()+":"+v.getDataType().getPathName()).toArray()),true,typed.get("complete"));
            var first=p.getImageBase().add(0x2000);
            var second=first.add(8);
            // Fixture-only: model undefined slots independently of default PE
            // analyzer's primitive-data heuristic. The production pass never clears data.
            threading.executeWrite(p,"fixture untyped slots",()->{
                p.getListing().clearCodeUnits(first,second.add(7),false);
                p.getSymbolTable().createLabel(first,"preserve_table_label",SourceType.USER_DEFINED);
                return null;
            });
            var result=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,false).toJson());
            if(!Integer.valueOf(2).equals(((Number)result.get("created_count")).intValue())) {
                var d=new ghidra.app.decompiler.DecompInterface();
                try {
                    d.openProgram(p);var r=d.decompileFunction(diagnostic,15,TaskMonitor.DUMMY);
                    var ops=r.getHighFunction().getPcodeOps();
                    while(ops.hasNext()) {
                        var op=ops.next();System.out.println("TABLE Pcode: "+op);
                        for(var v:op.getInputs()) System.out.println("   "+v+" def="+v.getDef()+" input="+v.isInput()+" high="+v.getHigh()+" type="+(v.getHigh()==null?"null":v.getHigh().getDataType()));
                    }
                } finally {d.dispose();}
            }
            assertEquals(result.toString(),2,((Number)result.get("created_count")).intValue());
            assertEquals(true,result.get("complete"));
            assertEquals("EFI_SYSTEM_TABLE *",p.getListing().getDefinedDataAt(first).getDataType().getName());
            assertEquals("EFI_BOOT_SERVICES *",p.getListing().getDefinedDataAt(second).getDataType().getName());
            assertEquals("preserve_table_label",p.getSymbolTable().getPrimarySymbol(first).getName());
            p.getDomainFile().save(TaskMonitor.DUMMY);assertTrue(owner.closeProgram(p));
            var reopened=owner.openProgramFromProject(path);assertNotNull(reopened);
            var verified=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,true).toJson());
            assertEquals(verified.toString(),result.get("evidence_sha256"),verified.get("evidence_sha256"));
            assertEquals(true,verified.get("complete"));
            threading.executeWrite(reopened,"late partial overwrite of table pointer",()->{
                var src=reopened.getSymbolTable().getExternalEntryPointIterator().next();
                reopened.getReferenceManager().addMemoryReference(src,first.add(7),
                    ghidra.program.model.symbol.RefType.WRITE,SourceType.ANALYSIS,-1);
                return null;
            });
            var stale=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,true).toJson());
            assertEquals(stale.toString(),false,stale.get("complete"));
            assertEquals(1,((Number)stale.get("blocked_count")).intValue());
            assertEquals(1,((Number)stale.get("typed_count")).intValue());
            assertEquals("EFI_SYSTEM_TABLE *",reopened.getListing().getDefinedDataAt(first).getDataType().getName());
        } finally {owner.closeProject();}
    }
    @Test public void nativeInventoryAccountsFor265SyntheticExecutableSections() throws Exception {
        initializeGhidra();
        int modules=265;
        byte[] image=new byte[4096*modules];
        var expected=new java.util.HashSet<String>();
        for(int i=0;i<modules;i++) {
            byte[] exe=i%2==0?pe32Fixture():peFixture();
            byte[] fv=fixture(exe);
            if(i%2!=0) {fv[90]=7;fv[99]=0x13;}
            ByteBuffer.wrap(fv).order(ByteOrder.LITTLE_ENDIAN).putInt(84,i+1);
            System.arraycopy(fv,0,image,i*fv.length,fv.length);
            expected.add(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(exe)));
        }
        File file=temp.newFile("synthetic-265.fv");Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var result=FirmwareContainerInventory.inventory(file,sha);
        assertEquals(result.toString().substring(0,Math.min(200,result.toString().length())),true,result.get("native_traversal_complete"));
        assertEquals(false,result.get("corpus_complete"));
        assertEquals(modules,((Number)result.get("ffs_records_seen")).intValue());
        var rows=((List<?>)result.get("sections")).stream().map(r->(Map<?,?>)r).toList();
        var exeRows=rows.stream().filter(r->"native_executable_section_candidate".equals(r.get("kind"))).toList();
        assertEquals(modules,exeRows.size());
        assertEquals(modules,exeRows.stream().map(r->r.get("path")).distinct().count());
        assertTrue(exeRows.stream().allMatch(r->expected.contains(r.get("sha256"))));
        assertEquals(modules,rows.stream().filter(r->"dispatch_expression".equals(r.get("kind"))).count());
        assertArrayEquals(image,Files.readAllBytes(file.toPath()));
    }
    @Test public void existingFirmwareBindingPreservesIdentityAndAnnotations() throws Exception {
        initializeGhidra();
        byte[] image=fixture(peFixture());
        image[90]=7;image[99]=0x13;
        File file=temp.newFile("existing.fv");Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        String section=(String)row.get("path"),sectionSha=(String)row.get("sha256");
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"existing-firmware"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,section,sectionSha,snapshot);
            var project=owner.getProject();
            var domain=project.getProjectData().getFile((String)imported.get("path"));
            String id=domain.getFileID();
            var p=owner.openProgramFromProject(domain.getPathname());
            assertNotNull(p);
            var threading=new DirectThreadingStrategy();
            var entry=p.getSymbolTable().getExternalEntryPointIterator().next();
            threading.executeWrite(p,"simulate legacy saved analysis",()->{
                p.getOptions(Program.PROGRAM_INFO).removeOption("Briareus Firmware Provenance v1");
                p.getSymbolTable().createLabel(entry,"legacy_entry_label",SourceType.USER_DEFINED);
                p.getListing().setComment(entry,ghidra.program.model.listing.CommentType.EOL,"legacy entry annotation");
                return null;
            });
            domain.save(TaskMonitor.DUMMY);assertTrue(owner.closeProgram(p));
            var legacy=project.getProjectData().getRootFolder().createFolder("legacy");
            var moved=domain.moveTo(legacy);
            assertEquals(id,moved.getFileID());
            String path=moved.getPathname();
            var plan=FirmwareExistingBinding.prepare(owner,file,sha,"/legacy",snapshot);
            assertEquals(1,plan.describe().get("count"));
            assertThrows(IllegalArgumentException.class,()->FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,"wrong-id",plan));
            byte[] altered=image.clone();altered[altered.length-1]^=1;Files.write(file.toPath(),altered);
            assertThrows(IllegalArgumentException.class,()->FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,id,plan));
            Files.write(file.toPath(),image);
            var bound=FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,id,plan);
            assertEquals(true,bound.get("provenance_changed"));assertEquals(id,bound.get("domain_file_id"));
            var next=FirmwareExistingBinding.prepare(owner,file,sha,"/legacy",snapshot);
            assertEquals(false,FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,id,next).get("provenance_changed"));
            var reopened=owner.openProgramFromProject(path);assertNotNull(reopened);
            assertEquals("legacy entry annotation",reopened.getListing().getComment(ghidra.program.model.listing.CommentType.EOL,entry));
            assertTrue(java.util.Arrays.stream(reopened.getSymbolTable().getSymbols(entry)).anyMatch(v->"legacy_entry_label".equals(v.getName())));
            var service=new AnalysisService(owner,threading,null);
            assertEquals(true,JsonHelper.parseJson(service.runAnalysis(reopened.getName()).toJson()).get("success"));
            var typing=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
            assertEquals(typing.toString(),true,typing.get("complete"));
            assertEquals(id,reopened.getDomainFile().getFileID());
            assertEquals(1,legacy.getFiles().length);
        }finally{owner.closeProject();}
    }
    private static byte[] compactPeFixture() {
        final int o=0x98,section=0x178,raw=0x1a0;
        byte[] bytes=Arrays.copyOf(pe32Fixture(),raw+0x20);
        var b=ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(o+4,0x20).putInt(o+16,raw).putInt(o+20,raw).putInt(o+24,raw);
        b.putInt(o+32,0x20).putInt(o+36,0x20).putInt(o+56,bytes.length).putInt(o+60,raw);
        b.putInt(section+8,3).putInt(section+12,raw).putInt(section+16,0x20).putInt(section+20,raw);
        b.put(raw,(byte)0xc3);
        return bytes;
    }

    @Test public void existingCompactPeRepairPreservesIdentityAndAnalysisAnnotations() throws Exception {
        verifyExistingCompactPeRepair(false);
    }

    @Test public void existingCompactPeRepairRejectsChangedMappingWithoutWritingBytes() throws Exception {
        verifyExistingCompactPeRepair(true);
    }

    private void verifyExistingCompactPeRepair(boolean changedBlock) throws Exception {
        assumeTrue("1".equals(System.getenv("FIRMWARE_COMPACT_PE_FIXTURE")));
        initializeGhidra();
        byte[] executable=compactPeFixture(),image=fixture(executable);
        File file=temp.newFile("compact-existing.fv");Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        String section=(String)row.get("path"),sectionSha=(String)row.get("sha256");
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"existing-compact-pe"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,section,sectionSha,snapshot);
            var domain=owner.getProject().getProjectData().getFile((String)imported.get("path"));
            String id=domain.getFileID(),path=domain.getPathname();
            var p=owner.openProgramFromProject(path);assertNotNull(p);
            var entry=p.getImageBase().addNoWrap(0x1a0);
            String name=p.getName();
            var threading=new DirectThreadingStrategy();
            threading.executeWrite(p,"simulate the old native compact loader",()->{
                p.getOptions(Program.PROGRAM_INFO).removeOption("Briareus Firmware Provenance v1");
                var b=p.getMemory().getBlock(entry);assertTrue(b.isInitialized());
                var uninitialized=p.getMemory().convertToUninitialized(b);
                assertFalse(uninitialized.isInitialized());
                if(changedBlock)uninitialized.setRead(false);
                p.getSymbolTable().createLabel(entry,"retained_entry",SourceType.USER_DEFINED);
                p.getListing().setComment(entry,ghidra.program.model.listing.CommentType.EOL,"retained annotation");
                p.getOptions(Program.PROGRAM_INFO).setBoolean(Program.ANALYZED_OPTION_NAME,true);
                return null;
            });
            domain.save(TaskMonitor.DUMMY);assertTrue(owner.closeProgram(p));
            var plan=FirmwareExistingBinding.prepare(owner,file,sha,"/",snapshot);
            var defaultBinding=FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,id,plan);
            assertEquals(false,defaultBinding.get("native_mapping_verified"));
            assertEquals(false,defaultBinding.get("mapping_repaired"));
            var requested=FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,id,plan,true);
            assertEquals(requested.toString(),!changedBlock,requested.get("mapping_repaired"));
            assertEquals(!changedBlock,requested.get("native_mapping_verified"));
            assertEquals(id,requested.get("domain_file_id"));
            assertEquals(false,requested.get("provenance_changed"));
            if(changedBlock)assertNotNull(requested.get("mapping_repair_reason"));
            var reopened=owner.openProgramFromProject(path);assertNotNull(reopened);
            assertEquals(name,reopened.getName());
            assertEquals(sectionSha,reopened.getExecutableSHA256());
            assertEquals(id,reopened.getDomainFile().getFileID());
            assertEquals("retained annotation",reopened.getListing().getComment(ghidra.program.model.listing.CommentType.EOL,entry));
            assertTrue(Arrays.stream(reopened.getSymbolTable().getSymbols(entry)).anyMatch(v->"retained_entry".equals(v.getName())));
            var block=reopened.getMemory().getBlock(entry);
            assertEquals(!changedBlock,block.isInitialized());
            assertEquals(changedBlock,ghidra.program.util.GhidraProgramUtilities.isAnalyzed(reopened));
            if(!changedBlock) {
                byte[] mapped=new byte[0x20];assertEquals(mapped.length,block.getBytes(entry,mapped));
                assertArrayEquals(Arrays.copyOfRange(executable,0x1a0,0x1c0),mapped);
                var service=new AnalysisService(owner,threading,null);
                assertEquals(true,JsonHelper.parseJson(service.runAnalysis(reopened.getName()).toJson()).get("success"));
                assertNotNull(reopened.getListing().getInstructionAt(entry));
                assertNotNull(reopened.getFunctionManager().getFunctionAt(entry));
                domain.save(TaskMonitor.DUMMY);
            }
            assertTrue(owner.closeProgram(reopened));
            var again=FirmwareExistingBinding.prepare(owner,file,sha,"/",snapshot);
            var reused=FirmwareExistingBinding.bind(owner,file,sha,section,sectionSha,path,id,again,true);
            assertEquals(false,reused.get("mapping_repaired"));
            assertEquals(false,reused.get("provenance_changed"));
            assertEquals(!changedBlock,reused.get("native_mapping_verified"));
        }finally{owner.closeProject();}
    }

    /** Synthetic IA32 PEIM with a stock PI accessor and a terminated
     * InstallPpi descriptor list, including a marker. */
    @Test public void nativePeiAccessorAndDescriptorListSurviveSavedReadback() throws Exception {
        checkPeiList(PeiCalls.DIRECT,2);
    }

    @Test public void nativePeiForwarderSurvivesSavedReadback() throws Exception {
        checkPeiList(PeiCalls.WRAPPED,2);
    }

    @Test public void sixteenDescriptorsSurviveSavedReadback() throws Exception {
        checkPeiList(PeiCalls.DIRECT,16);
    }

    @Test public void mixedPeiCallsDecompileTheCallerOnlyOnce() throws Exception {
        checkPeiList(PeiCalls.BOTH,2);
    }

    private enum PeiCalls { DIRECT, WRAPPED, BOTH }

    private void checkPeiList(PeiCalls mode,int count) throws Exception {
        initializeGhidra();
        byte[] exe=Arrays.copyOf(pe32Fixture(),0x600);
        var b=ByteBuffer.wrap(exe).order(ByteOrder.LITTLE_ENDIAN);
        b.putInt(0x98+4,0x400);
        b.putInt(0x98+0xe0+8,0x400).putInt(0x98+0xe0+16,0x400);
        byte[] entry=HexFormat.of().parseHex(switch (mode) {
            case DIRECT -> "e83b0000008b10688010400050ff521883c40831c0c3";
            case WRAPPED -> "6880104000e81c00000083c40431c0c3";
            case BOTH -> "6880104000e81c00000083c404e82e0000008b10688010400050ff521883c40831c0c3";
        });
        if (mode!=PeiCalls.DIRECT) {
            // Pass the caller's first stack argument directly to InstallPpi.
            byte[] wrapper=HexFormat.of().parseHex("e8150000008b10ff74240450ff521883c408c3");
            System.arraycopy(wrapper,0,exe,0x226,wrapper.length);
        }
        byte[] accessor=HexFormat.of().parseHex("5589e583ec0c8d45f48945fc8b45fc0f01088b45f68b40fcc9c3");
        System.arraycopy(entry,0,exe,0x200,entry.length);
        System.arraycopy(accessor,0,exe,0x240,accessor.length);
        for (int i=0;i<count;i++) {
            int at=0x280+12*i, guid=0x380+16*i;
            b.putInt(at,i==count-1?0x80000010:0x10).putInt(at+4,0x400e00+guid)
                .putInt(at+8,i==0?0:0x401300);
            b.putInt(guid,0x12345678+i).putInt(guid+4,0x42341234).putLong(guid+8,0x3412341234123480L);
        }
        byte[] image=fixture(exe);
        File file=temp.newFile("pei-accessor-list.fv");Files.write(file.toPath(),image);
        String sha=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(image));
        var snapshot=FirmwareContainerInventory.prepare(file,sha);
        var row=((List<?>)snapshot.inventory().get("sections")).stream().map(r->(Map<?,?>)r)
            .filter(r->"native_executable_section_candidate".equals(r.get("kind"))).findFirst().orElseThrow();
        var owner=new HeadlessProgramProvider();
        assertTrue(owner.createProject(temp.getRoot().getAbsolutePath(),"test-native-pei-list"));
        try {
            var imported=FirmwareContainerInventory.importSection(owner,file,sha,(String)row.get("path"),(String)row.get("sha256"),snapshot);
            String path=(String)imported.get("path");
            var threading=new DirectThreadingStrategy();var service=new AnalysisService(owner,threading,null);
            Program p=owner.openProgramFromProject(path);assertNotNull(p);
            var analysis=JsonHelper.parseJson(service.runAnalysis(p.getName()).toJson());
            assertEquals(analysis.toString(),true,analysis.get("success"));
            var typing=JsonHelper.parseJson(service.applyFirmwareUefiTypes(path,false).toJson());
            assertEquals(typing.toString(),true,typing.get("complete"));
            var getter=p.getFunctionManager().getFunctionAt(p.getImageBase().add(0x1040));
            assertNotNull(getter);
            var preview=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,true).toJson());
            assertEquals(preview.toString(),1,((Number)preview.get("accessor_count")).intValue());
            assertEquals(0,((Number)preview.get("created_count")).intValue());
            var typed=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,false).toJson());
            assertEquals(typed.toString(),1,((Number)typed.get("accessor_created_count")).intValue());
            assertEquals("__cdecl",getter.getCallingConventionName());
            var scope="a".repeat(64);
            var evidence=JsonHelper.parseJson(service.analyzeFirmwareServices(path,scope,false).toJson());
            assertEquals(evidence.toString(),true,evidence.get("complete"));
            int expected=mode==PeiCalls.BOTH ? 2*count : count;
            assertEquals(evidence.toString(),expected,((Number)evidence.get("observation_count")).intValue());
            if (mode==PeiCalls.BOTH) {
                assertEquals(2,((Number)evidence.get("decompiled_functions")).intValue());
                var diagnostics=(Map<?,?>)evidence.get("diagnostics");
                assertEquals(1,((Number)diagnostics.get("reused_wrapper_callers")).intValue());
            }
            String digest=(String)evidence.get("evidence_sha256");
            var records=JsonHelper.parseJson(service.getFirmwareServiceEvidence(path,scope,digest).toJson());
            assertEquals(expected,((List<?>)records.get("records")).size());
            assertTrue(records.toString(),records.toString().contains("null_marker"));
            assertTrue(records.toString(),records.toString().contains("native_abi_initialized_descriptor"));
            if (mode!=PeiCalls.DIRECT) {
                int wrapped=0;
                for (Object value:(List<?>)records.get("records")) {
                    var item=(Map<?,?>)value;
                    if (!"native_typed_pei_wrapper".equals(item.get("evidence_kind"))) continue;
                    wrapped++;
                    assertEquals(0,((Number)item.get("wrapper_parameter_index")).intValue());
                    assertNotEquals(item.get("call"),item.get("service_call"));
                }
                assertEquals(count,wrapped);
            }
            p.getDomainFile().save(TaskMonitor.DUMMY);assertTrue(owner.closeProgram(p));
            p=owner.openProgramFromProject(path);assertNotNull(p);
            var check=JsonHelper.parseJson(service.propagateFirmwareTableTypes(path,true).toJson());
            assertEquals(typed.get("evidence_sha256"),check.get("evidence_sha256"));
            assertEquals(typed.toString(),true,check.get("complete"));
            var readback=JsonHelper.parseJson(service.getFirmwareServiceEvidence(path,scope,digest).toJson());
            assertEquals(records.get("records"),readback.get("records"));
            var repeat=JsonHelper.parseJson(service.analyzeFirmwareServices(path,scope,false).toJson());
            assertEquals(digest,repeat.get("evidence_sha256"));
            assertEquals(false,repeat.get("changed"));
        }finally{owner.closeProject();}
    }
}
