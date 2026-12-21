package com.xebyte.core;

import ghidra.base.project.GhidraProject;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.Program;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

public class FirmwareGuidRelationsTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private static final String SCOPE = "c".repeat(64);
    private static final String GUID = "78 56 34 12 34 12 34 12 12 34 12 34 56 78 9a bc";

    @BeforeClass
    public static void initialize() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
    }

    private void saveFixture(GhidraProject project, String name, String sha) throws Exception {
        ProgramBuilder builder = new ProgramBuilder(name, ProgramBuilder._X64, "gcc", null);
        try {
            Program p = builder.getProgram();
            builder.createMemory(".data", "0x1000", 0x100);
            builder.setBytes("0x1000", GUID);
            builder.setBytes("0x1020", GUID); // untyped bytes never count
            builder.applyDataType("0x1000", new StructureDataType("EFI_GUID", 16));
            builder.withTransaction(() -> p.setExecutableSHA256(sha));
            project.getRootFolder().createFile(name, p, ghidra.util.task.TaskMonitor.DUMMY);
        } finally {
            builder.dispose();
        }
    }

    @Test
    public void relationWidthRespectsAvailableProcessorsTargetsAndOverrides() {
        assertEquals(32, FirmwareRelationBatch.width("auto", 36, 32));
        assertEquals(16, FirmwareRelationBatch.width("auto", 16, 32));
        assertEquals(32, FirmwareRelationBatch.width("60", 64, 32));
        assertEquals(2, FirmwareRelationBatch.width("broken", 2, 8));
        assertEquals(1, FirmwareRelationBatch.width("1", 36, 24));
        assertEquals(3, FirmwareRelationBatch.width(null, 36, 3));
    }

    @Test
    public void batchMatchesSinglePairAndRejectsBadTargetsBeforeAnyWrites() throws Exception {
        var root = temp.getRoot().getAbsolutePath();
        var project = GhidraProject.createProject(root, "test-relation-batch", false);
        project.setDeleteOnClose(false);
        var strategy = new com.xebyte.headless.DirectThreadingStrategy();
        var targets = new java.util.ArrayList<java.util.Map<String,Object>>();
        var expected = new java.util.ArrayList<Object>();
        String payload;
        try {
            for (String id : java.util.List.of("a", "b", "c")) saveFixture(project, id, id.repeat(64));
            var source = project.openProgram("/", "a", false);
            for (String id : java.util.List.of("b", "c")) {
                var target = project.openProgram("/", id, false);
                targets.add(JsonHelper.mapOf("identity", FirmwareGuidRelations.identity(target)));
                expected.add(FirmwareGuidRelations.link(source, target, SCOPE, true).get("relation_sha256"));
                project.close(target);
            }
            var data = project.getProjectData();
            var plan = JsonHelper.mapOf("source", FirmwareGuidRelations.identity(source), "targets", targets);
            payload = JsonHelper.toJson(plan);
            String stale = payload.replace("c".repeat(64), "f".repeat(64));
            assertThrows(Exception.class, () -> new FirmwareRelationBatch(source, SCOPE, stale).run(data, strategy, false));
            assertEquals(0, FirmwareGuidRelations.read(source, "/b", SCOPE).get("relation_count"));
            targets.add(targets.getFirst());
            assertThrows(IllegalArgumentException.class, () -> new FirmwareRelationBatch(source, SCOPE, JsonHelper.toJson(plan)));
            var result = new FirmwareRelationBatch(source, SCOPE, payload).run(data, strategy, false);
            assertEquals(2, ((java.util.List<?>) result.get("pairs")).size());
            assertFalse(data.getFile("/b").isOpen());
            assertFalse(data.getFile("/c").isOpen());
            project.save(source);
        } finally {
            project.close();
        }
        project = GhidraProject.openProject(root, "test-relation-batch");
        try {
            var source = project.openProgram("/", "a", false);
            var batch = new FirmwareRelationBatch(source, SCOPE, payload);
            var read = batch.run(project.getProjectData(), strategy, true);
            var pairs = (java.util.List<?>) read.get("pairs");
            for (int i = 0; i < 2; i++) {
                var guid = (java.util.Map<?,?>) ((java.util.Map<?,?>) pairs.get(i)).get("guid");
                assertEquals(expected.get(i), guid.get("relation_sha256"));
                assertEquals(1, guid.get("relation_count"));
            }
        } finally {
            project.close();
        }
    }

    @Test
    public void candidateMatchesAreNativePersistedAndNotCallEdges() throws Exception {
        String root = temp.getRoot().getAbsolutePath();
        GhidraProject project = GhidraProject.createProject(root, "guid-fixture", false);
        project.setDeleteOnClose(false);
        try {
            saveFixture(project, "a.efi", "a".repeat(64));
            saveFixture(project, "b.efi", "b".repeat(64));
        } finally {
            project.close();
        }
        project = GhidraProject.openProject(root, "guid-fixture");
        String digest;
        try {
            Program source = project.openProgram("/", "a.efi", false);
            Program target = project.openProgram("/", "b.efi", false);
            var inventory = FirmwareGuidRelations.collect(source, SCOPE);
            assertEquals(true, inventory.get("complete"));
            assertTrue(inventory.toString(), inventory.toString().contains("12345678-1234-1234-1234-123456789abc"));
            var preview = FirmwareGuidRelations.link(source, target, SCOPE, true);
            assertEquals(1, preview.get("relation_count"));
            assertEquals(0, FirmwareGuidRelations.read(source, "/b.efi", SCOPE).get("relation_count"));
            var threading = new com.xebyte.headless.DirectThreadingStrategy();
            var written = threading.executeWrite(source, "fixture GUID links",
                    () -> FirmwareGuidRelations.link(source, target, SCOPE, false));
            assertEquals(1, written.get("relation_count"));
            assertEquals(0, written.get("resolved_calls"));
            assertEquals("candidate_guid_match", written.get("kind"));
            digest = (String) written.get("relation_sha256");
            var repeated = threading.executeWrite(source, "fixture idempotence",
                    () -> FirmwareGuidRelations.link(source, target, SCOPE, false));
            assertEquals(false, repeated.get("changed"));
            project.save(source);
        } finally {
            project.close();
        }
        project = GhidraProject.openProject(root, "guid-fixture");
        try {
            Program source = project.openProgram("/", "a.efi", false);
            var reopened = FirmwareGuidRelations.read(source, "/b.efi", SCOPE);
            assertEquals(1, reopened.get("relation_count"));
            assertEquals(digest, reopened.get("relation_sha256"));
            assertEquals(false, reopened.get("target_currently_verified"));
            assertEquals(0, FirmwareGuidRelations.read(source, "/b.efi", "d".repeat(64)).get("relation_count"));
            assertEquals(0, source.getReferenceManager().getReferencesFrom(source.getAddressFactory().getAddress("0x1000")).length);
            assertThrows(IllegalArgumentException.class,()->FirmwareGuidRelations.removeRelation(
                source,"/b.efi",SCOPE,false,"wrong",0,0));
            var tx=new com.xebyte.headless.DirectThreadingStrategy();
            var removed=tx.executeWrite(source,"remove one candidate",()->FirmwareGuidRelations.removeRelation(
                source,"/b.efi",SCOPE,false,digest,0,0));
            assertEquals(true,removed.get("automatic_recomputation_may_restore"));
            assertEquals(0,FirmwareGuidRelations.read(source,"/b.efi",SCOPE).get("relation_count"));
            project.save(source);
        } finally {
            project.close();
        }
        project=GhidraProject.openProject(root,"guid-fixture");
        try {
            Program source=project.openProgram("/","a.efi",false);
            assertEquals(0,FirmwareGuidRelations.read(source,"/b.efi",SCOPE).get("relation_count"));
            assertEquals(1,((java.util.List<?>)FirmwareGuidRelations.collect(source,SCOPE).get("observations")).size());
        } finally {project.close();}
    }

    @Test
    public void scopedRunVerifiesEverySavedSourceAndRefusesReplayedCursors() throws Exception {
        var project = GhidraProject.createProject(temp.getRoot().getAbsolutePath(), "test-native-plan", false);
        try {
            var owner = new FirmwareRelationRun();
            var strategy = new com.xebyte.headless.DirectThreadingStrategy();
            var data = project.getProjectData();
            var paths = new java.util.ArrayList<java.util.Map<String,Object>>();
            for (String id : java.util.List.of("a", "b", "c")) {
                saveFixture(project, id, id.repeat(64));
                paths.add(JsonHelper.mapOf("path", "/" + id));
            }
            var args = JsonHelper.mapOf("programs",paths, "refresh",java.util.List.of(),"services",false);
            for (int pass = 0; pass < 2; pass++) {
                if (pass == 1) args.put("refresh",java.util.List.of("/a"));
                var result = owner.request(data, strategy, SCOPE, JsonHelper.toJson(args));
                assertEquals(pass == 0 ? 6 : 4, result.get("pairs"));
                assertEquals(3, result.get("cached"));
                for (int i = 0; i < 3; i++) {
                    var next = JsonHelper.toJson(JsonHelper.mapOf("cursor",result.get("cursor")));
                    assertThrows(IllegalStateException.class, () -> owner.request(data, strategy, "b".repeat(64), next));
                    result = owner.request(data, strategy, SCOPE, next);
                    assertEquals(true, result.get("verified"));
                    assertEquals(i, result.get("source"));
                    assertEquals(pass == 0 || i == 0 ? 2 : 1, result.get("relation_count"));
                    assertThrows(IllegalStateException.class, () -> owner.request(data, strategy, SCOPE, next));
                    for (var path : paths) assertFalse(data.getFile((String)path.get("path")).isOpen());
                }
                assertFalse(result.containsKey("cursor"));
            }
            var source = project.openProgram("/", "a", false);
            var target = project.openProgram("/", "b", false);
            assertEquals(FirmwareGuidRelations.link(source,target,SCOPE,true).get("relation_sha256"),
                    FirmwareGuidRelations.read(source,"/b",SCOPE).get("relation_sha256"));
            project.close(source);
            project.close(target);
            paths.add(paths.getFirst());
            assertThrows(IllegalArgumentException.class,
                    () -> owner.request(data, strategy, SCOPE, JsonHelper.toJson(args)));
        } finally {
            project.close();
        }
    }

    @Test
    public void denseSourceSpansWorkerGroupsWithOneVerifiedReceipt() throws Exception {
        var project = GhidraProject.createProject(temp.getRoot().getAbsolutePath(), "test-dense-plan", false);
        try {
            var owner = new FirmwareRelationRun();
            var strategy = new com.xebyte.headless.DirectThreadingStrategy();
            var data = project.getProjectData();
            int size = FirmwareRelationBatch.MAX_TARGETS + 2;
            var paths = new java.util.ArrayList<java.util.Map<String,Object>>();
            for (int i = 0; i < size; i++) {
                saveFixture(project, "m" + i, String.format("%064x", i));
                paths.add(JsonHelper.mapOf("path", "/m" + i));
            }
            var args = JsonHelper.mapOf("programs",paths, "refresh",java.util.List.of(),"services",false);
            var plan = owner.request(data, strategy, SCOPE, JsonHelper.toJson(args));
            assertEquals(size * (size - 1), plan.get("pairs"));
            var result = owner.request(data, strategy, SCOPE, JsonHelper.toJson(JsonHelper.mapOf("cursor",plan.get("cursor"))));
            assertEquals(2, result.get("batches"));
            assertEquals(size - 1, result.get("relation_count"));
            assertEquals(size - 1, ((java.util.List<?>) result.get("edges")).size());
            var stop = JsonHelper.toJson(JsonHelper.mapOf("cursor",result.get("cursor"), "cancel",true));
            assertEquals(true, owner.request(data, strategy, SCOPE, stop).get("success"));
            assertThrows(IllegalStateException.class, () -> owner.request(data, strategy, SCOPE, stop));
            for (var path : paths) assertFalse(data.getFile((String)path.get("path")).isOpen());
        } finally {
            project.close();
        }
    }
}
