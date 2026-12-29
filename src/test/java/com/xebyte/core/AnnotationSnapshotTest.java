package com.xebyte.core;

import com.google.gson.*;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.*;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

/** Real domain files, isolated from the developer's Ghidra session. */
public class AnnotationSnapshotTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    @BeforeClass public static void initialize() throws Exception { DirectCallRecoveryTest.initializeGhidra(); }
    private static final String PATH = "/fixture.bin";
    private static final String MARKER = "BRIAREUS_EVIDENCE_V1:";
    private GhidraProject project;
    private HeadlessProgramProvider provider;
    private ProgramScriptService scripts;
    private Program program;

    @Before public void setup() throws Exception {
        Path root = temp.getRoot().toPath();
        project = GhidraProject.createProject(root.toString(), "annotations", false);
        project.setDeleteOnClose(false);
        provider = new HeadlessProgramProvider(project.getProject());
        scripts = new ProgramScriptService(provider, null);
        Path file = Files.write(root.resolve("fixture.bin"), new byte[1024]);
        var imported = provider.importProgramDetailed(file.toFile(), "/", "x86:LE:64:default", "gcc");
        assertTrue(imported.error, imported.success());
        program = imported.program;
    }

    @After public void cleanup() {
        if (provider != null) provider.closeAllPrograms();
        if (project != null) project.close();
    }

    private void populate(int count, String comment) throws Exception {
        int tx = program.startTransaction("Create test functions");
        try {
            for (int i = 0; i < count; i++) {
                var address = program.getMinAddress().add(i);
                var function = program.getFunctionManager().createFunction("sample_" + i,
                        address, new AddressSet(address, address), SourceType.USER_DEFINED);
                if (comment != null) function.setComment(comment);
            }
        } finally {
            program.endTransaction(tx, true);
        }
        ok(scripts.saveCurrentProgram(program.getDomainFile().getPathname()));
    }

    private void reopen() {
        assertTrue(provider.closeProgram(program));
        program = provider.loadProgramFromProject(PATH);
        assertNotNull(program);
    }

    private JsonObject ok(Response response) {
        assertTrue(response.toJson(), response instanceof Response.Ok);
        return JsonParser.parseString(response.toJson()).getAsJsonObject();
    }

    private JsonObject request() {
        return JsonParser.parseString(JsonHelper.toJson(Map.of("request_id", UUID.randomUUID().toString(),
                "digest", "a".repeat(64), "file_id", program.getDomainFile().getFileID(),
                "expected_applied", List.of(), "finish", true, "items", List.of(), "verify", List.of())))
                .getAsJsonObject();
    }

    private JsonObject item(int index) {
        return JsonParser.parseString(JsonHelper.toJson(Map.of("index", index, "address",
                program.getMinAddress().add(index).toString(), "expected_native_name", "sample_" + index,
                "function_name", "candidate_" + index + "__GUESS", "plate_comment", MARKER + "7b7d")))
                .getAsJsonObject();
    }

    @Test public void interruptedBatchRetainsRejectedCommentAfterReplanningAndReopen() throws Exception {
        populate(17, null);
        var first = request();
        first.addProperty("finish", false);
        first.add("expected_attempted", new JsonArray());
        for (int i = 0; i < 16; i++) first.getAsJsonArray("items").add(item(i));
        var original = program.getFunctionManager().getFunctionAt(program.getMinAddress());
        String foreign = MARKER + "5b5d";
        int tx = program.startTransaction("Third-party comment between preflight and apply");
        try { original.setComment(foreign); }
        finally { program.endTransaction(tx, true); }
        var rows = ok(scripts.batchFunctionAnnotations(PATH, first.toString())).getAsJsonArray("items");
        for (int i = 0; i < 16; i++) {
            var row = rows.get(i).getAsJsonObject();
            assertTrue(row.toString(), row.get("attempted").getAsBoolean());
            assertEquals(row.toString(), i != 0, row.get("applied").getAsBoolean());
            if (i != 0) first.getAsJsonArray("expected_applied").add(i);
        }
        ok(scripts.saveCurrentProgram(PATH));
        reopen();
        var read = ok(scripts.readFunctionAnnotations(PATH, first.toString()));
        var rejected = read.getAsJsonArray("items").get(0).getAsJsonObject();
        assertTrue(rejected.get("attempted").getAsBoolean());
        assertFalse(rejected.get("applied").getAsBoolean());
        assertTrue(rejected.has("reason"));
        assertEquals(foreign, rejected.get("plate_comment").getAsString());
        first.getAsJsonArray("items").get(0).getAsJsonObject().add("previous", rejected.get("plate_comment"));
        first.addProperty("finish", true);
        first.getAsJsonArray("items").add(item(16));
        for (int i = 1; i < 16; i++) first.getAsJsonArray("expected_attempted").add(i);
        assertTrue(scripts.batchFunctionAnnotations(PATH, first.toString()) instanceof Response.Err);
        first.getAsJsonArray("expected_attempted").add(0);
        var result = ok(scripts.batchFunctionAnnotations(PATH, first.toString()));
        assertTrue(result.get("saved").getAsBoolean());
        assertFalse(result.getAsJsonArray("items").get(0).getAsJsonObject().get("applied").getAsBoolean());
        reopen();
        assertEquals(foreign, program.getFunctionManager().getFunctionAt(program.getMinAddress()).getComment());
        assertEquals("sample_0", program.getFunctionManager().getFunctionAt(program.getMinAddress()).getName());
        for (int i = 1; i < 17; i++)
            assertEquals("candidate_" + i + "__GUESS",
                    program.getFunctionManager().getFunctionAt(program.getMinAddress().add(i)).getName());
    }

    @Test public void concurrentRetryWaitsForSaveAndPreservesAcceptedIndices() throws Exception {
        populate(1, null);
        var batch = request();
        batch.getAsJsonArray("items").add(item(0));
        batch.getAsJsonArray("verify").add(item(0));
        String body = batch.toString();
        var other = provider.importProgramDetailed(temp.getRoot().toPath().resolve("fixture.bin").toFile(),
                "/B", "x86:LE:64:default", "gcc");
        assertTrue(other.error, other.success());
        var otherBody = request();
        otherBody.addProperty("file_id", other.program.getDomainFile().getFileID());
        var entered = new CountDownLatch(1);
        var proceed = new CountDownLatch(1);
        var saves = new AtomicInteger();
        var blocking = new ProgramScriptService(provider, null) {
            @Override Response saveProgram(Program p, String path, String id) {
                saves.incrementAndGet();
                entered.countDown();
                try { assertTrue(proceed.await(15, TimeUnit.SECONDS)); }
                catch (InterruptedException error) { throw new AssertionError(error); }
                return super.saveProgram(p, path, id);
            }
        };
        try (var pool = Executors.newFixedThreadPool(3)) {
            var first = pool.submit(() -> blocking.batchFunctionAnnotations(PATH, body));
            assertTrue(entered.await(15, TimeUnit.SECONDS));
            var retryStarted = new CountDownLatch(1);
            var retry = pool.submit(() -> {
                retryStarted.countDown();
                return scripts.batchFunctionAnnotations(PATH, body);
            });
            try {
                assertTrue(retryStarted.await(5, TimeUnit.SECONDS));
                var independent = pool.submit(() ->
                        scripts.readFunctionAnnotations("/B/fixture.bin", otherBody.toString()));
                ok(independent.get(5, TimeUnit.SECONDS));
                assertThrows(TimeoutException.class, () -> retry.get(300, TimeUnit.MILLISECONDS));
            } finally { proceed.countDown(); }
            assertTrue(ok(first.get(15, TimeUnit.SECONDS)).get("saved").getAsBoolean());
            var repeated = ok(retry.get(15, TimeUnit.SECONDS));
            assertFalse(repeated.get("save_attempted").getAsBoolean());
            assertEquals(1, repeated.getAsJsonArray("verified").size());
            assertEquals(1, saves.get());
        }
        reopen();
        var read = ok(scripts.readFunctionAnnotations(PATH, body));
        assertTrue(read.get("completed").getAsBoolean());
        assertTrue(read.getAsJsonArray("items").get(0).getAsJsonObject().get("applied").getAsBoolean());
    }

    @Test public void saveFailureLeavesAcceptedReceiptRetryable() throws Exception {
        populate(1, null);
        var batch = request();
        batch.getAsJsonArray("items").add(item(0));
        var fail = new ProgramScriptService(provider, null) {
            @Override Response saveProgram(Program p, String path, String id) {
                return Response.err("injected save failure");
            }
        };
        var first = ok(fail.batchFunctionAnnotations(PATH, batch.toString()));
        assertFalse(first.get("completed").getAsBoolean());
        assertTrue(first.get("save_attempted").getAsBoolean());
        assertFalse(first.get("saved").getAsBoolean());
        assertTrue(first.has("save_error"));
        batch.getAsJsonArray("expected_applied").add(0);
        var second = ok(scripts.batchFunctionAnnotations(PATH, batch.toString()));
        assertTrue(second.get("saved").getAsBoolean());
        assertTrue(second.getAsJsonArray("items").get(0).getAsJsonObject().get("replayed").getAsBoolean());
        reopen();
        assertTrue(ok(scripts.readFunctionAnnotations(PATH, batch.toString())).get("completed").getAsBoolean());
    }

    @Test public void discardedEarlierSliceCannotCompleteAndBlockRetry() throws Exception {
        populate(17, null);
        JsonObject first = request();
        first.addProperty("finish", false);
        for (int i = 0; i < 16; i++) first.getAsJsonArray("items").add(item(i));
        JsonObject last = first.deepCopy();
        last.addProperty("finish", true);
        last.add("items", new JsonArray());
        last.getAsJsonArray("items").add(item(16));
        for (int i = 0; i < 16; i++) last.getAsJsonArray("expected_applied").add(i);
        var rows = ok(scripts.batchFunctionAnnotations(PATH, first.toString())).getAsJsonArray("items");
        for (var row : rows) assertTrue(row.toString(), row.getAsJsonObject().get("applied").getAsBoolean());
        reopen();
        var lost = scripts.batchFunctionAnnotations(PATH, last.toString());
        assertTrue(lost.toJson(), lost instanceof Response.Err && lost.toJson().contains("progress changed"));
        assertEquals("sample_16", program.getFunctionManager().getFunctionAt(program.getMinAddress().add(16)).getName());
        ok(scripts.batchFunctionAnnotations(PATH, first.toString()));
        assertTrue(ok(scripts.batchFunctionAnnotations(PATH, last.toString())).get("saved").getAsBoolean());
        reopen();
        for (int i = 0; i < 17; i++)
            assertEquals("candidate_" + i + "__GUESS",
                    program.getFunctionManager().getFunctionAt(program.getMinAddress().add(i)).getName());
    }

    @Test public void singleWriteCannotOverwriteAConcurrentBatch() throws Exception {
        populate(1, null);
        JsonObject batch = request();
        batch.getAsJsonArray("items").add(item(0));
        ok(scripts.batchFunctionAnnotations(PATH, batch.toString()));
        var docs = new DocumentationHashService(provider, null, null);
        var change = item(0);
        change.add("target_address", change.remove("address"));
        change.addProperty("source_path", PATH);
        change.addProperty("file_id", program.getDomainFile().getFileID());
        change.addProperty("function_name", "other__GUESS");
        change.addProperty("plate_comment", MARKER + "5b5d");
        assertTrue(docs.applyFunctionDocumentation(change.toString(), PATH) instanceof Response.Err);
        change.addProperty("expected_native_name", "candidate_0__GUESS");
        assertTrue(docs.applyFunctionDocumentation(change.toString(), PATH) instanceof Response.Err);
        var function = program.getFunctionManager().getFunctionAt(program.getMinAddress());
        assertEquals("candidate_0__GUESS", function.getName());
        assertEquals(MARKER + "7b7d", function.getComment());
        change.addProperty("previous", function.getComment());
        ok(docs.applyFunctionDocumentation(change.toString(), PATH));
        assertEquals("other__GUESS", function.getName());
    }

    @Test public void singleWriteCannotFollowShortNameToAnotherProgram() throws Exception {
        populate(1, null);
        var docs = new DocumentationHashService(provider, null, null);
        var change = item(0);
        change.add("target_address", change.remove("address"));
        var prior = ok(docs.getFunctionDocumentation(change.get("target_address").getAsString(), "fixture.bin"));
        assertEquals(PATH, prior.get("source_path").getAsString());
        assertEquals(program.getDomainFile().getFileID(), prior.get("file_id").getAsString());
        change.add("source_path", prior.get("source_path"));
        change.add("file_id", prior.get("file_id"));
        assertTrue(provider.closeProgram(program));
        var imported = provider.importProgramDetailed(temp.getRoot().toPath().resolve("fixture.bin").toFile(),
                "/B", "x86:LE:64:default", "gcc");
        assertTrue(imported.error, imported.success());
        program = imported.program;
        populate(1, null);
        var target = program.getDomainFile();
        assertNotEquals(prior.get("file_id").getAsString(), target.getFileID());
        assertEquals("/B/fixture.bin", target.getPathname());
        assertSame(program, provider.getProgram("fixture.bin"));
        assertIdentityFailure(docs, change);
        change.addProperty("source_path", target.getPathname());
        assertIdentityFailure(docs, change);
        change.addProperty("file_id", target.getFileID());
        change.add("source_path", prior.get("source_path"));
        assertIdentityFailure(docs, change);
        change.addProperty("source_path", target.getPathname());
        ok(docs.applyFunctionDocumentation(change.toString(), "fixture.bin"));
    }

    private void assertIdentityFailure(DocumentationHashService docs, JsonObject change) {
        var result = docs.applyFunctionDocumentation(change.toString(), "fixture.bin");
        assertTrue(result.toJson(), result instanceof Response.Err && result.toJson().contains("Program identity changed"));
        var function = program.getFunctionManager().getFunctionAt(program.getMinAddress());
        assertEquals("sample_0", function.getName());
        assertNull(function.getComment());
    }

    @Test public void rejectedBatchKeepsItsOutcomeAndDigestAfterReopen() throws Exception {
        populate(1, null);
        JsonObject batch = request();
        assertTrue(ok(scripts.batchFunctionAnnotations(PATH, batch.toString())).get("saved").getAsBoolean());
        reopen();
        batch.getAsJsonArray("items").add(item(0));
        var result = ok(scripts.batchFunctionAnnotations(PATH, batch.toString()));
        assertTrue(result.get("completed").getAsBoolean());
        assertFalse(result.get("save_attempted").getAsBoolean());
        assertFalse(result.getAsJsonArray("items").get(0).getAsJsonObject().get("applied").getAsBoolean());
        batch.addProperty("digest", "b".repeat(64));
        assertTrue(scripts.readFunctionAnnotations(PATH, batch.toString()) instanceof Response.Err);
    }

    private Response page(String after, List<String> paths) {
        return scripts.projectFunctionSnapshot("/", JsonHelper.toJson(Map.of(
                "paths", paths, "exclude", List.of(), "after", after)));
    }

    @Test public void acceptedCursorsSurviveCapacityPressure() {
        List<String> paths = new ArrayList<>();
        for (int i = 0; i < 65; i++) paths.add("/missing" + i);
        List<String> cursors = new ArrayList<>();
        for (int i = 0; i < 16; i++) cursors.add(ok(page("", paths)).get("next").getAsString());
        assertTrue(page("", paths) instanceof Response.Err);
        for (String cursor : cursors) assertEquals("", ok(page(cursor, paths)).get("next").getAsString());
    }

    @Test public void largeClosedModuleStreamsAllEvidenceAndRejectsCrossVersionPages() throws Exception {
        populate(520, MARKER + "ab".repeat(12000));
        var paths = List.of(PATH);
        var first = ok(page("", paths));
        String cursor = first.get("next").getAsString();
        assertFalse(cursor.isEmpty());
        int tx = program.startTransaction("Change after first page");
        try {
            program.getFunctionManager().getFunctionAt(program.getMinAddress()).setComment(MARKER + "ff");
        } finally {
            program.endTransaction(tx, true);
        }
        var changed = ok(page(cursor, paths)).getAsJsonArray("modules").get(0).getAsJsonObject();
        assertEquals("changed_during_scan", changed.get("unavailable").getAsString());
        assertTrue(changed.get("final").getAsBoolean());
        assertTrue(provider.closeProgram(program));
        cursor = "";
        Set<String> seen = new HashSet<>();
        int part = 0, functions = 0;
        do {
            var result = ok(page(cursor, paths));
            cursor = result.get("next").getAsString();
            var row = result.getAsJsonArray("modules").get(0).getAsJsonObject();
            assertFalse(row.has("unavailable"));
            assertEquals(part++, row.get("part").getAsInt());
            assertEquals(cursor.isEmpty(), row.get("final").getAsBoolean());
            functions += row.get("functions").getAsInt();
            for (var item : row.getAsJsonArray("evidence"))
                assertTrue(seen.add(item.getAsJsonObject().get("source_address").getAsString()));
            assertEquals(0, provider.getAllOpenPrograms().length);
        } while (!cursor.isEmpty());
        assertEquals(520, functions);
        assertEquals(520, seen.size());
    }
}
