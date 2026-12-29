package com.xebyte.core;

import com.google.gson.*;
import com.xebyte.core.ProjectFunctionSnapshot.Stamp;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.*;
import java.util.*;
import org.junit.*;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public class SnapshotPageCacheTest {
    @Rule public TemporaryFolder temp = new TemporaryFolder();
    private static final String PATH = "/fixture.bin";
    private static final String MARKER = "BRIAREUS_EVIDENCE_V1:";
    private static final int COUNT = 130;

    @Test public void oversizedSequentialScansPreserveHitsAndDoNotCacheTraces() {
        var cache = new SnapshotPageCache(4096);
        var stamp = new Stamp("same", 123, 1, 1000);
        Map<String,Object> page = Map.of("evidence", "ab".repeat(250000));
        long first = cache.begin();
        cache.put(first, "/trace", stamp, null, null, Map.of("trace_dependency", true));
        assertNull(cache.get(first, "/trace", stamp, null));
        for (int i = 0; i < 40; i++) cache.put(first, "/" + i, stamp, null, null, page);
        for (int pass = 0; pass < 2; pass++) {
            long scan = cache.begin();
            int hits = 0;
            for (int i = 0; i < 40; i++) {
                var hit = cache.get(scan, "/" + i, stamp, null);
                if (hit == null) cache.put(scan, "/" + i, stamp, null, null, page);
                else {
                    assertEquals(page.get("evidence"), hit.value().get("evidence").getAsString());
                    hits++;
                }
            }
            assertTrue("Sequential scan discarded its working set", hits > 0 && hits < 40);
        }
    }

    @Test public void cachedClosedModuleReplaysExactPagesUntilSave() throws Exception {
        DirectCallRecoveryTest.initializeGhidra();
        Path root = temp.getRoot().toPath();
        var project = GhidraProject.createProject(root.toString(), "cached", false);
        project.setDeleteOnClose(false);
        var provider = new HeadlessProgramProvider(project.getProject());
        var scripts = new ProgramScriptService(provider, null);
        try {
            Path file = Files.write(root.resolve("fixture.bin"), new byte[1024]);
            var imported = provider.importProgramDetailed(file.toFile(), "/", "x86:LE:64:default", "gcc");
            assertTrue(imported.error, imported.success());
            var program = imported.program;
            int tx = program.startTransaction("Populate multiple evidence pages");
            try {
                for (int i = 0; i < COUNT; i++) {
                    var addr = program.getMinAddress().add(i);
                    var function = program.getFunctionManager().createFunction("sample_" + i,
                            addr, new AddressSet(addr, addr), SourceType.USER_DEFINED);
                    function.setComment(MARKER + "ab".repeat(12000));
                }
            } finally {
                program.endTransaction(tx, true);
            }
            assertTrue(scripts.saveCurrentProgram(PATH) instanceof Response.Ok);
            assertTrue(provider.closeProgram(program));
            var cold = scan(scripts, "read_only");
            assertTrue(cold.size() > 1);
            assertEquals(cold, scan(scripts, "cache"));
            var reopened = provider.loadProgramFromProject(PATH);
            tx = reopened.startTransaction("Edit a function on the final page");
            try {
                reopened.getFunctionManager().getFunctionAt(reopened.getMinAddress().add(COUNT - 1))
                        .setComment(MARKER + "ff");
            } finally {
                reopened.endTransaction(tx, true);
            }
            assertTrue(scripts.saveCurrentProgram(PATH) instanceof Response.Ok);
            assertTrue(provider.closeProgram(reopened));
            var fresh = scan(scripts, "read_only");
            var evidence = fresh.getLast().getAsJsonArray("evidence");
            assertEquals(MARKER + "ff", evidence.get(evidence.size()-1).getAsJsonObject()
                    .get("plate_comment").getAsString());
            assertEquals(fresh, scan(scripts, "cache"));
            assertEquals(0, provider.getAllOpenPrograms().length);
        } finally {
            provider.closeAllPrograms();
            project.close();
        }
    }

    private List<JsonObject> scan(ProgramScriptService scripts, String source) {
        var parts = new ArrayList<JsonObject>();
        String after = "";
        do {
            var request = JsonHelper.toJson(Map.of("paths", List.of(PATH), "exclude", List.of(), "after", after));
            var response = scripts.projectFunctionSnapshot("/", request);
            assertTrue(response instanceof Response.Ok);
            var result = JsonParser.parseString(response.toJson()).getAsJsonObject();
            var row = result.getAsJsonArray("modules").get(0).getAsJsonObject();
            assertEquals(source, row.remove("source").getAsString());
            assertEquals(parts.size(), row.get("part").getAsInt());
            parts.add(row);
            after = result.get("next").getAsString();
        } while (!after.isEmpty());
        return parts;
    }
}
