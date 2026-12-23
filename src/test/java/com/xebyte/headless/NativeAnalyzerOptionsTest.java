package com.xebyte.headless;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.framework.options.Options;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;
import java.io.File;
import org.junit.After;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;

import static org.junit.Assert.*;
import static org.junit.Assume.assumeTrue;

public class NativeAnalyzerOptionsTest {
    private static final String NON_ANALYZER = "Fixture boolean setting";
    private ProgramBuilder builder;
    private Program program;
    private HeadlessEndpointHandler handler;

    @BeforeClass
    public static void initializeGhidra() throws Exception {
        String installDir = System.getenv("GHIDRA_INSTALL_DIR");
        assumeTrue("GHIDRA_INSTALL_DIR is required for real Ghidra tests",
                installDir != null && !installDir.isBlank());
        if (!Application.isInitialized()) {
            HeadlessGhidraApplicationConfiguration configuration = new HeadlessGhidraApplicationConfiguration();
            configuration.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(new File(installDir)),
                    configuration);
        }
        // Another fixture may have initialized the singleton with a plain
        // ApplicationConfiguration, which does not discover extension points.
        ClassSearcher.search(TaskMonitor.DUMMY);
    }

    @Before
    public void setUp() throws Exception {
        builder = new ProgramBuilder("analyzer-options", ProgramBuilder._X64, "gcc", this);
        program = builder.getProgram();
        HeadlessProgramProvider provider = new HeadlessProgramProvider();
        provider.setCurrentProgram(program);
        handler = new HeadlessEndpointHandler(provider, new DirectThreadingStrategy());
    }

    @After
    public void tearDown() {
        if (builder != null) {
            builder.dispose();
        }
    }

    private JsonObject catalog() {
        return JsonParser.parseString(handler.getAnalysisService().listAnalyzers("").toJson())
                .getAsJsonObject();
    }

    @Test
    public void freshProgramListsOnlyApplicableAnalyzersAndTheirEffectiveDefaults() {
        Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
        options.registerOption(NON_ANALYZER, true, null, "Not an analyzer");
        JsonObject result = catalog();
        assertTrue(result.toString(), result.has("analyzers"));
        JsonArray entries = result.getAsJsonArray("analyzers");
        assertTrue("fresh program must expose native analyzers", entries.size() > 0);
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
        for (var entry : entries) {
            JsonObject analyzer = entry.getAsJsonObject();
            String name = analyzer.get("name").getAsString();
            assertNotNull("not an applicable Ghidra analyzer: " + name, manager.getAnalyzer(name));
            assertEquals(options.getDefaultValue(name), analyzer.get("default_enabled").getAsBoolean());
            assertEquals(options.getBoolean(name, false), analyzer.get("enabled").getAsBoolean());
        }
    }

    @Test
    public void languageRegistryListsNativeLanguagesWithoutAnOpenProgram() {
        HeadlessEndpointHandler empty = new HeadlessEndpointHandler(
                new HeadlessProgramProvider(), new DirectThreadingStrategy());
        JsonObject result = JsonParser.parseString(empty.getProgramScriptService()
                .getLanguageRegistry("", false).toJson()).getAsJsonObject();
        JsonArray languages = result.getAsJsonArray("languages");
        assertEquals(languages.size(), result.get("count").getAsInt());
        assertTrue("Ghidra language registry must not be empty", languages.size() > 0);
        String previous = "";
        for (var item : languages) {
            JsonObject language = item.getAsJsonObject();
            String id = language.get("language_id").getAsString();
            assertTrue("registry should be sorted", previous.compareTo(id) <= 0);
            assertFalse(language.get("deprecated").getAsBoolean());
            assertFalse(language.get("processor").getAsString().isBlank());
            previous = id;
        }
    }

    @Test
    public void languageRegistryFindsKnownAndRejectsUnknownExactIds() {
        HeadlessEndpointHandler empty = new HeadlessEndpointHandler(
                new HeadlessProgramProvider(), new DirectThreadingStrategy());
        var service = empty.getProgramScriptService();
        JsonObject known = JsonParser.parseString(service.getLanguageRegistry(
                "x86:LE:64:default", false).toJson()).getAsJsonObject();
        assertTrue(known.toString(), known.get("found").getAsBoolean());
        assertEquals("x86:LE:64:default", known.getAsJsonObject("language")
                .get("language_id").getAsString());
        JsonObject unknown = JsonParser.parseString(service.getLanguageRegistry(
                "UnknownProcessor:LE:32:default", false).toJson()).getAsJsonObject();
        assertFalse(unknown.toString(), unknown.get("found").getAsBoolean());
        assertEquals("UnknownProcessor:LE:32:default", unknown.get("language_id").getAsString());
    }


    public void directAnalyzerOptionsReadInitializesRegisteredNativeOptions() {
        JsonObject result = JsonParser.parseString(handler.getProgramScriptService()
                .getProgramOptions(Program.ANALYSIS_PROPERTIES, "").toJson()).getAsJsonObject();
        assertTrue(result.toString(), result.has("options"));
        assertTrue("registered analyzer settings must be available before analysis",
                result.getAsJsonArray("options").size() > 0);
        AutoAnalysisManager manager = AutoAnalysisManager.getAnalysisManager(program);
        boolean found = false;
        for (var entry : result.getAsJsonArray("options")) {
            JsonObject option = entry.getAsJsonObject();
            String name = option.get("name").getAsString();
            if (manager.getAnalyzer(name) != null) {
                found = true;
                assertTrue(option.toString(), option.get("registered").getAsBoolean());
                assertEquals(program.getOptions(Program.ANALYSIS_PROPERTIES)
                        .getDefaultValueAsString(name), option.get("default_value").getAsString());
            }
        }
        assertTrue("no applicable native analyzer was returned", found);
    }

    @Test
    public void configurationRejectsUnrelatedBooleanOptionAndUpdatesActualAnalyzer() {
        AutoAnalysisManager.getAnalysisManager(program);
        Options options = program.getOptions(Program.ANALYSIS_PROPERTIES);
        options.registerOption(NON_ANALYZER, true, null, "Not an analyzer");
        JsonObject rejected = JsonParser.parseString(handler.configureAnalyzer("", NON_ANALYZER, false))
                .getAsJsonObject();
        assertTrue(rejected.toString(), rejected.has("error"));
        assertTrue("unrelated option must remain unchanged", options.getBoolean(NON_ANALYZER, false));
        JsonObject analyzer = catalog().getAsJsonArray("analyzers").get(0).getAsJsonObject();
        String name = analyzer.get("name").getAsString();
        boolean expected = !analyzer.get("enabled").getAsBoolean();
        JsonObject configured = JsonParser.parseString(handler.configureAnalyzer("", name, expected))
                .getAsJsonObject();
        assertTrue(configured.toString(), configured.get("success").getAsBoolean());
        assertEquals(expected, options.getBoolean(name, !expected));
        for (var entry : catalog().getAsJsonArray("analyzers")) {
            JsonObject item = entry.getAsJsonObject();
            if (item.get("name").getAsString().equals(name)) {
                assertEquals(expected, item.get("enabled").getAsBoolean());
                return;
            }
        }
        fail("configured analyzer disappeared from catalog");
    }
    @Test public void systemAnalyzerBundlesExcludeUserScripts() throws Exception {
        org.junit.Assume.assumeTrue(!com.xebyte.core.SecurityConfig.getInstance().areScriptsAllowed());
        var previous=ghidra.app.script.GhidraScriptUtil.USER_SCRIPTS_DIR;
        var userDirectory=java.nio.file.Files.createTempDirectory("native-script-boundary-fixture-");
        var marker=userDirectory.resolve("UntrustedFixture.java");
        java.nio.file.Files.writeString(marker,"// fixture sentinel; never execute");
        ghidra.app.script.GhidraScriptUtil.USER_SCRIPTS_DIR=userDirectory.toString();
        var server=new GhidraMCPHeadlessServer();
        try {
            server.initializeSystemAnalyzerBundles();
            assertNotNull(ghidra.app.script.GhidraScriptUtil.getBundleHost());
            assertNull(ghidra.app.script.GhidraScriptUtil.findScriptByName("UntrustedFixture.java"));
            var installed=ghidra.app.script.GhidraScriptUtil.findScriptByName("WindowsResourceReference.java");
            assertNotNull(installed);
            assertTrue(ghidra.app.script.GhidraScriptUtil.isSystemScript(installed));
            assertFalse(com.xebyte.core.SecurityConfig.getInstance().areScriptsAllowed());
        } finally {
            server.stop();
            ghidra.app.script.GhidraScriptUtil.USER_SCRIPTS_DIR=previous;
            java.nio.file.Files.deleteIfExists(marker);
            java.nio.file.Files.deleteIfExists(userDirectory);
        }
    }
}
