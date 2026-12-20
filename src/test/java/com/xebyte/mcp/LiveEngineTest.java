package com.xebyte.mcp;

import static org.junit.Assert.*;
import com.google.gson.*;
import java.net.*;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

/** Real isolated worker. Never use the developer's running instance or project roots. */
public class LiveEngineTest {
    @Rule public TemporaryFolder root = new TemporaryFolder();

    private JsonElement invoke(EngineTools engine, String tool, String json) throws Exception {
        JsonObject result = engine.call(tool,JsonParser.parseString(json).getAsJsonObject());
        assertFalse(result.toString(),result.get("isError").getAsBoolean());
        return JsonParser.parseString(result.getAsJsonArray("content").get(0)
                .getAsJsonObject().get("text").getAsString());
    }

    @Test public void savesReopensAndRefusesDuplicateCreation() throws Exception {
        String install = System.getenv("GHIDRA_INSTALL_DIR");
        Assume.assumeTrue("Run via Gradle engineTest", Boolean.getBoolean("ghidra.liveTest") && install != null);
        int port;
        try (var socket = new ServerSocket(0,0,InetAddress.getByName("127.0.0.1"))) {
            port = socket.getLocalPort();
        }
        Path work = root.getRoot().toPath();
        Path projects = root.newFolder("projects").toPath();
        Path artifacts = root.newFolder("artifacts").toPath();
        String token = UUID.randomUUID().toString();
        Path log = work.resolve("engine.log");
        String java = Path.of(System.getProperty("java.home"),"bin","java").toString();
        Path argfile = work.resolve("classpath.args");
        Files.writeString(argfile, "-classpath \"" + System.getProperty("java.class.path")
                .replace("\\","/") + "\"");
        ProcessBuilder pb = new ProcessBuilder(java, "-Xmx1g", "-Djava.awt.headless=true",
                "-Duser.home=" + work,"-Dghidra.home=" + install,"@" + argfile,
                "com.xebyte.headless.GhidraMCPHeadlessServer","--bind","127.0.0.1","--port",String.valueOf(port));
        pb.environment().keySet().removeIf(k -> k.startsWith("GHIDRA_MCP_") || k.startsWith("GHIDRA_SERVER_"));
        pb.environment().put("GHIDRA_MCP_PROJECT_ROOT",projects.toString());
        pb.environment().put("GHIDRA_MCP_FILE_ROOT",artifacts.toString());
        pb.environment().put("GHIDRA_MCP_AUTH_TOKEN",token);
        pb.environment().put("HOME",work.toString());
        Process worker = pb.redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try (EngineTools engine = new EngineTools(URI.create("http://127.0.0.1:" + port),token,true)) {
            long until = System.nanoTime() + Duration.ofSeconds(75).toNanos();
            while (true) {
                try { assertFalse(engine.list().isEmpty()); break; }
                catch (java.io.IOException e) {
                    if (!worker.isAlive() || System.nanoTime() > until)
                        throw new AssertionError(Files.readString(log), e);
                    Thread.sleep(250);
                }
            }
            String name = "test-java-transport";
            String create = new Gson().toJson(Map.of("name",name,"parentDir",projects.toString()));
            assertTrue(invoke(engine,"create_project",create).getAsJsonObject().get("success").getAsBoolean());
            assertTrue(engine.call("create_project",JsonParser.parseString(create).getAsJsonObject()).get("isError").getAsBoolean());
            String folder = "{\"folder\":\"/\"}";
            JsonObject before = invoke(engine,"list_project_files",folder).getAsJsonObject();
            assertEquals(name,before.get("project_name").getAsString());
            invoke(engine,"close_project","{}");
            invoke(engine,"open_project",new Gson().toJson(Map.of("path",projects.resolve(name+".gpr").toString())));
            assertEquals(before,invoke(engine,"list_project_files",folder));
            invoke(engine,"close_project","{}");
        } finally {
            worker.destroy();
            if (!worker.waitFor(15,TimeUnit.SECONDS)) worker.destroyForcibly().waitFor();
        }
    }
}
