package com.xebyte.mcp;

import static org.junit.Assert.*;
import com.google.gson.*;
import java.net.*;
import java.net.http.*;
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
            checkOperationReceipt(port,token);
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
            JsonObject rename = new Gson().toJsonTree(Map.of(
                    "projectPath",projects.resolve(name+".gpr").toString(),"newName","test-renamed")).getAsJsonObject();
            assertTrue(engine.call("rename_project",rename).get("isError").getAsBoolean());
            Path sample = Files.write(artifacts.resolve("preserved.bin"),new byte[]{1,2,3,4});
            invoke(engine,"load_program",new Gson().toJson(Map.of("file",sample.toString(),"language","x86:LE:32:default")));
            var open = invoke(engine, "list_open_programs", "{}").getAsJsonObject()
                    .getAsJsonArray("programs").get(0).getAsJsonObject();
            assertFalse(open.get("file_id").getAsString().isBlank());
            var saved = invoke(engine, "save_program", new Gson().toJson(Map.of("program", open.get("path"))))
                    .getAsJsonObject();
            assertEquals(open.get("file_id"), saved.get("file_id"));
            assertEquals(open.get("path"), saved.get("path"));
            invoke(engine,"save_all_programs","{}");
            invoke(engine,"close_project","{}");
            Path collision = Files.createDirectory(projects.resolve("test-renamed.rep"));
            assertTrue(engine.call("rename_project",rename).get("isError").getAsBoolean());
            assertTrue(Files.isRegularFile(projects.resolve(name+".gpr")));
            Files.delete(collision);
            JsonObject renamed = invoke(engine,"rename_project",rename.toString()).getAsJsonObject();
            assertEquals(projects.resolve("test-renamed.gpr").toString(),renamed.get("project_path").getAsString());
            assertFalse(Files.exists(projects.resolve(name+".rep")));
            assertFalse(Files.exists(projects.resolve(name+".gpr")));
            invoke(engine,"open_project",new Gson().toJson(Map.of("path",renamed.get("project_path").getAsString())));
            JsonObject reopened = invoke(engine,"list_project_files",folder).getAsJsonObject();
            assertEquals("test-renamed",reopened.get("project_name").getAsString());
            assertEquals("preserved.bin",reopened.getAsJsonArray("files").get(0).getAsJsonObject().get("name").getAsString());
            checkClosedProgramSnapshot(engine, port, token);
            Path second = Files.write(artifacts.resolve("second.bin"),new byte[]{5,6,7,8});
            invoke(engine,"load_program",new Gson().toJson(Map.of("file",second.toString(),"language","x86:LE:32:default")));
            invoke(engine,"save_all_programs","{}");
            String marker = renamed.get("project_path").getAsString();
            checkReaders(port, token, marker, true);
            invoke(engine,"close_project","{}");
            invoke(engine,"open_project",new Gson().toJson(Map.of("path",marker)));
            checkReaders(port, token, marker, false);
            assertEquals(0, invoke(engine,"list_open_programs","{}").getAsJsonObject()
                    .getAsJsonArray("programs").size());
            invoke(engine,"close_project","{}");
        } finally {
            worker.destroy();
            if (!worker.waitFor(15,TimeUnit.SECONDS)) worker.destroyForcibly().waitFor();
        }
    }

    private void checkReaders(int port, String token, String marker, boolean active) throws Exception {
        var url = URI.create("http://127.0.0.1:" + port + "/worker/statistics");
        var body = HttpResponse.BodyHandlers.ofString();
        try (var client = HttpClient.newHttpClient()) {
            var unauth = HttpRequest.newBuilder(url).POST(HttpRequest.BodyPublishers.noBody()).build();
            assertEquals(401, client.send(unauth, body).statusCode());
            assertEquals(409, client.send(reader(url,token,marker+"-wrong",""),body).statusCode());
            var plan = client.send(reader(url,token,marker,""),body);
            assertEquals(plan.body(),200,plan.statusCode());
            var data = JsonParser.parseString(plan.body()).getAsJsonObject();
            assertEquals(2,data.get("total").getAsInt());
            var cursors = data.getAsJsonArray("cursors");
            assertEquals(2,cursors.size());
            var first = reader(url,token,marker,cursors.get(0).getAsString());
            var a = client.sendAsync(first,body);
            var b = client.sendAsync(reader(url,token,marker,cursors.get(1).getAsString()),body);
            var paths = new HashSet<String>();
            for (var pending : List.of(a,b)) {
                var response = pending.get(30,TimeUnit.SECONDS);
                assertEquals(response.body(),200,response.statusCode());
                var page = JsonParser.parseString(response.body()).getAsJsonObject();
                assertEquals(data.get("started_ms"),page.get("started_ms"));
                assertEquals("",page.get("next").getAsString());
                var row = page.getAsJsonArray("modules").get(0).getAsJsonObject();
                String path = row.get("path").getAsString();
                paths.add(path);
                if (active && path.equals("/second.bin")) assertEquals("busy",row.get("unavailable").getAsString());
                else assertTrue(row.toString(),row.has("functions"));
            }
            assertEquals(Set.of("/preserved.bin","/second.bin"),paths);
            assertEquals(409,client.send(first,body).statusCode());
        }
    }

    private HttpRequest reader(URI url,String token,String path,String after) {
        String data = new Gson().toJson(Map.of("project_path",path,"after",after,"paths",List.of()));
        return HttpRequest.newBuilder(url).header("Authorization","Bearer "+token)
                .POST(HttpRequest.BodyPublishers.ofString(data)).build();
    }

    private void checkClosedProgramSnapshot(EngineTools engine, int port, String token) throws Exception {
        String scope = new Gson().toJson(Map.of("paths", List.of("/preserved.bin", "/missing.bin"),
                "exclude", List.of(), "after", ""));
        String args = new Gson().toJson(Map.of("json_body", scope));
        String base = "http://127.0.0.1:" + port;
        try (var client = HttpClient.newHttpClient()) {
            var schema = HttpRequest.newBuilder(URI.create(base + "/mcp/schema"))
                    .header("Authorization", "Bearer " + token).build();
            String nativeSchema = client.send(schema, HttpResponse.BodyHandlers.ofString()).body();
            for (String internal : List.of("read_function_annotations", "batch_function_annotations",
                    "project_function_snapshot")) {
                assertTrue(nativeSchema.contains("/" + internal));
                assertFalse(engine.list().toString().contains(internal));
                assertThrows(IllegalArgumentException.class, () -> engine.call(internal, new JsonObject()));
            }
            var request = HttpRequest.newBuilder(URI.create(base + "/project_function_snapshot?program_tree=%2F"))
                    .header("Authorization", "Bearer " + token).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(args)).build();
            for (String source : List.of("read_only", "cache")) {
                var response = client.send(request, HttpResponse.BodyHandlers.ofString());
                assertEquals(response.body(), 200, response.statusCode());
                JsonArray rows = JsonParser.parseString(response.body()).getAsJsonObject().getAsJsonArray("modules");
                assertEquals(2, rows.size());
                assertTrue(rows.get(0).getAsJsonObject().has("unavailable"));
                JsonObject module = rows.get(1).getAsJsonObject();
                assertEquals(source, module.get("source").getAsString());
                assertEquals("/preserved.bin", module.get("path").getAsString());
                assertTrue(module.has("functions"));
                assertEquals(0, invoke(engine, "list_open_programs", "{}")
                        .getAsJsonObject().getAsJsonArray("programs").size());
            }
        }
    }

    private void checkOperationReceipt(int port,String token) throws Exception {
        String base="http://127.0.0.1:"+port;
        String id=UUID.randomUUID().toString();
        try (var client=java.net.http.HttpClient.newHttpClient()) {
            var body=java.net.http.HttpResponse.BodyHandlers.ofString();
            var request=java.net.http.HttpRequest.newBuilder(URI.create(base+"/list_projects"))
                .header("Authorization","Bearer "+token).header("X-Ghidra-Operation-Id",id).build();
            var original=client.send(request,body);
            assertEquals(200,original.statusCode());
            var get=java.net.http.HttpRequest.newBuilder(URI.create(base+"/worker/operations?id="+id+"&result=1"));
            assertEquals(401,client.send(get.build(),body).statusCode());
            var receipt=client.send(get.header("Authorization","Bearer "+token).build(),body);
            assertEquals(200,receipt.statusCode());
            assertEquals(original.body(),receipt.body());
        }
    }
}
