package com.xebyte.mcp;

import static org.junit.Assert.*;
import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.*;
import org.junit.*;

public class GhidraMcpTest {
    private static final String SCHEMA = """
        {"tools":[
          {"path":"/read/item","method":"GET","params":[{"name":"program","type":"string","source":"query"}]},
          {"path":"/read_item","method":"POST","params":[
            {"name":"id","type":"integer","source":"query","required":true},
            {"name":"text","type":"string","source":"body","allow_empty":true},
            {"name":"flags","type":"array","source":"body"}]},
          {"path":"/fail","method":"POST","params":[]},
          {"path":"/read_function_annotations","method":"POST","params":[]},
          {"path":"/batch_function_annotations","method":"POST","params":[]},
          {"path":"/project_function_snapshot","method":"POST","params":[]}
        ]}
        """;
    private HttpServer server;
    private EngineTools engine;
    private GhidraMcp mcp;
    private final AtomicInteger calls = new AtomicInteger();
    private final AtomicReference<String> request = new AtomicReference<>();

    @Before public void setup() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.createContext("/", x -> {
            try (x) {
                if (!"Bearer fixture".equals(x.getRequestHeaders().getFirst("Authorization"))) {
                    x.sendResponseHeaders(401,-1);
                    return;
                }
                String path = x.getRequestURI().getPath();
                boolean schema = path.equals("/mcp/schema");
                if (!schema) {
                    calls.incrementAndGet();
                    request.set(x.getRequestMethod() + " " + x.getRequestURI() + " " +
                            new String(x.getRequestBody().readAllBytes(),StandardCharsets.UTF_8));
                }
                byte[] data = (schema ? SCHEMA : "{}").getBytes(StandardCharsets.UTF_8);
                x.sendResponseHeaders(path.equals("/fail") ? 500 : 200,data.length);
                x.getResponseBody().write(data);
            }
        });
        server.start();
        engine = new EngineTools(URI.create("http://127.0.0.1:" + server.getAddress().getPort()),"fixture",true);
        mcp = new GhidraMcp(engine);
    }

    @After public void close() { server.stop(0); engine.close(); }

    private JsonObject call(String name,String arguments) {
        String command = """
            {"jsonrpc":"2.0","method":"tools/call","id":"a","params":{"name":"%s","arguments":%s}}
            """.formatted(name,arguments);
        return JsonParser.parseString(mcp.handle(command)).getAsJsonObject();
    }

    @Test public void toolsAreBoundOnlyToDiscoveredRoutes() throws Exception {
        JsonArray list = engine.list();
        assertEquals(3,list.size());
        assertEquals("read_item_2",list.get(1).getAsJsonObject().get("name").getAsString());
        for (String internal : new String[] {
                "read_function_annotations", "batch_function_annotations", "project_function_snapshot"}) {
            assertFalse(list.toString().contains(internal));
            assertTrue(call(internal,"{}").has("error"));
        }
        assertTrue(call("../unlisted","{}").has("error"));
        assertTrue(call("read_item","{}").has("error"));
        assertTrue(call("read_item","{\"program\":\"  \"}").has("error"));
        assertTrue(call("read_item_2","{\"wrong\":true}").has("error"));
        assertEquals(0,calls.get());
    }

    @Test public void separatesQueryAndBodyAndPreservesEmpty() {
        var response = call("read_item_2","{\"id\":42,\"text\":\"\",\"flags\":[true,1]}");
        assertFalse(response.getAsJsonObject("result").get("isError").getAsBoolean());
        assertEquals("POST /read_item?id=42 {\"text\":\"\",\"flags\":[true,1]}",request.get());
        assertTrue(call("read_item","{\"program\":\"/a b&c\"}").has("result"));
        assertEquals("GET /read/item?program=%2Fa+b%26c ",request.get());
    }

    @Test public void failedWriteIsNeverReplayed() {
        assertTrue(call("fail","{}").getAsJsonObject("result").get("isError").getAsBoolean());
        assertEquals(1,calls.get());
    }

    @Test public void stdioEmitsOneResponsePerRequestAndNoneForNotification() throws Exception {
        String input = """
            {"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}
            {"jsonrpc":"2.0","method":"notifications/initialized"}
            {"jsonrpc":"2.0","id":"p","method":"ping"}
            {"jsonrpc":"2.0","id":10,"method":"other"}
            """;
        var out = new ByteArrayOutputStream();
        mcp.stdio(new ByteArrayInputStream(input.getBytes(StandardCharsets.UTF_8)),new PrintStream(out));
        var lines = out.toString(StandardCharsets.UTF_8).lines().toList();
        assertEquals(3,lines.size());
        assertTrue(lines.get(0).contains("2025-03-26"));
        assertTrue(lines.get(1).contains("\"id\":\"p\""));
        assertTrue(lines.get(2).contains("-32601"));
        assertEquals(0,calls.get());
    }

    @Test public void httpRejectsUnauthenticatedAndBrowserRequests() throws Exception {
        var bind = new InetSocketAddress("127.0.0.1",0);
        assertThrows(IllegalArgumentException.class, () -> mcp.http(bind,""));
        var http = mcp.http(bind,"fixture");
        try (var client = HttpClient.newHttpClient()) {
            var url = URI.create("http://127.0.0.1:" + http.getAddress().getPort() + "/mcp");
            var req = HttpRequest.newBuilder(url).header("Content-Type","application/json")
                    .POST(HttpRequest.BodyPublishers.ofString("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"));
            assertEquals(401,client.send(req.build(),HttpResponse.BodyHandlers.discarding()).statusCode());
            req.header("Authorization","Bearer fixture");
            assertEquals(202,client.send(req.build(),HttpResponse.BodyHandlers.discarding()).statusCode());
            req.header("Origin","https://example.invalid");
            assertEquals(403,client.send(req.build(),HttpResponse.BodyHandlers.discarding()).statusCode());
        } finally { http.stop(0); }
    }
}
