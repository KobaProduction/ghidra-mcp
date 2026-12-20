package com.xebyte.mcp;

import com.google.gson.*;
import com.sun.net.httpserver.*;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.*;

/** Standalone transport for a single GUI or headless engine. No project ownership here. */
public final class GhidraMcp {
    private static final Gson JSON = new GsonBuilder().serializeNulls().disableHtmlEscaping().create();
    private static final int REQUEST_LIMIT = 8 * 1024 * 1024;
    private static final List<String> VERSIONS = List.of("2025-11-25","2025-06-18","2025-03-26","2024-11-05");
    private final EngineTools tools;

    GhidraMcp(EngineTools tools) { this.tools = tools; }

    private static String error(JsonElement id, int code, String message) {
        return JSON.toJson(Map.of("jsonrpc","2.0","id",id,"error",Map.of("code",code,"message",message)));
    }

    private static String string(JsonObject obj, String key) {
        JsonElement element = obj.get(key);
        if (element == null || !element.isJsonPrimitive() || !element.getAsJsonPrimitive().isString())
            throw new IllegalArgumentException("Expected " + key);
        return element.getAsString();
    }

    String handle(String input) {
        JsonElement id = JsonNull.INSTANCE;
        JsonElement request;
        try { request = JSON.fromJson(input, JsonElement.class); }
        catch (JsonParseException ex) { return error(id, -32700, "Parse error"); }
        if (request == null || !request.isJsonObject()) return error(id, -32600, "Invalid Request");
        var rpc = request.getAsJsonObject();
        if (!new JsonPrimitive("2.0").equals(rpc.get("jsonrpc")) || !rpc.has("method")
                || !rpc.get("method").isJsonPrimitive() || !rpc.getAsJsonPrimitive("method").isString())
            return error(id, -32600, "Invalid Request");
        if (!rpc.has("id")) return null;
        if (!rpc.get("id").isJsonPrimitive() || rpc.getAsJsonPrimitive("id").isBoolean())
            return error(id, -32600, "Invalid request id");
        id = rpc.get("id");
        String method = string(rpc, "method");
        if (rpc.has("params") && !rpc.get("params").isJsonObject())
            return error(id, -32602, "Expected params object");
        JsonObject params = rpc.has("params") ? rpc.getAsJsonObject("params") : new JsonObject();
        Object result;
        try {
            switch (method) {
                case "initialize" -> {
                    String requested = string(params, "protocolVersion");
                    result = Map.of("protocolVersion", VERSIONS.contains(requested) ? requested : VERSIONS.getFirst(),
                            "capabilities", Map.of("tools", Map.of("listChanged", false)),
                            "serverInfo", Map.of("name","ghidra-mcp","version",
                                    Objects.toString(getClass().getPackage().getImplementationVersion(), "dev")));
                }
                case "ping" -> result = Map.of();
                case "tools/list" -> result = Map.of("tools", tools.list());
                case "tools/call" -> {
                    if (params.has("arguments") && !params.get("arguments").isJsonObject())
                        return error(id, -32602, "Expected arguments object");
                    result = tools.call(string(params,"name"), params.has("arguments")
                            ? params.getAsJsonObject("arguments") : new JsonObject());
                }
                default -> { return error(id, -32601, "Method not found"); }
            }
        } catch (IllegalArgumentException ex) {
            return error(id, -32602, "Invalid tool or arguments");
        } catch (IOException | InterruptedException | RuntimeException ex) {
            if (ex instanceof InterruptedException) Thread.currentThread().interrupt();
            if (!method.equals("tools/call")) return error(id, -32603, "Engine schema unavailable");
            result = EngineTools.result("Engine request failed. Check engine state before retrying.", true);
        }
        return JSON.toJson(Map.of("jsonrpc","2.0","id",id,"result",result));
    }

    void stdio(InputStream source, PrintStream out) throws IOException {
        var reader = new BufferedInputStream(source);
        var buffer = new ByteArrayOutputStream();
        for (int c; (c = reader.read()) != -1;) {
            if (c != '\n') {
                if (buffer.size() == REQUEST_LIMIT) throw new IOException("MCP request exceeds limit");
                buffer.write(c);
                continue;
            }
            String line = buffer.toString(StandardCharsets.UTF_8);
            buffer.reset();
            if (line.isBlank()) continue;
            String response = handle(line);
            if (response != null) {
                out.write((response + "\n").getBytes(StandardCharsets.UTF_8));
                out.flush();
            }
        }
    }

    HttpServer http(InetSocketAddress bind, String token) throws IOException {
        if (token.isBlank()) throw new IllegalArgumentException("HTTP transport requires GHIDRA_MCP_AUTH_TOKEN");
        HttpServer server = HttpServer.create(bind, 32);
        var slots = new Semaphore(8);
        server.createContext("/mcp", exchange -> {
            try (exchange) {
                if (!exchange.getRequestURI().getRawPath().equals("/mcp")) {
                    exchange.sendResponseHeaders(404, -1);
                    return;
                }
                Headers headers = exchange.getRequestHeaders();
                if (headers.containsKey("Origin")) { exchange.sendResponseHeaders(403,-1); return; }
                byte[] auth = Objects.toString(headers.getFirst("Authorization"), "").getBytes(StandardCharsets.UTF_8);
                if (!MessageDigest.isEqual(auth, ("Bearer " + token).getBytes(StandardCharsets.UTF_8))) {
                    exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                    exchange.sendResponseHeaders(401, -1);
                    return;
                }
                if (!"POST".equals(exchange.getRequestMethod())) {
                    exchange.getResponseHeaders().set("Allow","POST");
                    exchange.sendResponseHeaders(405, -1);
                    return;
                }
                String type = Objects.toString(headers.getFirst("Content-Type"),"").split(";",2)[0].trim();
                if (!type.equalsIgnoreCase("application/json")) { exchange.sendResponseHeaders(415,-1); return; }
                if (!slots.tryAcquire()) { exchange.sendResponseHeaders(503, -1); return; }
                try {
                    byte[] data = exchange.getRequestBody().readNBytes(REQUEST_LIMIT + 1);
                    if (data.length > REQUEST_LIMIT) { exchange.sendResponseHeaders(413,-1); return; }
                    String response = handle(new String(data, StandardCharsets.UTF_8));
                    if (response == null) { exchange.sendResponseHeaders(202,-1); return; }
                    byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type","application/json; charset=utf-8");
                    exchange.sendResponseHeaders(200, bytes.length);
                    exchange.getResponseBody().write(bytes);
                } finally { slots.release(); }
            }
        });
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        return server;
    }

    public static void main(String[] args) throws Exception {
        var env = System.getenv();
        String token = env.getOrDefault("GHIDRA_MCP_AUTH_TOKEN", "");
        String selectors = env.getOrDefault("GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS", "0");
        var engine = new EngineTools(URI.create(env.getOrDefault("GHIDRA_MCP_URL","http://127.0.0.1:8089")),
                token, "1".equals(selectors) || Boolean.parseBoolean(selectors));
        var mcp = new GhidraMcp(engine);
        if (args.length == 0 || Arrays.equals(args,new String[]{"--transport","stdio"})) {
            try (engine) { mcp.stdio(System.in, System.out); }
        } else if (Arrays.equals(args,new String[]{"--transport","streamable-http"})) {
            var server = mcp.http(new InetSocketAddress(env.getOrDefault("MCP_HOST","127.0.0.1"),
                    Integer.parseInt(env.getOrDefault("MCP_PORT","8081"))), token);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> { server.stop(1); engine.close(); }));
        } else throw new IllegalArgumentException("Use --transport stdio or --transport streamable-http");
    }
}
