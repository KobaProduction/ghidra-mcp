package com.xebyte.mcp;

import com.google.gson.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;

/** One configured engine. Only routes advertised by that engine may be invoked. */
final class EngineTools implements AutoCloseable {
    private static final int RESPONSE_LIMIT = 32 * 1024 * 1024;
    // Transport contracts validated and composed by the Hand, never public MCP tools.
    private static final Set<String> HAND_ONLY = Set.of(
            "/project_function_snapshot", "/read_function_annotations", "/batch_function_annotations");
    private static final Gson JSON = new Gson();
    private final URI base;
    private final String token;
    private final boolean strict;
    private final HttpClient client;
    private Map<String, Tool> catalog;

    EngineTools(URI base, String token, boolean strict) {
        if (!Set.of("http", "https").contains(base.getScheme()) || base.getHost() == null
                || base.getUserInfo() != null || base.getQuery() != null || base.getFragment() != null)
            throw new IllegalArgumentException("Invalid GHIDRA_MCP_URL");
        if (token.isBlank() && !Set.of("127.0.0.1", "localhost", "[::1]").contains(base.getHost()))
            throw new IllegalArgumentException("A remote engine requires GHIDRA_MCP_AUTH_TOKEN");
        this.base = URI.create(base.toString().replaceAll("/+$", "") + "/");
        this.token = token;
        this.strict = strict;
        client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1).build();
    }

    private record Reply(int status, String text) {
        boolean failed() { return status < 200 || status >= 300; }
    }

    private Reply send(String path, JsonObject body) throws IOException, InterruptedException {
        var request = HttpRequest.newBuilder(base.resolve(path.substring(1)))
                .timeout(Duration.ofMinutes(10)).header("Accept", "application/json");
        if (!token.isBlank()) request.header("Authorization", "Bearer " + token);
        if (body != null) request.header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString()));
        var response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
        try (InputStream stream = response.body()) {
            byte[] data = stream.readNBytes(RESPONSE_LIMIT + 1);
            if (data.length > RESPONSE_LIMIT) throw new IOException("Engine response exceeds limit");
            return new Reply(response.statusCode(), new String(data, StandardCharsets.UTF_8));
        }
    }

    private static boolean flag(JsonObject obj, String name) {
        return obj.has(name) && obj.get(name).getAsBoolean();
    }

    private record Tool(String path, boolean post, JsonObject description, Map<String, JsonObject> params) {}

    private synchronized Map<String, Tool> tools() throws IOException, InterruptedException {
        if (catalog != null) return catalog;
        Reply reply = send("/mcp/schema", null);
        if (reply.failed()) throw new IOException("Schema HTTP " + reply.status());
        Map<String, Tool> next = new LinkedHashMap<>();
        for (JsonElement element : JsonParser.parseString(reply.text()).getAsJsonObject().getAsJsonArray("tools")) {
            JsonObject row = element.getAsJsonObject();
            String path = row.get("path").getAsString();
            if (HAND_ONLY.contains(path)) continue;
            if (!path.matches("/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*"))
                throw new IOException("Invalid engine path");
            String method = row.get("method").getAsString();
            if (!method.equals("POST") && !method.equals("GET")) throw new IOException("Invalid method");
            String raw = row.has("name") ? row.get("name").getAsString() : path.substring(1);
            String stem = raw.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9-]+", "_").replaceAll("^_|_$", "");
            if (stem.isEmpty()) throw new IOException("Missing tool name");
            String name = stem.substring(0, Math.min(64, stem.length()));
            for (int i = 2; next.containsKey(name); i++) {
                String suffix = "_" + i;
                name = stem.substring(0, Math.min(64 - suffix.length(), stem.length())) + suffix;
            }
            var properties = new JsonObject();
            var required = new JsonArray();
            Map<String, JsonObject> params = new LinkedHashMap<>();
            for (var entry : row.getAsJsonArray("params")) {
                var p = entry.getAsJsonObject();
                String key = p.get("name").getAsString();
                if (params.put(key, p) != null) throw new IOException("Duplicate engine parameter");
                var spec = new JsonObject();
                String type = p.get("type").getAsString();
                if (!type.equals("any")) spec.addProperty("type", switch (type) {
                    case "integer", "number", "boolean", "object", "array" -> type;
                    default -> "string";
                });
                if (type.equals("array")) spec.add("items", new JsonObject());
                if (p.has("description")) spec.add("description", p.get("description"));
                properties.add(key, spec);
                if (flag(p, "required") || strict && selector(key)) required.add(key);
            }
            JsonObject schema = JSON.toJsonTree(Map.of("type", "object", "properties", properties,
                    "required", required, "additionalProperties", false)).getAsJsonObject();
            var desc = new JsonObject();
            desc.addProperty("name", name);
            if (row.has("description")) desc.add("description", row.get("description"));
            desc.add("inputSchema", schema);
            next.put(name, new Tool(path, method.equals("POST"), desc, params));
        }
        if (next.isEmpty()) throw new IOException("Empty engine schema");
        return catalog = next;
    }

    private static boolean selector(String key) {
        return key.equals("program") || key.endsWith("_program") || key.startsWith("program_");
    }

    JsonArray list() throws IOException, InterruptedException {
        var result = new JsonArray();
        tools().values().forEach(tool -> result.add(tool.description()));
        return result;
    }

    private static String encode(String text) {
        return URLEncoder.encode(text, StandardCharsets.UTF_8);
    }

    JsonObject call(String name, JsonObject args) throws IOException, InterruptedException {
        Tool tool = tools().get(name);
        if (tool == null) throw new IllegalArgumentException("Unknown tool");
        if (!tool.params().keySet().containsAll(args.keySet()))
            throw new IllegalArgumentException("Unexpected argument");
        var query = new StringJoiner("&");
        var body = new JsonObject();
        for (var entry : tool.params().entrySet()) {
            String key = entry.getKey();
            var param = entry.getValue();
            JsonElement value = args.get(key);
            boolean selected = strict && selector(key);
            if (value == null || value.isJsonNull() || value.isJsonPrimitive()
                    && value.getAsString().isEmpty() && !flag(param, "allow_empty")) {
                if (flag(param, "required") || selected) throw new IllegalArgumentException("Missing " + key);
                continue;
            }
            if (selected && (!value.isJsonPrimitive() || value.getAsString().isBlank()))
                throw new IllegalArgumentException("Empty selector");
            if (!tool.post() || "query".equals(param.get("source").getAsString())) {
                String text = value.isJsonPrimitive() ? value.getAsString() : value.toString();
                query.add(encode(key) + "=" + encode(text));
            } else body.add(key, value);
        }
        Reply reply = send(tool.path() + (query.length() == 0 ? "" : "?" + query), tool.post() ? body : null);
        boolean error = reply.failed();
        try {
            var json = JsonParser.parseString(reply.text());
            if (json.isJsonObject()) {
                JsonObject obj = json.getAsJsonObject();
                error |= obj.has("error") && !obj.get("error").isJsonNull()
                        || new JsonPrimitive(false).equals(obj.get("success"));
            }
        } catch (JsonParseException ignored) { /* Native text response */ }
        return result(reply.text(), error);
    }

    static JsonObject result(String text, boolean error) {
        return JSON.toJsonTree(Map.of("content", List.of(Map.of("type", "text", "text", text)),
                "isError", error)).getAsJsonObject();
    }

    public void close() { client.close(); }
}
