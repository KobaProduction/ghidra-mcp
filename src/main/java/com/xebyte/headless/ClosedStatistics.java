package com.xebyte.headless;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.xebyte.core.ProjectFunctionSnapshot;
import com.xebyte.core.Response;
import ghidra.framework.model.Project;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Semaphore;

/** Internal authenticated reads only. Never dispatch general tools on these threads. */
final class ClosedStatistics implements HttpHandler {
    static final String PATH = "/worker/statistics";
    private static final int LIMIT = 4 << 20;
    private final HeadlessProgramProvider provider;
    private final ProjectFunctionSnapshot pages = new ProjectFunctionSnapshot();
    private final Semaphore readers = new Semaphore(2);

    ClosedStatistics(HeadlessProgramProvider provider) {
        this.provider = provider;
    }

    private Response read(Project project, JsonObject request) {
        if (project == null || !project.getProjectLocator().getMarkerFile().getAbsolutePath()
                .equals(request.get("project_path").getAsString()))
            return Response.err("Session changed");
        return pages.closed(project, request);
    }

    @Override public void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            if (!"POST".equals(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(405, -1);
                return;
            }
            if (!readers.tryAcquire()) {
                exchange.sendResponseHeaders(429, -1);
                return;
            }
            try {
                byte[] raw = exchange.getRequestBody().readNBytes(LIMIT + 1);
                if (raw.length > LIMIT) {
                    exchange.sendResponseHeaders(413, -1);
                    return;
                }
                Response result;
                try {
                    var request = JsonParser.parseString(new String(raw, StandardCharsets.UTF_8)).getAsJsonObject();
                    result = provider.duringSnapshot(project -> read(project, request));
                } catch (RuntimeException invalid) {
                    result = Response.err("Invalid or expired snapshot");
                }
                byte[] body = result.toJson().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(result instanceof Response.Ok ? 200 : 409, body.length);
                exchange.getResponseBody().write(body);
            } finally {
                readers.release();
            }
        }
    }
}
