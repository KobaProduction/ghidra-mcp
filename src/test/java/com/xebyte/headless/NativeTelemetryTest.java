package com.xebyte.headless;

import com.sun.net.httpserver.HttpServer;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class NativeTelemetryTest {
    @Test public void disabledAndRedactedByDefault() {
        assertNull(NativeTelemetry.start(Map.of(), 8089));
        assertNull(NativeTelemetry.start(Map.of("OTEL_ENDPOINT","http://user:pass@localhost"), 8089));
        assertNull(NativeTelemetry.resultReason("{\"data\":{\"error\":\"ignored\"}}"));
        assertEquals("read_only", NativeTelemetry.resultReason(
            "{\"error\":\"Failed to close program: File is read-only.\"}"));
        assertEquals("save_failed", NativeTelemetry.resultReason(
            "{\"error\":\"Failed to close program: Program still modified after save\"}"));
        assertEquals("function_not_found", NativeTelemetry.resultReason("{\"error\":\"No function found for 1234\"}"));
        assertEquals("native_failure", NativeTelemetry.resultReason("{\"success\":false}"));
        assertEquals("save_failed", NativeTelemetry.resultReason("{\"save_error\":\"private\"}"));
    }

    @Test public void missingProjectFileIsDistinctFromMissingOpenHandle() {
        for (String message : List.of("No program currently loaded.", "No program is open",
                "No program loaded", "Program not found: /fixture")) {
            assertEquals("program_not_open", NativeTelemetry.resultReason("{\"error\":\"" + message + "\"}"));
        }
        String missing = HeadlessProgramProvider.ProgramLoadResult.notFound("/fixture", List.of(), null).error;
        assertEquals("program_not_found", NativeTelemetry.resultReason("{\"success\":false,\"error\":\"" + missing + "\"}"));
        for (String message : List.of("No function at exact address", "Function not found: main",
                "No function contains address: 12", "No function found at address 12")) {
            assertEquals("function_not_found", NativeTelemetry.resultReason("{\"error\":\"" + message + "\"}"));
        }
        assertEquals("native_failure", NativeTelemetry.resultReason("{\"error\":\"Database cannot be opened\"}"));
    }

    @Test public void nativeFailureWithHttp200ExportsCorrelatedSignalsWithoutArguments() throws Exception {
        var signals = new ConcurrentHashMap<String,String>();
        var collector = HttpServer.create(new InetSocketAddress("127.0.0.1",0), 0);
        collector.createContext("/v1/", ex -> {
            if (!"Bearer fixture".equals(ex.getRequestHeaders().getFirst("Authorization"))) {
                signals.put("missing_authorization", "invalid");
            } else {
                signals.merge(ex.getRequestURI().getPath(),
                    new String(ex.getRequestBody().readAllBytes(), StandardCharsets.ISO_8859_1), String::concat);
            }
            ex.getResponseHeaders().set("Content-Type","application/x-protobuf");
            ex.sendResponseHeaders(200,-1);
            ex.close();
        });
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        collector.start();
        try {
            var env = Map.of("OTEL_ENDPOINT","http://127.0.0.1:" + collector.getAddress().getPort() + "/v1/logs",
                "OTEL_BEARER_TOKEN","fixture");
            try (var telemetry = NativeTelemetry.start(env,8089)) {
                assertNotNull(telemetry);
                var ops = new WorkerOperations();
                var recorded = new CountDownLatch(1);
                server.createContext("/test", ex -> {
                    telemetry.observe("/test",ex,ops, req -> {
                        String result = "{\"error\":\"File is read-only private_marker\"}";
                        telemetry.response(result);
                        ops.capture(result.getBytes(StandardCharsets.UTF_8));
                    });
                    recorded.countDown();
                });
                server.start();
                var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" +
                    server.getAddress().getPort() + "/test?program=private_marker"))
                    .timeout(Duration.ofSeconds(5))
                    .header("traceparent","00-6162636465666768696a6b6c6d6e6f70-3132333435363738-01").build();
                var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
                assertEquals(200, response.statusCode());
                assertTrue(response.body().contains("private_marker"));
                assertTrue("worker finished recording", recorded.await(10, TimeUnit.SECONDS));
                var partial = com.xebyte.core.Response.ok(Map.of("success", false, "saved_count", 1,
                    "unchanged_count", 2, "errors", List.of(Map.of(
                        "error_code", "dirty_read_only", "program", "private_marker"))));
                assertSame(partial, telemetry.shutdownSave(() -> partial));
            }
            assertEquals(Set.of("/v1/logs","/v1/traces","/v1/metrics"),signals.keySet());
            for (var entry : signals.entrySet()) {
                assertTrue(entry.getKey(),entry.getValue().contains("briareus-ghidra-mcp"));
                assertTrue(entry.getKey(),entry.getValue().contains("read_only"));
                assertFalse(entry.getValue().contains("private_marker"));
                assertFalse(entry.getValue().contains("Bearer fixture"));
            }
            assertTrue(signals.get("/v1/traces").contains("ghidra.dirty_read_only_count"));
            assertTrue(signals.get("/v1/traces").contains("ghidra.unchanged_count"));
            assertTrue(signals.get("/v1/traces").contains("abcdefghijklmnop"));
            assertTrue(signals.get("/v1/traces").contains("12345678"));
            assertTrue(signals.get("/v1/logs").contains("abcdefghijklmnop"));
            assertTrue(signals.get("/v1/metrics").contains("ghidra.native.queue.wait"));
        } finally {
            server.stop(0);
            collector.stop(0);
        }
    }
}
