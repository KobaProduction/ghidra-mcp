package com.xebyte.headless;

import com.xebyte.core.Response;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.sun.net.httpserver.*;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.logs.*;
import io.opentelemetry.api.metrics.*;
import io.opentelemetry.api.trace.*;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.Context;
import io.opentelemetry.context.propagation.TextMapGetter;
import io.opentelemetry.exporter.otlp.http.logs.OtlpHttpLogRecordExporter;
import io.opentelemetry.exporter.otlp.http.metrics.OtlpHttpMetricExporter;
import io.opentelemetry.exporter.otlp.http.trace.OtlpHttpSpanExporter;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.logs.SdkLoggerProvider;
import io.opentelemetry.sdk.logs.export.BatchLogRecordProcessor;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.export.PeriodicMetricReader;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.BatchSpanProcessor;
import java.io.*;
import java.net.URI;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;

/** One headless worker, one bounded OTLP pipeline. No capture of user data or query strings. */
final class NativeTelemetry implements AutoCloseable {
    private static final String SCOPE = "ghidra-mcp";
    private static final Duration TIMEOUT = Duration.ofSeconds(3);
    private final OpenTelemetrySdk sdk;
    private final Tracer tracer;
    private final Logger logger;
    private final LongCounter calls;
    private final DoubleHistogram duration;
    private final DoubleHistogram queue;
    private final ThreadLocal<Call> current = new ThreadLocal<>();

    private static String label(Map<String,String> env, String key, String fallback) {
        String value = env.get(key);
        return value != null && value.matches("[a-zA-Z0-9._-]{1,128}") ? value : fallback;
    }

    static NativeTelemetry start(Map<String,String> env, int port) {
        String endpoint = env.getOrDefault("OTEL_ENDPOINT", "").strip();
        if (endpoint.isEmpty()) return null;
        try {
            return new NativeTelemetry(env, baseUrl(endpoint), port);
        } catch (RuntimeException | LinkageError failure) {
            System.err.println("Ghidra MCP telemetry initialization failed (" +
                failure.getClass().getSimpleName() + ")");
            return null;
        }
    }

    static String baseUrl(String endpoint) {
        URI uri = URI.create(endpoint);
        if (!Set.of("http","https").contains(uri.getScheme()) || uri.getHost() == null ||
                uri.getRawUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null)
            throw new IllegalArgumentException("Invalid collector");
        return endpoint.replaceFirst("/+$", "").replaceFirst("/v1/(logs|traces|metrics)$", "");
    }

    private NativeTelemetry(Map<String,String> env, String url, int port) {
        var spans = OtlpHttpSpanExporter.builder().setEndpoint(url + "/v1/traces").setTimeout(TIMEOUT);
        var logs = OtlpHttpLogRecordExporter.builder().setEndpoint(url + "/v1/logs").setTimeout(TIMEOUT);
        var metrics = OtlpHttpMetricExporter.builder().setEndpoint(url + "/v1/metrics").setTimeout(TIMEOUT);
        String token = env.getOrDefault("OTEL_BEARER_TOKEN", "").strip();
        if (!token.isEmpty()) {
            spans.addHeader("Authorization", "Bearer " + token);
            logs.addHeader("Authorization", "Bearer " + token);
            metrics.addHeader("Authorization", "Bearer " + token);
        }
        String environment = label(env,"DEPLOYMENT_ENVIRONMENT","local");
        Resource resource = Resource.create(Attributes.builder()
            .put("service.name", label(env,"OTEL_SERVICE_NAME","briareus-ghidra-mcp"))
            .put("service.namespace", label(env,"OTEL_NAMESPACE","briareus"))
            .put("service.instance.id", UUID.randomUUID().toString())
            .put("deployment.environment.name", environment)
            .put("deployment.environment", environment)
            .put("server.port", port).build());
        sdk = OpenTelemetrySdk.builder()
            .setTracerProvider(SdkTracerProvider.builder().setResource(resource)
                .addSpanProcessor(BatchSpanProcessor.builder(spans.build())
                    .setMaxQueueSize(64).setMaxExportBatchSize(16).build()).build())
            .setLoggerProvider(SdkLoggerProvider.builder().setResource(resource)
                .addLogRecordProcessor(BatchLogRecordProcessor.builder(logs.build())
                    .setMaxQueueSize(32).setMaxExportBatchSize(16).build()).build())
            .setMeterProvider(SdkMeterProvider.builder().setResource(resource)
                .registerMetricReader(PeriodicMetricReader.builder(metrics.build())
                    .setInterval(Duration.ofSeconds(30)).build()).build()).build();
        tracer = sdk.getTracer(SCOPE);
        logger = sdk.getLogsBridge().get(SCOPE);
        Meter meter = sdk.getMeter(SCOPE);
        calls = meter.counterBuilder("ghidra.native.calls").build();
        duration = meter.histogramBuilder("ghidra.native.duration").setUnit("ms").build();
        queue = meter.histogramBuilder("ghidra.native.queue.wait").setUnit("ms").build();
    }

    private static final TextMapGetter<Headers> PARENT = new TextMapGetter<>() {
        public Iterable<String> keys(Headers carrier) { return List.of("traceparent"); }
        public String get(Headers carrier, String key) {
            return "traceparent".equals(key) ? carrier.getFirst(key) : null;
        }
    };

    private static final class Call {
        final long start = System.nanoTime();
        long dispatched;
        String reason;
    }

    void observe(String route, HttpExchange exchange, WorkerOperations ops, HttpHandler handler)
            throws IOException {
        var parent = W3CTraceContextPropagator.getInstance().extract(
            Context.root(), exchange.getRequestHeaders(), PARENT);
        Span span = tracer.spanBuilder("ghidra" + route).setParent(parent)
            .setSpanKind(SpanKind.SERVER).startSpan();
        Call call = new Call();
        current.set(call);
        try {
            ops.handle(exchange, ex -> {
                call.dispatched = System.nanoTime();
                handler.handle(ex);
            });
        } catch (IOException | RuntimeException failure) {
            call.reason = "transport";
            throw failure;
        } finally {
            current.remove();
            String state = exchange.getResponseHeaders().getFirst("X-Ghidra-Operation-State");
            if (state != null && !state.equals("completed")) call.reason = stateReason(state);
            if (call.reason == null && exchange.getResponseCode() >= 400) call.reason = "transport";
            finish(route, span, call);
        }
    }

    void response(String body) {
        Call call = current.get();
        if (call != null) call.reason = resultReason(body);
    }

    private static String stateReason(String state) {
        return switch (state) {
            case "queue_timeout", "queue_full", "shutting_down", "cancelled",
                 "request_too_large", "cache_unavailable", "operation_conflict", "result_expired" -> state;
            default -> "outcome_unknown";
        };
    }

    // Inspect only top-level status fields. Never export provider text or nested program data.
    static String resultReason(String body) {
        if (body == null || !body.startsWith("{")) return null;
        if (!body.contains("\"error\"") && !body.contains("\"success\"") &&
                !body.contains("\"save_error\"")) return null;
        try (JsonReader reader = new JsonReader(new StringReader(body))) {
            reader.beginObject();
            String failure = null;
            while (reader.hasNext()) {
                String key = reader.nextName();
                if (key.equals("success") && reader.peek() == JsonToken.BOOLEAN) {
                    if (!reader.nextBoolean()) failure = "native_failure";
                } else if (key.equals("error") && reader.peek() == JsonToken.STRING) {
                    return category(reader.nextString());
                } else if (key.equals("save_error") && reader.peek() == JsonToken.STRING) {
                    return "save_failed";
                } else reader.skipValue();
            }
            return failure;
        } catch (IOException | RuntimeException invalid) {
            return "invalid_response";
        }
    }

    private static String category(String reason) {
        if (reason.startsWith("No function found") || reason.startsWith("No function at ") ||
                reason.startsWith("No function contains address:") ||
                reason.equals("Function not found") || reason.startsWith("Function not found:"))
            return "function_not_found";
        if (reason.startsWith("Program not found in project:") ||
                reason.startsWith("Program not found in open programs or project:"))
            return "program_not_found";
        if (reason.startsWith("Program not found:") || reason.startsWith("No program loaded") ||
                reason.startsWith("No program currently loaded") || reason.startsWith("No program is open") ||
                reason.startsWith("No program is currently open") || reason.startsWith("No program available.") ||
                reason.startsWith("No current program open;") || reason.startsWith("No programs are currently open"))
            return "program_not_open";
        if (reason.startsWith("Ambiguous program name.")) return "invalid_parameter";
        if (reason.startsWith("No project open.") || reason.startsWith("Project is not open") ||
                reason.startsWith("No project currently open") || reason.startsWith("No project is currently open"))
            return "project_not_open";
        if (reason.startsWith("Semantic relation changed")) return "annotation_conflict";
        String closePrefix = "Failed to close program: ";
        if (reason.startsWith(closePrefix)) reason = reason.substring(closePrefix.length());
        if (reason.startsWith("File is read-only")) return "read_only";
        if (reason.startsWith("Project is locked")) return "project_locked";
        if (reason.startsWith("Native save did not succeed") ||
                reason.startsWith("Program is not attached to a writable project") ||
                reason.startsWith("Program still modified after save") ||
                reason.startsWith("Cannot save detached program before close") ||
                reason.startsWith("Project remains open: program save failed")) return "save_failed";
        return "native_failure";
    }

    private void finish(String route, Span span, Call call) {
        try {
            String reason = call.reason;
            boolean rejected = reason != null && switch (reason) {
                case "function_not_found", "program_not_open", "program_not_found",
                     "project_not_open", "annotation_conflict", "invalid_parameter",
                     "request_too_large", "operation_conflict", "cancelled" -> true;
                default -> false;
            };
            var labels = Attributes.builder().put("mcp.scope", SCOPE).put("http.route", route)
                .put("mcp.outcome", reason == null ? "success" : rejected ? "caller_rejected" : "error");
            if (reason != null) labels.put("mcp.failure.category", reason);
            var attrs = labels.build();
            span.setAllAttributes(attrs);
            calls.add(1, attrs);
            duration.record((System.nanoTime() - call.start) / 1e6, attrs);
            if (call.dispatched != 0) queue.record((call.dispatched - call.start) / 1e6, attrs);
            if (reason != null) {
                if (!rejected) span.setStatus(StatusCode.ERROR, reason);
                logger.logRecordBuilder().setContext(Context.root().with(span))
                    .setSeverity(rejected ? Severity.WARN : Severity.ERROR)
                    .setSeverityText(rejected ? "WARN" : "ERROR").setAllAttributes(attrs)
                    .setBody("Ghidra native operation failed").emit();
            }
        } finally {
            span.end();
        }
    }

    Response shutdownSave(java.util.function.Supplier<Response> operation) {
        var call = new Call();
        var span = tracer.spanBuilder("ghidra.shutdown.save").startSpan();
        call.reason = "shutdown_save_failed";
        try {
            Response result = operation.get();
            if (HeadlessProgramProvider.allProgramsSaved(result)) call.reason = null;
            if (result instanceof Response.Ok ok && ok.data() instanceof Map<?, ?> data) {
                for (String key : List.of("saved_count", "unchanged_count", "open_program_count")) {
                    if (data.get(key) instanceof Number count)
                        span.setAttribute("ghidra." + key, count.longValue());
                }
                if (data.get("errors") instanceof List<?> errors) {
                    span.setAttribute("ghidra.failed_count", (long)errors.size());
                    long protectedFiles = errors.stream().filter(item -> item instanceof Map<?, ?> error
                            && "dirty_read_only".equals(error.get("error_code"))).count();
                    span.setAttribute("ghidra.dirty_read_only_count", protectedFiles);
                    if (protectedFiles > 0) call.reason = "read_only";
                }
            }
            return result;
        } finally {
            finish("/shutdown/save", span, call);
        }
    }

    @Override public void close() {
        var flush = io.opentelemetry.sdk.common.CompletableResultCode.ofAll(List.of(
            sdk.getSdkTracerProvider().forceFlush(), sdk.getSdkLoggerProvider().forceFlush(),
            sdk.getSdkMeterProvider().forceFlush()));
        flush.join(4, TimeUnit.SECONDS);
        if (!flush.isSuccess()) System.err.println("Ghidra MCP telemetry flush incomplete");
        sdk.shutdown().join(4, TimeUnit.SECONDS);
    }
}
