package com.xebyte.headless;

import com.google.gson.Gson;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.xebyte.core.SecurityConfig;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;

/** One execution lane per headless JVM. Only the HTTP transport waits for a reply.
 * A dropped connection never cancels a dispatched native operation. */
final class WorkerOperations {
    static final String PATH = "/worker/operations";
    static final String ID = "X-Ghidra-Operation-Id";
    private static final Gson JSON = new Gson();
    private static final int CAPACITY = 32, HISTORY = 4096;
    private static final long RESPONSE_BUDGET = 64L << 20;
    private final long ttlNanos;
    private final int historyLimit;
    private final long payloadLimit;
    private final Semaphore payloadReads = new Semaphore(2);
    private final Semaphore controls = new Semaphore(16);
    // Completion order, independent of pending/running entries.
    private final LinkedHashMap<UUID, Entry> history = new LinkedHashMap<>();
    private final LinkedHashMap<UUID, Long> retired = new LinkedHashMap<>();
    private final ValkeyCache cache;

    /** Container preflight, before the supervisor starts accepting commands. */
    public static void main(String[] args) {
        new WorkerOperations(System.getenv(), Integer.parseInt(args[0]));
    }

    WorkerOperations() { this(Map.of(), 0); }

    WorkerOperations(Map<String,String> env, int port) {
        this(env,port,HISTORY,RESPONSE_BUDGET);
    }

    WorkerOperations(Map<String,String> env, int port, int historyLimit, long payloadLimit) {
        this.historyLimit = historyLimit;
        this.payloadLimit = payloadLimit;
        int seconds;
        try {
            seconds = Integer.parseInt(env.getOrDefault("GHIDRA_MCP_CACHE_TTL_SECONDS","900"));
            if (seconds < 1 || seconds > 604800) throw new NumberFormatException();
        } catch (NumberFormatException invalid) {
            throw new IllegalArgumentException("GHIDRA_MCP_CACHE_TTL_SECONDS must be 1..604800");
        }
        ttlNanos = Duration.ofSeconds(seconds).toNanos();
        cache = env.getOrDefault("GHIDRA_MCP_VALKEY_URL","").isEmpty()
            ? null : new ValkeyCache(env,port);
    }

    private record Receipt(byte[] fingerprint, UUID generation, String state, byte[] status, byte[] data) {
        byte[] serialize() throws IOException {
            var buffer = new ByteArrayOutputStream();
            var out = new DataOutputStream(buffer);
            out.write(fingerprint);
            out.writeUTF(generation.toString());
            out.writeUTF(state);
            out.writeInt(data == null ? -status.length : status.length);
            out.write(status);
            if (data != null) out.write(data);
            return buffer.toByteArray();
        }

        static Receipt decode(byte[] raw) {
            if (raw == null) return null;
            try (var in = new DataInputStream(new ByteArrayInputStream(raw))) {
                byte[] hash = in.readNBytes(32);
                UUID generation = uuid(in.readUTF());
                String state = in.readUTF();
                int marker = in.readInt();
                int length = Math.abs(marker);
                if (length <= 0 || length > 4096 || length > in.available())
                    throw new ValkeyCache.Unavailable();
                return new Receipt(hash,generation,state,in.readNBytes(length),marker < 0 ? null : in.readAllBytes());
            } catch (IOException | IllegalArgumentException invalid) { throw new ValkeyCache.Unavailable(); }
        }

        void replay(HttpExchange ex, boolean result) throws IOException {
            ex.getResponseHeaders().set("X-Ghidra-Generation",generation.toString());
            ex.getResponseHeaders().set("X-Ghidra-Operation-State",state);
            if (result && data == null) send(ex,409,error("result_too_large",false));
            else send(ex,200,result ? data : status);
        }
    }

    private static void unavailable(HttpExchange ex) throws IOException {
        ex.getResponseHeaders().set("X-Ghidra-Operation-State","cache_unavailable");
        send(ex,503,encode(Map.of("error","Valkey unavailable. Restore the connection and check the operation ID.",
            "error_code","cache_unavailable","retryable",false)));
    }
    private final Semaphore readers = new Semaphore(2);
    private final Semaphore clients = new Semaphore(48);
    private final Map<UUID, Entry> entries = new LinkedHashMap<>();
    private final List<Entry> pending = new ArrayList<>();
    private final ThreadLocal<Entry> executing = new ThreadLocal<>();
    private final UUID generation = UUID.randomUUID();
    private long cachedBytes, queuedBytes;
    private boolean closing;
    private Entry running;

    private static final class Entry {
        final UUID id;
        final boolean tracked;
        final byte[] fingerprint;
        final int priority, bytes;
        final long created = System.nanoTime();
        final CompletableFuture<Void> reply = new CompletableFuture<>();
        final CompletableFuture<Void> turn = new CompletableFuture<>();
        String state = "queued";
        long started, finished;
        volatile boolean cacheFailed;
        byte[] response;
        Entry(UUID id, byte[] fingerprint, int priority, int bytes,boolean tracked) {
            this.id = id;
            this.tracked=tracked;
            this.fingerprint = fingerprint;
            this.priority = priority;
            this.bytes = bytes;
        }
    }

    private static byte[] encode(Object value) {
        return JSON.toJson(value).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] error(String code, boolean retryable) {
        return encode(Map.of("error",code,"error_code",code,"retryable",retryable));
    }

    private static void send(HttpExchange ex, int status, byte[] data) throws IOException {
        ex.getResponseHeaders().set("Content-Type","application/json; charset=UTF-8");
        ex.getResponseHeaders().set("Cache-Control","no-store");
        ex.sendResponseHeaders(status,data.length);
        try (OutputStream out=ex.getResponseBody()) { out.write(data); }
    }

    private static UUID uuid(String text) {
        UUID id=UUID.fromString(text);
        if (!id.toString().equalsIgnoreCase(text)) throw new IllegalArgumentException();
        return id;
    }

    private static byte[] fingerprint(HttpExchange ex, byte[] body) {
        try {
            var hash=MessageDigest.getInstance("SHA-256");
            String prefix=ex.getRequestMethod()+"\n"+ex.getRequestURI()+"\n"+
                ex.getRequestHeaders().getFirst("Content-Type")+"\n";
            hash.update(prefix.getBytes(StandardCharsets.UTF_8));
            return hash.digest(body);
        } catch (NoSuchAlgorithmException impossible) { throw new AssertionError(impossible); }
    }

    void handle(HttpExchange ex, HttpHandler handler) throws IOException {
        String requestId=ex.getRequestHeaders().getFirst(ID);
        if (requestId!=null) {
            try { ex.getResponseHeaders().set(ID,uuid(requestId).toString()); }
            catch (IllegalArgumentException invalid) { send(ex,400,error("invalid_operation",false)); return; }
        }
        if (!clients.tryAcquire()) { rejectBusy(ex); return; }
        try {
            Entry candidate;
            try {
                candidate=read(ex);
            } catch (IllegalArgumentException invalid) {
                send(ex,400,error("invalid_operation",false)); return;
            }
            if (candidate == null) return;
            ex.getResponseHeaders().set(ID,candidate.id.toString());
            ex.getResponseHeaders().set("X-Ghidra-Generation",generation.toString());
            if (cache != null && candidate.tracked && replay(ex,candidate.id,candidate,true,false)) return;
            admit(ex,handler,candidate);
        } catch (ValkeyCache.Unavailable failure) {
            unavailable(ex);
        } finally { clients.release(); }
    }

    private boolean replay(HttpExchange ex, UUID id, Entry local, boolean result, boolean control)
            throws IOException {
        // Only two full payloads may be fetched concurrently. Metadata has its own admission limit.
        if (result) {
            try {
                if (!payloadReads.tryAcquire(1,TimeUnit.SECONDS)) {
                    send(ex,503,error("cache_busy",false));
                    return true;
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new ValkeyCache.Unavailable();
            }
        }
        try {
            Receipt saved = Receipt.decode(result ? cache.get(id) : cache.metadata(id));
            if (saved == null) {
                if (local != null && local.cacheFailed) throw new ValkeyCache.Unavailable();
                return false;
            }
            if (local != null && !MessageDigest.isEqual(saved.fingerprint,local.fingerprint)) {
                send(ex,409,error("operation_conflict",false));
                return true;
            }
            if (control && local != null && !generation.equals(saved.generation))
                throw new ValkeyCache.Unavailable();
            ex.getResponseHeaders().set(ID,id.toString());
            saved.replay(ex,result);
            return true;
        } finally { if (result) payloadReads.release(); }
    }

    private static void rejectBusy(HttpExchange ex) throws IOException {
        ex.getResponseHeaders().set("X-Ghidra-Operation-State","queue_full");
        send(ex,429,error("queue_full",true));
    }

    private Entry read(HttpExchange ex) throws IOException {
        String id=ex.getRequestHeaders().getFirst(ID);
        UUID key=id==null ? UUID.randomUUID() : uuid(id);
        String level=ex.getRequestHeaders().getFirst("X-Ghidra-Priority");
        int priority=level==null ? 0 : Integer.parseInt(level);
        if (priority<0 || priority>2) throw new IllegalArgumentException();
        if (!readers.tryAcquire()) { rejectBusy(ex); return null; }
        try {
            int max=(int)SecurityConfig.MAX_REQUEST_BODY_BYTES;
            byte[] body=ex.getRequestBody().readNBytes(max+1);
            if (body.length>max) {
                ex.getResponseHeaders().set("X-Ghidra-Operation-State","request_too_large");
                send(ex,413,error("request_too_large",false));
                return null;
            }
            ex.setStreams(new ByteArrayInputStream(body),null);
            return new Entry(key,fingerprint(ex,body),priority,body.length,id!=null);
        } finally { readers.release(); }
    }

    private void admit(HttpExchange ex, HttpHandler handler, Entry candidate) throws IOException {
        Entry entry;
        String rejected=null;
        synchronized (this) {
            purge();
            entry=entries.get(candidate.id);
            if (entry!=null) {
                if (!MessageDigest.isEqual(entry.fingerprint,candidate.fingerprint)) rejected="operation_conflict";
                else if (cache==null && entry.finished!=0 && entry.response==null) rejected="result_expired";
            } else if (retired.containsKey(candidate.id)) rejected="result_expired";
            else if (closing) rejected="shutting_down";
            else if (pending.size()>=CAPACITY || queuedBytes+candidate.bytes>RESPONSE_BUDGET) rejected="queue_full";
            else {
                entry=candidate;
                entries.put(entry.id,entry);
                pending.add(entry);
                queuedBytes+=entry.bytes;
                schedule();
            }
        }
        if (rejected!=null) {
            boolean retry=rejected.equals("queue_full") || rejected.equals("shutting_down");
            ex.getResponseHeaders().set("X-Ghidra-Operation-State",rejected);
            send(ex,retry?429:409,error(rejected,retry));
            return;
        }
        byte[] original = entry==candidate ? run(ex,handler,entry) : null;
        entry.reply.join();
        if (original != null && !entry.cacheFailed) {
            ex.getResponseHeaders().set("X-Ghidra-Operation-State",entry.state);
            if (entry.tracked && original.length > payloadLimit)
                ex.getResponseHeaders().set("X-Ghidra-Result-Cache","too_large");
            send(ex,200,original);
            return;
        }
        if (cache != null && entry.tracked) {
            if (!replay(ex,entry.id,entry,true,true)) send(ex,409,error("result_expired",false));
            return;
        }
        byte[] response;
        synchronized(this) {
            response=entry.response;
            ex.getResponseHeaders().set("X-Ghidra-Operation-State",entry.state);
        }
        if (response==null) send(ex,409,error("result_expired",false));
        else send(ex,200,response);
    }

    private void schedule() {
        if (running!=null || pending.isEmpty() || closing) return;
        long now=System.nanoTime();
        for (Entry entry : List.copyOf(pending)) {
            if (now-entry.created >= TimeUnit.SECONDS.toNanos(30)) cancel(entry,"queue_timeout");
        }
        if (pending.isEmpty()) return;
        // FIFO for equal ranks. Age waiting work so priority cannot starve it.
        int best=0;
        for (int i=1;i<pending.size();i++) {
            if (rank(pending.get(i),now)>rank(pending.get(best),now)) best=i;
        }
        running=pending.remove(best);
        queuedBytes-=running.bytes;
        running.started=now;
        running.state="running";
        running.turn.complete(null);
    }

    private long rank(Entry e,long now) {
        return e.priority+TimeUnit.NANOSECONDS.toSeconds(now-e.created)/10;
    }

    private byte[] run(HttpExchange ex,HttpHandler handler,Entry e) {
        try {
            e.turn.get(30,TimeUnit.SECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            cancel(e,"cancelled");
        } catch (ExecutionException | TimeoutException timeout) {
            cancel(e,"queue_timeout");
        }
        synchronized (this) { if (running!=e) return null; }
        byte[] original;
        executing.set(e);
        try {
            handler.handle(ex);
        } catch (Exception failure) {
            e.response=null;
        } finally {
            executing.remove();
            synchronized (this) {
                original=e.response;
                running=null;
                if (e.response==null) finish(e,"unknown",error("outcome_unknown",false));
                else finish(e,"completed",e.response);
                schedule();
                notifyAll();
            }
        }
        return original;
    }

    boolean capture(byte[] data) {
        Entry e=executing.get();
        if (e==null) return false;
        e.response=data;
        return true;
    }

    private synchronized void cancel(Entry e,String reason) {
        if (!pending.remove(e)) return;
        queuedBytes-=e.bytes;
        finish(e,reason,error(reason,reason.equals("queue_timeout")));
        e.turn.complete(null);
    }

    private void finish(Entry e,String state,byte[] bytes) {
        e.finished=System.nanoTime();
        e.state=state;
        long deadline = System.currentTimeMillis() + TimeUnit.NANOSECONDS.toMillis(ttlNanos);
        e.response = e.tracked && bytes.length > payloadLimit ? null : bytes;
        if (!e.tracked) {
            entries.remove(e.id);
            e.reply.complete(null);
            return;
        }
        history.put(e.id,e);
        if (cache != null) {
            Receipt receipt = new Receipt(e.fingerprint,generation,state,status(e),e.response);
            e.response = null;
            // Do not block scheduling on Valkey. The original handler retains its own response.
            Thread.startVirtualThread(() -> {
                try {
                    cache.put(e.id,receipt.serialize(),deadline);
                } catch (IOException | RuntimeException failure) {
                    e.cacheFailed = true;
                    System.err.println("Valkey write unconfirmed for " + e.id + ". Check connection and reconnect.");
                } finally { e.reply.complete(null); }
            });
        } else {
            if (e.response != null) cachedBytes += e.response.length;
            e.reply.complete(null);
        }
        purge();
    }

    private void purge() {
        long now = System.nanoTime();
        while (!retired.isEmpty() && now-retired.firstEntry().getValue() >= ttlNanos)
            retired.pollFirstEntry();
        while (!history.isEmpty()) {
            Entry oldest = history.firstEntry().getValue();
            boolean expired = now-oldest.finished >= ttlNanos;
            if (!expired && history.size() <= historyLimit && cachedBytes <= payloadLimit) break;
            if (!oldest.reply.isDone()) break;
            history.pollFirstEntry();
            entries.remove(oldest.id);
            if (oldest.response != null) cachedBytes -= oldest.response.length;
            // Keep only an ID and timestamp until the original deduplication deadline.
            if (!expired) retired.put(oldest.id,oldest.finished);
        }
    }

    void control(HttpExchange ex, Map<String,String> params) throws IOException {
        if (!controls.tryAcquire()) {
            send(ex,503,error("control_busy",false));
            return;
        }
        try { handleControl(ex,params); }
        finally { controls.release(); }
    }

    private void handleControl(HttpExchange ex, Map<String,String> params) throws IOException {
        boolean cancel="POST".equals(ex.getRequestMethod());
        if (!PATH.equals(ex.getRequestURI().getPath()) || (!cancel && !"GET".equals(ex.getRequestMethod()))) {
            send(ex,400,error("invalid_operation",false)); return;
        }
        String id=params.get("id");
        if (id==null && !cancel) { send(ex,200,summary()); return; }
        Entry entry;
        try { synchronized(this) { purge(); entry=id==null?null:entries.get(uuid(id)); } }
        catch (IllegalArgumentException bad) { entry=null; }
        if (cancel && entry!=null) cancel(entry,"cancelled");
        boolean terminal;
        synchronized (this) { terminal = entry==null || entry.finished!=0; }
        if (cache!=null && terminal && id!=null) {
            try {
                UUID key = uuid(id);
                if (entry!=null) entry.reply.join();
                if (replay(ex,key,entry,!cancel && "1".equals(params.get("result")),true)) return;
            } catch (ValkeyCache.Unavailable failure) {
                unavailable(ex);
                return;
            } catch (IllegalArgumentException invalid) { entry=null; }
        }
        if (entry==null) { send(ex,404,error("operation_missing",false)); return; }
        ex.getResponseHeaders().set(ID,entry.id.toString());
        if (!cancel && "1".equals(params.get("result"))) {
            byte[] data;
            synchronized(this) {
                data=entry.finished==0?null:entry.response;
                ex.getResponseHeaders().set("X-Ghidra-Operation-State",entry.state);
            }
            if (data==null) send(ex,409,error("result_unavailable",false));
            else send(ex,200,data);
        } else send(ex,200,status(entry));
    }

    private synchronized byte[] summary() {
        return encode(Map.of("protocol",1,"generation",generation.toString(),"capacity",CAPACITY,
            "cache_backend",cache==null?"memory":"valkey",
            "cache_ttl_seconds",TimeUnit.NANOSECONDS.toSeconds(ttlNanos),
            "queued",pending.stream().map(e->e.id.toString()).toList(),
            "running",running==null?"":running.id.toString()));
    }

    private synchronized byte[] status(Entry e) {
        long end=e.finished==0?System.nanoTime():e.finished;
        return encode(Map.of("operation_id",e.id.toString(),"generation",generation.toString(),
            "state",e.state,"priority",e.priority,"cancellable",pending.contains(e),
            "wait_ms",TimeUnit.NANOSECONDS.toMillis((e.started==0?end:e.started)-e.created),
            "execution_ms",e.started==0?0:TimeUnit.NANOSECONDS.toMillis(end-e.started),
            "result_available",e.finished!=0 && e.response!=null));
    }

    synchronized void closeAdmission() {
        closing=true;
        for (Entry e:List.copyOf(pending)) cancel(e,"shutting_down");
    }
}
