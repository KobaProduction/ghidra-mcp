package com.xebyte.headless;

import static org.junit.Assert.*;
import com.sun.net.httpserver.*;
import com.google.gson.JsonParser;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import org.junit.*;

public class WorkerOperationsTest {
    private volatile WorkerOperations queue=new WorkerOperations();
    private final CountDownLatch started=new CountDownLatch(1), release=new CountDownLatch(1);
    private final List<String> dispatch=new CopyOnWriteArrayList<>();
    private final ExecutorService threads=Executors.newVirtualThreadPerTaskExecutor();
    private final HttpClient client=HttpClient.newHttpClient();
    private HttpServer server;
    private String base;

    @Before public void start() throws Exception {
        server=HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
        server.setExecutor(threads);
        server.createContext("/run",ex->queue.handle(ex,call->{
            String body=new String(call.getRequestBody().readAllBytes(),StandardCharsets.UTF_8);
            dispatch.add(body);
            if ("block".equals(body)) {
                started.countDown();
                try { release.await(8,TimeUnit.SECONDS); }
                catch (InterruptedException e) { throw new java.io.IOException(e); }
            }
            queue.capture(("{\"value\":\""+body+"\"}").getBytes(StandardCharsets.UTF_8));
        }));
        server.createContext(WorkerOperations.PATH,ex->{
            var args=new HashMap<String,String>();
            String query=ex.getRequestURI().getQuery();
            if (query!=null) for (String part:query.split("&")) {
                String[] pair=part.split("=");
                args.put(pair[0],pair[1]);
            }
            queue.control(ex,args);
        });
        server.start();
        base="http://127.0.0.1:"+server.getAddress().getPort();
    }

    @After public void stop() {
        release.countDown();
        queue.closeAdmission();
        server.stop(0);
        threads.shutdownNow();
        client.close();
    }

    private CompletableFuture<HttpResponse<String>> submit(UUID id,String value,int priority) {
        return client.sendAsync(HttpRequest.newBuilder(URI.create(base+"/run"))
            .header(WorkerOperations.ID,id.toString()).header("X-Ghidra-Priority",""+priority)
            .POST(HttpRequest.BodyPublishers.ofString(value)).build(),HttpResponse.BodyHandlers.ofString());
    }

    private String status(UUID id,boolean cancel,String suffix) throws Exception {
        var request=HttpRequest.newBuilder(URI.create(base+WorkerOperations.PATH+"?id="+id+suffix));
        if (cancel) request.POST(HttpRequest.BodyPublishers.noBody());
        return client.send(request.build(),HttpResponse.BodyHandlers.ofString()).body();
    }

    private void queued(UUID id) throws Exception {
        long deadline=System.nanoTime()+TimeUnit.SECONDS.toNanos(3);
        while (System.nanoTime()<deadline) {
            var json=JsonParser.parseString(status(id,false,"")).getAsJsonObject();
            if (json.has("state") && json.get("state").getAsString().equals("queued")) return;
            Thread.sleep(10);
        }
        fail("No queued receipt");
    }

    @Test(timeout=15000) public void orderingCancellationAndDeduplication() throws Exception {
        var first=UUID.randomUUID();
        var active=submit(first,"block",0);
        assertTrue(started.await(3,TimeUnit.SECONDS));
        assertTrue(status(first,true,"").contains("running"));
        var low=UUID.randomUUID();
        var normal=submit(low,"later",0);
        queued(low);
        var duplicate=submit(low,"later",0);
        assertEquals(409,submit(low,"changed",0).get().statusCode());
        var removed=UUID.randomUUID();
        var cancelled=submit(removed,"cancel",1);
        queued(removed);
        assertTrue(status(removed,true,"").contains("cancelled"));
        assertTrue(cancelled.get().body().contains("cancelled"));
        var high=UUID.randomUUID();
        var earlier=submit(high,"earlier",2);
        queued(high);
        release.countDown();
        CompletableFuture.allOf(active,normal,duplicate,earlier).get();
        assertEquals(normal.get().body(),duplicate.get().body());
        assertEquals(normal.get().body(),status(low,false,"&result=1"));
        assertEquals(List.of("block","earlier","later"),dispatch);
    }

    @Test(timeout=10000) public void lostClientDoesNotReplay() throws Exception {
        var id=UUID.randomUUID();
        var call=submit(id,"block",0);
        assertTrue(started.await(3,TimeUnit.SECONDS));
        call.cancel(true);
        release.countDown();
        var result=submit(id,"block",0).get();
        assertEquals(200,result.statusCode());
        assertEquals(result.body(),status(id,false,"&result=1"));
        assertEquals(List.of("block"),dispatch);
    }

    @Test public void invalidConfigurationStopsStartup() {
        for (String value : List.of("0","-1","bad","604801"))
            assertThrows(IllegalArgumentException.class, () ->
                new WorkerOperations(Map.of("GHIDRA_MCP_CACHE_TTL_SECONDS",value),8089));
        var error = assertThrows(IllegalArgumentException.class, () ->
            new WorkerOperations(Map.of("GHIDRA_MCP_VALKEY_URL","http://secret@localhost"),8089));
        assertFalse(error.toString().contains("secret"));
        assertThrows(ValkeyCache.Unavailable.class, () ->
            new WorkerOperations(Map.of("GHIDRA_MCP_VALKEY_URL","redis://127.0.0.1:1"),8089));
    }

    @Test public void memoryExpiry() throws Exception {
        queue = new WorkerOperations(Map.of("GHIDRA_MCP_CACHE_TTL_SECONDS","1"),8089);
        UUID id = UUID.randomUUID();
        assertEquals(200,submit(id,"local",0).get().statusCode());
        assertTrue(status(id,false,"&result=1").contains("local"));
        Thread.sleep(1100);
        assertTrue(status(id,false,"").contains("operation_missing"));
    }

    @Test public void valkeySurvivesRestartWithFixedExpiry() throws Exception {
        String url = System.getenv("TEST_VALKEY_URL");
        Assume.assumeNotNull(url);
        var env = new HashMap<String,String>();
        env.put("GHIDRA_MCP_VALKEY_URL",url);
        env.put("GHIDRA_MCP_VALKEY_NAMESPACE","test:"+UUID.randomUUID());
        env.put("GHIDRA_MCP_CACHE_TTL_SECONDS","2");
        env.put("GHIDRA_MCP_VALKEY_PASSWORD","invalid-"+UUID.randomUUID());
        assertThrows(ValkeyCache.Unavailable.class, () -> new WorkerOperations(env,8089));
        env.put("GHIDRA_MCP_VALKEY_PASSWORD",Objects.toString(System.getenv("TEST_VALKEY_PASSWORD"),""));
        queue = new WorkerOperations(env,8089);
        UUID id = UUID.randomUUID();
        var original = submit(id,"saved",0).get();
        assertEquals(200,original.statusCode());
        String before = status(id,false,"");
        assertTrue(before.contains("completed"));
        queue = new WorkerOperations(env,8090);
        assertTrue(status(id,false,"").contains("operation_missing"));
        queue = new WorkerOperations(env,8089);
        assertEquals(before,status(id,false,""));
        assertEquals(409,submit(id,"different",0).get().statusCode());
        Thread.sleep(1100);
        assertEquals(original.body(),submit(id,"saved",0).get().body());
        assertEquals(original.body(),status(id,false,"&result=1"));
        assertEquals(List.of("saved"),dispatch);
        Thread.sleep(1100);
        assertTrue(status(id,false,"").contains("operation_missing"));
    }

    @Test public void fullHistoryStillAdmitsWorkAndGuardsEvictedIds() throws Exception {
        queue = new WorkerOperations(Map.of(),8089,2,1024);
        UUID first = UUID.randomUUID();
        assertEquals(200,submit(first,"one",0).get().statusCode());
        assertEquals(200,submit(UUID.randomUUID(),"two",0).get().statusCode());
        assertEquals(200,submit(UUID.randomUUID(),"save",2).get().statusCode());
        assertEquals(409,submit(first,"one",0).get().statusCode());
        assertEquals(List.of("one","two","save"),dispatch);
    }

    private void checkOversize(Map<String,String> env) throws Exception {
        queue = new WorkerOperations(env,8089,2,8);
        UUID id = UUID.randomUUID();
        var reply = submit(id,"large",0).get();
        assertEquals(200,reply.statusCode());
        assertEquals("{\"value\":\"large\"}",reply.body());
        assertEquals("too_large",reply.headers().firstValue("X-Ghidra-Result-Cache").orElseThrow());
        assertFalse(JsonParser.parseString(status(id,false,"")).getAsJsonObject().get("result_available").getAsBoolean());
        assertEquals(409,submit(id,"large",0).get().statusCode());
        assertEquals(List.of("large"),dispatch);
    }

    @Test public void oversizedMemoryReplyIsDeliveredOnce() throws Exception {
        checkOversize(Map.of());
    }

    @Test public void delayedValkeyWriteCannotExtendAnExpiredDeadline() {
        String url = System.getenv("TEST_VALKEY_URL");
        Assume.assumeNotNull(url);
        var cache = new ValkeyCache(Map.of("GHIDRA_MCP_VALKEY_URL",url,"GHIDRA_MCP_VALKEY_NAMESPACE","test:"+UUID.randomUUID(),
            "GHIDRA_MCP_VALKEY_PASSWORD",Objects.toString(System.getenv("TEST_VALKEY_PASSWORD"),"")),8089);
        UUID id = UUID.randomUUID();
        cache.put(id,new byte[]{1,2},System.currentTimeMillis()-10000);
        assertNull(cache.get(id));
        assertNull(cache.metadata(id));
    }

    @Test public void oversizedValkeyReplyIsDeliveredOnce() throws Exception {
        String url = System.getenv("TEST_VALKEY_URL");
        Assume.assumeNotNull(url);
        checkOversize(Map.of("GHIDRA_MCP_VALKEY_URL",url,"GHIDRA_MCP_VALKEY_NAMESPACE","test:"+UUID.randomUUID(),
            "GHIDRA_MCP_VALKEY_PASSWORD",Objects.toString(System.getenv("TEST_VALKEY_PASSWORD"),"")));
    }

    private static String[] readCommand(Socket socket) throws Exception {
        socket.setSoTimeout(2000);
        var input = new java.io.BufferedReader(new java.io.InputStreamReader(socket.getInputStream(),StandardCharsets.ISO_8859_1));
        String[] parts = new String[Integer.parseInt(input.readLine().substring(1))];
        for (int i=0;i<parts.length;i++) {
            int length = Integer.parseInt(input.readLine().substring(1));
            StringBuilder value = new StringBuilder();
            for (int j=0;j<length;j++) value.append((char)input.read());
            assertEquals("",input.readLine());
            parts[i] = value.toString();
        }
        return parts;
    }

    private static void respond(Socket socket, String value) throws Exception {
        socket.getOutputStream().write((value+"\r\n").getBytes(StandardCharsets.ISO_8859_1));
    }

    private static void probe(ServerSocket peer) throws Exception {
        for (String op : List.of("SET","GET","GETRANGE")) {
            try (var socket = peer.accept()) {
                assertEquals(op,readCommand(socket)[0]);
                respond(socket,op.equals("SET") ? "+OK" : "$5\r\nprobe");
            }
        }
    }

    @Test public void failedReceiptWriteDoesNotReturnMemoryResultOrRepeatWork() throws Exception {
        try (var peer = new ServerSocket(0,8,InetAddress.getByName("127.0.0.1"))) {
            var replies = threads.submit(() -> {
                probe(peer);
                for (String response : List.of("$-1","-ERR offline","$-1","$-1","$-1")) {
                    try (var socket = peer.accept()) {
                        readCommand(socket);
                        respond(socket,response);
                    }
                }
                return true;
            });
            queue = new WorkerOperations(Map.of("GHIDRA_MCP_VALKEY_URL","redis://127.0.0.1:"+peer.getLocalPort()),8089);
            UUID id = UUID.randomUUID();
            for (int i=0;i<2;i++) {
                var response = submit(id,"once",0).get(5,TimeUnit.SECONDS);
                assertEquals(503,response.statusCode());
                assertTrue(response.body().contains("cache_unavailable"));
            }
            assertTrue(replies.get(3,TimeUnit.SECONDS));
        }
        assertEquals(503,submit(UUID.randomUUID(),"offline",0).get().statusCode());
        assertEquals(List.of("once"),dispatch);
    }

    @Test public void lostWriteAckAllowsBoundedStatusAndResultRecovery() throws Exception {
        try (var peer = new ServerSocket(0,8,InetAddress.getByName("127.0.0.1"))) {
            var replies = threads.submit(() -> {
                probe(peer);
                try (var socket = peer.accept()) {
                    assertEquals("GET",readCommand(socket)[0]);
                    respond(socket,"$-1");
                }
                String saved;
                try (var socket = peer.accept()) {
                    String[] command = readCommand(socket);
                    assertEquals("SET",command[0]);
                    assertEquals("PXAT",command[3]);
                    assertEquals("NX",command[5]);
                    long expires = Long.parseLong(command[4]);
                    long now = System.currentTimeMillis();
                    assertTrue(expires > now && expires <= now+30000);
                    saved = command[2];
                    // Apply the write and disconnect before sending its acknowledgement.
                }
                try (var socket = peer.accept()) {
                    assertEquals("GET",readCommand(socket)[0]);
                    respond(socket,"-ERR disconnected");
                }
                try (var socket = peer.accept()) {
                    String[] command = readCommand(socket);
                    assertEquals("GETRANGE",command[0]);
                    assertEquals("0",command[2]);
                    int size = Integer.parseInt(command[3])+1;
                    assertTrue(size <= 4352 && size < saved.length());
                    respond(socket,"$"+size+"\r\n"+saved.substring(0,size));
                }
                try (var socket = peer.accept()) {
                    assertEquals("GET",readCommand(socket)[0]);
                    respond(socket,"$"+saved.length()+"\r\n"+saved);
                }
                return true;
            });
            queue = new WorkerOperations(Map.of("GHIDRA_MCP_VALKEY_URL","redis://127.0.0.1:"+peer.getLocalPort(),
                "GHIDRA_MCP_CACHE_TTL_SECONDS","30"),8089);
            UUID id = UUID.randomUUID();
            String body = "x".repeat(8192);
            assertEquals(503,submit(id,body,0).get(5,TimeUnit.SECONDS).statusCode());
            assertTrue(status(id,false,"").contains("completed"));
            assertTrue(status(id,false,"&result=1").contains(body));
            assertTrue(replies.get(3,TimeUnit.SECONDS));
            assertEquals(List.of(body),dispatch);
        }
    }
}
