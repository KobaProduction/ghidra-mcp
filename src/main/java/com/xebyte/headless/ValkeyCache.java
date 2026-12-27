package com.xebyte.headless;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import javax.net.ssl.*;

/** Short-lived RESP2 connections. Never propagate server text or credentials to logs. */
final class ValkeyCache {
    static final class Unavailable extends RuntimeException {
        Unavailable() { super("Valkey unavailable. Check connectivity, credentials and permissions, then reconnect."); }
    }

    private static final int TIMEOUT = 3000;
    private static final ScheduledExecutorService DEADLINES =
        Executors.newSingleThreadScheduledExecutor(Thread.ofPlatform().daemon().factory());
    private final String host, user, password, database, prefix;
    private final int port;
    private final boolean tls;

    ValkeyCache(Map<String,String> env, int workerPort) {
        try {
            URI uri = URI.create(env.get("GHIDRA_MCP_VALKEY_URL"));
            tls = "rediss".equals(uri.getScheme());
            if (!tls && !"redis".equals(uri.getScheme()) && !"valkey".equals(uri.getScheme()))
                throw new IllegalArgumentException();
            host = Objects.requireNonNull(uri.getHost());
            port = uri.getPort() == -1 ? 6379 : uri.getPort();
            if (port < 1 || port > 65535 || uri.getQuery()!=null || uri.getFragment()!=null ||
                !uri.getPath().matches("/?[0-9]*")) throw new IllegalArgumentException();
            database = uri.getPath().length() <= 1 ? "0" : uri.getPath().substring(1);
            String[] auth = Objects.toString(uri.getUserInfo(),"").split(":",2);
            String username = env.getOrDefault("GHIDRA_MCP_VALKEY_USERNAME","");
            String secret = env.getOrDefault("GHIDRA_MCP_VALKEY_PASSWORD","");
            password = secret.isEmpty() && auth.length == 2 ? auth[1] : secret;
            if (auth.length == 1 && !auth[0].isEmpty() || password.isEmpty() &&
                (!username.isEmpty() || uri.getUserInfo()!=null)) throw new IllegalArgumentException();
            prefix = env.getOrDefault("GHIDRA_MCP_VALKEY_NAMESPACE","ghidra-mcp")
                + ":receipts:v1:" + workerPort + ":";
            user = username.isEmpty() ? auth[0] : username;
        } catch (RuntimeException invalid) {
            throw new IllegalArgumentException("Invalid GHIDRA_MCP_VALKEY_URL or credentials");
        }
        UUID probe = UUID.randomUUID();
        byte[] value = bytes("probe");
        put(probe,value,System.currentTimeMillis()+30000);
        if (!Arrays.equals(value,get(probe)) || !Arrays.equals(value,metadata(probe))) throw new Unavailable();
    }

    byte[] get(UUID id) { return exchange("GET",prefix+id); }

    byte[] metadata(UUID id) {
        // The serialized header contains at most 4096 bytes of JSON plus fixed fields.
        byte[] prefixBytes = exchange("GETRANGE",prefix+id,0,4351);
        return prefixBytes == null || prefixBytes.length == 0 ? null : prefixBytes;
    }

    void put(UUID id, byte[] value, long expiresAtMillis) {
        if (!Arrays.equals(bytes("OK"),exchange("SET",prefix+id,value,"PXAT",expiresAtMillis,"NX")))
            throw new Unavailable();
    }

    private static byte[] bytes(Object value) {
        return value instanceof byte[] data ? data : value.toString().getBytes(StandardCharsets.UTF_8);
    }

    private byte[] exchange(Object... args) {
        try (Socket socket = tls ? SSLSocketFactory.getDefault().createSocket() : new Socket()) {
            var deadline = DEADLINES.schedule(() -> {
                try { socket.close(); } catch (IOException ignored) {}
            }, TIMEOUT, TimeUnit.MILLISECONDS);
            try {
                socket.connect(new InetSocketAddress(host,port),TIMEOUT);
                socket.setSoTimeout(TIMEOUT);
                if (socket instanceof SSLSocket ssl) {
                    SSLParameters params = ssl.getSSLParameters();
                    params.setEndpointIdentificationAlgorithm("HTTPS");
                    ssl.setSSLParameters(params);
                    ssl.startHandshake();
                }
                var in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
                var out = new BufferedOutputStream(socket.getOutputStream());
                if (!password.isEmpty()) {
                    if (user.isEmpty()) command(in,out,"AUTH",password);
                    else command(in,out,"AUTH",user,password);
                }
                if (!database.equals("0")) command(in,out,"SELECT",database);
                return command(in,out,args);
            } finally { deadline.cancel(false); }
        } catch (IOException | IllegalArgumentException failure) { throw new Unavailable(); }
    }

    private static byte[] command(DataInputStream in, OutputStream out, Object... args) throws IOException {
        out.write(bytes("*"+args.length+"\r\n"));
        for (Object arg : args) {
            byte[] data = bytes(arg);
            out.write(bytes("$"+data.length+"\r\n"));
            out.write(data);
            out.write(bytes("\r\n"));
        }
        out.flush();
        StringBuilder line = new StringBuilder();
        int c;
        while ((c=in.readUnsignedByte())!='\r') {
            if (line.length()>32 || c=='-' && line.isEmpty()) throw new Unavailable();
            line.append((char)c);
        }
        if (in.readUnsignedByte()!='\n') throw new Unavailable();
        if (line.toString().equals("+OK")) return bytes("OK");
        if (line.isEmpty() || line.charAt(0)!='$') throw new Unavailable();
        int size = Integer.parseInt(line.substring(1));
        if (size == -1) return null;
        if (size<0 || size>("GETRANGE".equals(args[0]) ? 4352 : (65<<20))) throw new Unavailable();
        byte[] data = new byte[size];
        in.readFully(data);
        if (in.readUnsignedShort()!=0x0d0a) throw new Unavailable();
        return data;
    }
}
