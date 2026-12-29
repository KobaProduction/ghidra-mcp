package com.xebyte.core;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.xebyte.core.ProjectFunctionSnapshot.Partial;
import com.xebyte.core.ProjectFunctionSnapshot.Stamp;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/** Project-local cache of immutable, closed-program page projections. */
final class SnapshotPageCache {
    private static final int MAX_PAGE_BYTES = 4_000_000;
    private static final int MAX_PAGES = 4096;
    private final int budget;
    private final LinkedHashMap<Key, Page> pages = new LinkedHashMap<>(16, .75f, true);
    private int used;
    private long generation;

    SnapshotPageCache(int budget) {
        this.budget = budget;
    }

    private record Key(String path, int part) {
        Key(String path, Partial start) {
            this(path, start == null ? 0 : start.part());
        }
    }

    private record Page(Stamp stamp, Partial start, Partial next, byte[] data, long touched) {}
    record Hit(JsonObject value, Partial next) {}

    synchronized long begin() {
        return ++generation;
    }

    synchronized void invalidate(String path) {
        pages.entrySet().removeIf(entry -> {
            if (!entry.getKey().path.equals(path)) return false;
            used -= entry.getValue().data.length;
            return true;
        });
    }

    private synchronized Page lookup(long scan, Key key, Stamp stamp, Partial start) {
        Page page = pages.get(key);
        if (page == null) return null;
        if (!page.stamp.equals(stamp)) {
            invalidate(key.path);
            return null;
        }
        // Time slicing can shift page boundaries even on the same revision.
        if (!Objects.equals(page.start, start)) return null;
        if (scan > page.touched)
            pages.put(key, new Page(stamp, start, page.next, page.data, scan));
        return page;
    }

    Hit get(long scan, String path, Stamp stamp, Partial start) {
        Key key = new Key(path, start);
        Page page = lookup(scan, key, stamp, start);
        if (page == null) return null;
        try (var in = new GZIPInputStream(new ByteArrayInputStream(page.data))) {
            byte[] raw = in.readNBytes(MAX_PAGE_BYTES + 1);
            if (raw.length <= MAX_PAGE_BYTES) {
                var json = JsonParser.parseString(new String(raw, StandardCharsets.UTF_8));
                return new Hit(json.getAsJsonObject(), page.next);
            }
        } catch (IOException | RuntimeException ignored) {
            // Recompute from the native file rather than fail a snapshot.
        }
        invalidate(path);
        return null;
    }

    void put(long scan, String path, Stamp stamp, Partial start, Partial next, Map<String,Object> value) {
        // Trace evidence belongs to another file and has an independent revision.
        if (stamp.modified() <= 0 || stamp.id() == null || value.containsKey("trace_dependency")) return;
        byte[] raw = JsonHelper.toJson(value).getBytes(StandardCharsets.UTF_8);
        if (raw.length > MAX_PAGE_BYTES) return;
        var buffer = new ByteArrayOutputStream();
        try (var out = new GZIPOutputStream(buffer)) {
            out.write(raw);
        } catch (IOException ignored) {
            return;
        }
        admit(new Key(path, start), new Page(stamp, start, next, buffer.toByteArray(), scan));
    }

    private synchronized void admit(Key key, Page page) {
        if (page.data.length > budget) return;
        Page old = pages.get(key);
        if (old != null && old.touched > page.touched) return;
        if (old != null) {
            pages.remove(key);
            used -= old.data.length;
        }
        // Avoid sequential flooding. A full walk exceeding the budget keeps
        // its useful prefix, even when the tail contains thousands of misses.
        var candidates = pages.values().iterator();
        while (used + page.data.length > budget || pages.size() >= MAX_PAGES) {
            Page victim = candidates.next();
            if (victim.touched >= page.touched) return;
            candidates.remove();
            used -= victim.data.length;
        }
        pages.put(key, page);
        used += page.data.length;
    }
}
