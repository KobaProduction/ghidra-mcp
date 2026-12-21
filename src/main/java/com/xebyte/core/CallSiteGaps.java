package com.xebyte.core;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.nio.ByteBuffer;
import java.util.*;

/** Preserve call references separately from edges between known functions. */
final class CallSiteGaps {
    private static final int MAX_SAMPLES = 128;
    static final int MAX_SOURCES = 250_000;
    private final Map<Address, Set<Address>> samples = new LinkedHashMap<>();
    private boolean truncated;
    private int size;

    void add(Reference ref) {
        if (size >= MAX_SAMPLES) {
            truncated = true;
            return;
        }
        if (samples.computeIfAbsent(ref.getFromAddress(), ignored -> new LinkedHashSet<>())
                .add(ref.getToAddress())) size++;
    }

    // Only scan holes between non-contiguous chunks. Never assign them to their neighbour.
    void holes(Program p, Function f) {
        var body = f.getBody();
        if (body.getNumAddressRanges() < 2) return;
        var ranges = body.getAddressRanges();
        Address last = null;
        AddressSet holes = new AddressSet();
        while (ranges.hasNext()) {
            var next = ranges.next();
            var first = next.getMinAddress();
            if (last != null && last.getAddressSpace().equals(first.getAddressSpace())
                    && last.next().compareTo(first) < 0) holes.add(last.next(), first.previous());
            last = next.getMaxAddress();
        }
        scan(p, holes);
    }

    void scan(Program program, AddressSetView scope) {
        var refs = program.getReferenceManager();
        var sources = refs.getReferenceSourceIterator(scope, true);
        int examined = 0;
        while (sources.hasNext()) {
            if (++examined > MAX_SOURCES || truncated) {
                truncated = true;
                break;
            }
            Address site = sources.next();
            if (program.getFunctionManager().getFunctionContaining(site) != null) continue;
            for (Reference ref : refs.getReferencesFrom(site)) {
                if (ref.getReferenceType().isCall()) add(ref);
            }
        }
    }

    // Resume at the first unread (source, target index), even for multi-target calls.
    private record Position(Address site, int index) {
        String encode(Program program, long version) {
            var bytes = ByteBuffer.allocate(32).putLong(program.getUniqueProgramID()).putLong(version)
                .putInt(site.getAddressSpace().getSpaceID()).putLong(site.getOffset()).putInt(index);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes.array());
        }

        static Position decode(Program program, long version, String cursor) {
            if (cursor.length() != 43) throw new IllegalArgumentException();
            var bytes = ByteBuffer.wrap(Base64.getUrlDecoder().decode(cursor));
            if (bytes.remaining() != 32 || bytes.getLong() != program.getUniqueProgramID()
                    || bytes.getLong() != version) throw new IllegalArgumentException();
            Address site = program.getAddressFactory().getAddress(bytes.getInt(), bytes.getLong());
            int index = bytes.getInt();
            if (site == null || index < 0) throw new IllegalArgumentException();
            return new Position(site, index);
        }
    }

    static Response page(Program program, int limit, String cursor, int sourceBudget) {
        if (limit < 1 || limit > 1000) return Response.err("Expected limit between 1 and 1000");
        long version = program.getModificationNumber();
        var scope = new AddressSet(program.getMemory().getExecuteSet());
        Position start = null;
        if (cursor != null && !cursor.isEmpty()) {
            try {
                start = Position.decode(program, version, cursor);
            } catch (IllegalArgumentException | AddressOutOfBoundsException invalid) {
                return Response.err("Invalid or stale cursor. Restart on the same program.");
            }
            if (!scope.contains(start.site())) return Response.err("Cursor outside executable memory");
            scope = scope.intersectRange(start.site(), scope.getMaxAddress());
        }
        var manager = program.getReferenceManager();
        var sources = manager.getReferenceSourceIterator(scope, true);
        List<Map<String,String>> rows = new ArrayList<>();
        Position next = null;
        int examined = 0;
        scan: while (sources.hasNext()) {
            Address site = sources.next();
            if (examined == sourceBudget) {
                next = new Position(site, 0);
                break;
            }
            examined++;
            if (program.getFunctionManager().getFunctionContaining(site) != null) continue;
            var targets = new TreeSet<Address>();
            for (Reference ref : manager.getReferencesFrom(site)) {
                if (ref.getReferenceType().isCall()) targets.add(ref.getToAddress());
            }
            int skip = start != null && start.site().equals(site) ? start.index() : 0;
            if (skip > 0 && skip >= targets.size()) return Response.err("Invalid target index");
            int index = 0;
            for (Address target : targets) {
                if (index >= skip) {
                    if (rows.size() == limit) {
                        next = new Position(site, index);
                        break scan;
                    }
                    rows.add(row(site, target));
                }
                index++;
            }
        }
        if (program.getModificationNumber() != version) return Response.err("Program changed. Restart the scan.");
        Map<String,Object> result = new LinkedHashMap<>();
        result.put("format", "unresolved_calls");
        result.put("unresolved_calls", rows);
        result.put("sources_examined", examined);
        result.put("complete", next == null);
        result.put("unresolved_calls_truncated", next != null);
        if (next != null) result.put("next_cursor", next.encode(program, version));
        return Response.ok(result);
    }

    private static Map<String,String> row(Address site, Address target) {
        return Map.of("call_site", site.toString(), "target_address", target.toString(),
            "reason", "no_containing_function");
    }

    Response attach(Response response) {
        if (!(response instanceof Response.Ok ok) || !(ok.data() instanceof Map<?, ?> data)) return response;
        Map<String,Object> result = new LinkedHashMap<>();
        data.forEach((key, value) -> result.put(key.toString(), value));
        List<Map<String,String>> sites = new ArrayList<>();
        samples.forEach((site, targets) -> targets.forEach(target -> sites.add(row(site, target))));
        result.put("unresolved_calls", sites);
        result.put("unresolved_calls_truncated", truncated);
        return Response.ok(result);
    }
}
