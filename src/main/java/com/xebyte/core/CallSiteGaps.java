package com.xebyte.core;

import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.util.*;

/** Preserve call references separately from edges between known functions. */
final class CallSiteGaps {
    private static final int MAX_SAMPLES = 128;
    private static final int MAX_SOURCES = 250_000;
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

    Response attach(Response response) {
        if (!(response instanceof Response.Ok ok) || !(ok.data() instanceof Map<?, ?> data)) return response;
        Map<String,Object> result = new LinkedHashMap<>();
        data.forEach((key, value) -> result.put(key.toString(), value));
        List<Map<String,String>> sites = new ArrayList<>();
        samples.forEach((site, targets) -> targets.forEach(target -> sites.add(Map.of(
            "call_site", site.toString(), "target_address", target.toString(),
            "reason", "no_containing_function"))));
        result.put("unresolved_calls", sites);
        result.put("unresolved_calls_truncated", truncated);
        return Response.ok(result);
    }
}
