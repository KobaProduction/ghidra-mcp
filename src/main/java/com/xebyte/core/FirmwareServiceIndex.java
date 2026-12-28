package com.xebyte.core;

import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.IntFunction;

/** Short-lived candidate index. Verified ABI arguments can lack a defined EFI_GUID.
 * Keep these separate from symmetric GUID observations and never retain the call rows. */
final class FirmwareServiceIndex {
    private record Key(String container, String family, UUID guid) {}
    private record Endpoints(BitSet providers, BitSet consumers) {
        Endpoints() { this(new BitSet(), new BitSet()); }
    }

    private final Map<Key, Endpoints> entries = new HashMap<>();

    int add(int module, String container, List<Map<String,Object>> records) {
        int added = 0;
        for (var row : records) {
            String role = FirmwareServiceEvidence.checkedRole(row);
            if ("observer".equals(role)) continue;
            var guid = UUID.fromString((String)row.get("guid"));
            if (guid.equals(new UUID(0, 0)) || !guid.toString().equals(row.get("guid")))
                throw new IllegalArgumentException("Invalid service GUID");
            var key = new Key(container, (String)row.get("family"), guid);
            var pair = entries.computeIfAbsent(key, ignored -> new Endpoints());
            var side = "producer".equals(role) ? pair.providers() : pair.consumers();
            if (!side.get(module)) {
                side.set(module);
                added++;
            }
        }
        return added;
    }

    void link(IntFunction<BitSet> targets) {
        for (var pair : entries.values()) {
            if (pair.providers().isEmpty()) continue;
            var consumers = pair.consumers();
            for (int i = consumers.nextSetBit(0); i >= 0; i = consumers.nextSetBit(i + 1))
                targets.apply(i).or(pair.providers());
        }
    }

    // PUSH only suggests a pair for the native predicate check. It cannot prove dispatch.
    void dispatch(FirmwareDispatchEvidence.Inventory fw, BitSet targets) {
        if (fw.container().isEmpty() || fw.pushGuids().isEmpty()) return;
        for (var row : fw.expressions()) {
            var expression = (Map<?,?>)row.get("expression");
            String family = FirmwareDispatchEvidence.predicateFamily(expression);
            if (family.isEmpty()) continue;
            for (var term : (List<?>)expression.get("instructions")) {
                var instruction = (Map<?,?>)term;
                if (!"PUSH".equals(instruction.get("opcode"))) continue;
                var guid = UUID.fromString((String)instruction.get("guid"));
                var pair = entries.get(new Key(fw.container(), family, guid));
                if (pair != null) targets.or(pair.providers());
            }
        }
    }
}
