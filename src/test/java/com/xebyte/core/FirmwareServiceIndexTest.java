package com.xebyte.core;

import java.util.BitSet;
import java.util.List;
import java.util.Map;
import org.junit.Test;

import static org.junit.Assert.*;

public class FirmwareServiceIndexTest {
    private static final String GUID = "12345678-1234-1234-1234-123456789abc";

    private Map<String,Object> call(String name, String family, String role) {
        return Map.of("kind", "typed_static_service_call", "service", name, "family", family,
            "role", role, "guid", GUID);
    }

    @Test public void callsAreDirectedScopedDeduplicatedAndIgnoreObservers() {
        var index = new FirmwareServiceIndex();
        var consumer = call("EFI_PEI_LOCATE_PPI", "ppi", "consumer");
        var producer = call("EFI_PEI_INSTALL_PPI", "ppi", "producer");
        assertEquals(1, index.add(0, "a", List.of(consumer, consumer)));
        index.add(1, "a", List.of(producer, producer));
        index.add(2, "a", List.of(call("EFI_INSTALL_PROTOCOL_INTERFACE", "protocol", "producer")));
        index.add(3, "b", List.of(producer));
        assertEquals(0, index.add(4, "a", List.of(
            call("EFI_PEI_NOTIFY_PPI", "ppi", "observer"),
            call("EFI_REGISTER_PROTOCOL_NOTIFY", "protocol", "observer"),
            call("EFI_CREATE_EVENT_EX", "event_group", "observer"))));
        var targets = List.of(new BitSet(), new BitSet(), new BitSet(), new BitSet(), new BitSet());
        index.link(targets::get);
        assertArrayEquals(new int[]{1}, targets.getFirst().stream().toArray());
        assertTrue(targets.stream().skip(1).allMatch(BitSet::isEmpty));
        assertThrows(IllegalArgumentException.class, () -> index.add(0, "a",
            List.of(call("EFI_PEI_NOTIFY_PPI", "ppi", "consumer"))));
        var bad = new java.util.HashMap<>(producer);
        bad.put("guid", "bad");
        assertThrows(IllegalArgumentException.class, () -> index.add(0, "a", List.of(bad)));
    }

    @Test public void pushSelectsProducersByPhaseAndContainer() {
        var index = new FirmwareServiceIndex();
        var ppi = call("EFI_PEI_INSTALL_PPI", "ppi", "producer");
        index.add(1, "a", List.of(ppi));
        index.add(2, "a", List.of(call("EFI_INSTALL_PROTOCOL_INTERFACE", "protocol", "producer")));
        index.add(3, "b", List.of(ppi));
        for (String phase : List.of("PEI", "DXE", "MM")) {
            var expression = Map.of("phase", phase, "form", "predicate", "instructions",
                List.of(Map.of("opcode", "PUSH", "guid", GUID), Map.of("opcode", "NOT")));
            var fw = new FirmwareDispatchEvidence.Inventory("a", "", true,
                List.of(Map.of("expression", expression)), List.of(), List.of(GUID));
            var targets = new BitSet();
            index.dispatch(fw, targets);
            assertArrayEquals(switch (phase) {
                case "PEI" -> new int[]{1};
                case "DXE" -> new int[]{2};
                default -> new int[0];
            }, targets.stream().toArray());
        }
    }
}
