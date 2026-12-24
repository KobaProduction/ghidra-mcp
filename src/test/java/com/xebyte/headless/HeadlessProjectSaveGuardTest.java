package com.xebyte.headless;

import static org.junit.Assert.*;

import com.xebyte.core.Response;
import java.util.List;
import java.util.Map;
import org.junit.Test;

/** Regression checks: an incomplete save must never authorize project closure. */
public class HeadlessProjectSaveGuardTest {
    @Test public void acceptsExplicitCompleteSave() {
        assertTrue(HeadlessProgramProvider.allProgramsSaved(
                Response.ok(Map.of("success", true, "errors", List.of(), "saved_count", 1))));
        assertTrue(HeadlessProgramProvider.allProgramsSaved(
                Response.ok(Map.of("success", true, "errors", List.of(), "saved_count", 0))));
    }

    @Test public void rejectsPartialAndMalformedSaveReceipts() {
        assertFalse(HeadlessProgramProvider.allProgramsSaved(Response.err("disk full")));
        assertFalse(HeadlessProgramProvider.allProgramsSaved(Response.ok(Map.of(
                "success", false, "errors", List.of("disk full")))));
        assertFalse(HeadlessProgramProvider.allProgramsSaved(Response.ok(Map.of(
                "success", true, "errors", List.of("write failed")))));
        assertFalse(HeadlessProgramProvider.allProgramsSaved(Response.ok(Map.of("success", true))));
        assertFalse(HeadlessProgramProvider.allProgramsSaved(Response.ok(Map.of("errors", List.of()))));
    }
}
