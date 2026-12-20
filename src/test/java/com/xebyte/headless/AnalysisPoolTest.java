package com.xebyte.headless;

import ghidra.util.SystemUtilities;
import org.junit.Test;
import static org.junit.Assert.*;

public class AnalysisPoolTest {
    @Test
    public void analysisUsesVisibleProcessorsAndHonorsExplicitOverride() {
        String old = System.clearProperty("cpu.core.override");
        try {
            GhidraMCPHeadlessServer.configureAnalysisThreads(null);
            assertNull(System.getProperty("cpu.core.override"));
            GhidraMCPHeadlessServer.configureAnalysisThreads("auto");
            assertEquals(Runtime.getRuntime().availableProcessors(), SystemUtilities.getDefaultThreadPoolSize());
            System.setProperty("cpu.core.override", "1");
            GhidraMCPHeadlessServer.configureAnalysisThreads("auto");
            assertEquals(1, SystemUtilities.getDefaultThreadPoolSize());
            System.clearProperty("cpu.core.override");
            GhidraMCPHeadlessServer.configureAnalysisThreads("2");
            assertEquals(Math.min(2, Runtime.getRuntime().availableProcessors()), SystemUtilities.getDefaultThreadPoolSize());
            System.clearProperty("cpu.core.override");
            assertThrows(IllegalArgumentException.class, () -> GhidraMCPHeadlessServer.configureAnalysisThreads("0"));
        } finally {
            if (old == null) System.clearProperty("cpu.core.override");
            else System.setProperty("cpu.core.override", old);
        }
    }
}
