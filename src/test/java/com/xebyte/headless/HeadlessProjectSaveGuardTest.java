package com.xebyte.headless;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import java.nio.file.Files;

import com.xebyte.core.Response;
import java.util.List;
import java.util.Map;
import org.junit.Test;

/** Regression checks: an incomplete save must never authorize project closure. */
public class HeadlessProjectSaveGuardTest {
    private static ghidra.program.model.listing.Program program(String path) {
        var program = mock(ghidra.program.model.listing.Program.class);
        var file = mock(ghidra.framework.model.DomainFile.class);
        when(file.getPathname()).thenReturn(path);
        when(program.getDomainFile()).thenReturn(file);
        when(program.getName()).thenReturn("main.elf");
        return program;
    }

    @Test public void missingAndAmbiguousSelectorsNeverChangeTheCurrentProgram() {
        var owner = new HeadlessProgramProvider();
        var a = program("/A/main.elf");
        var b = program("/B/main.elf");
        owner.setCurrentProgram(a);
        assertNull(owner.resolveProgram("main"));
        assertNull(owner.resolveProgram("/B/main.elf"));
        assertSame(a, owner.resolveProgram(null));
        owner.setCurrentProgram(b);
        assertNull(owner.resolveProgram("main.elf"));
        assertSame(a, owner.resolveProgram("/A/main.elf"));
        var scripts = new com.xebyte.core.ProgramScriptService(owner, new DirectThreadingStrategy());
        assertTrue(scripts.switchProgram("main.elf") instanceof Response.Err);
        assertSame(b, owner.getCurrentProgram());
        assertTrue(scripts.switchProgram("/A/main.elf") instanceof Response.Ok);
        assertSame(a, owner.getCurrentProgram());
    }

    @Test public void failedCloseRetainsProjectForRecovery() {
        Project project = mock(Project.class);
        doThrow(new IllegalStateException("fixture failure")).when(project).close();
        var provider = new HeadlessProgramProvider(project);
        assertTrue(provider.saveAndCloseProject() instanceof Response.Err);
        assertSame(project, provider.getProject());
        verify(project).close();
    }

    @Test public void createCannotReplaceUnsavedProject() throws Exception {
        Project project = mock(Project.class);
        var provider = new HeadlessProgramProvider(project) {
            @Override public Response saveAndCloseProject() { return Response.err("save failed"); }
        };
        var root = Files.createTempDirectory("ghidra-save-guard-");
        try {
            assertFalse(provider.createProject(root.toString(), "other"));
            assertSame(project, provider.getProject());
            verify(project, never()).close();
        } finally {
            Files.delete(root);
        }
    }

    @Test public void deleteNeverDiscardsActiveProject() throws Exception {
        var root = Files.createTempDirectory("ghidra-delete-guard-");
        try {
            Project project = mock(Project.class);
            ghidra.framework.protocol.ghidra.Handler.registerHandler();
            var active = new ProjectLocator(root.toString(), "active");
            when(project.getProjectLocator()).thenReturn(active);
            var provider = new HeadlessProgramProvider(project);
            assertFalse(provider.deleteProject(root.resolve("active.gpr").toString()));
            verify(project, never()).close();
            assertSame(project, provider.getProject());
        } finally {
            Files.delete(root);
        }
    }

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
