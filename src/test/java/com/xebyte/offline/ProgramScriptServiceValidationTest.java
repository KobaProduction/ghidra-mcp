package com.xebyte.offline;

import com.xebyte.core.ProgramProvider;
import com.xebyte.core.ProgramScriptService;
import com.xebyte.core.Response;
import com.xebyte.core.SecurityConfig;
import com.xebyte.core.ThreadingStrategy;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectData;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Program;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.task.TaskMonitor;
import junit.framework.TestCase;
import org.mockito.MockedStatic;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Validation + guard coverage for ProgramScriptService (~2.3K LOC, previously only the
 * run-script propagation offline test). Exercises required-param guards, project-state guards,
 * headless project-file behavior, and the script-execution security gate.
 */
public class ProgramScriptServiceValidationTest extends TestCase {

    private ProgramScriptService scripts;

    @Override
    protected void setUp() {
        ThreadingStrategy ts = new NoopThreadingStrategy();
        scripts = new ProgramScriptService(ServiceFactory.stubProvider(), ts);
    }

    public void testCloseProgramRequiresName() {
        Response r = scripts.closeProgram("", true);
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("Program name or path is required"));
    }

    private ProgramProvider closeFixture(Program program, boolean changed, boolean canSave) {
        ProgramProvider provider = mock(ProgramProvider.class);
        when(provider.getAllOpenPrograms()).thenReturn(new Program[]{program});
        when(provider.closeProgram(program)).thenReturn(true);
        when(program.getName()).thenReturn("fixture.bin");
        when(program.isChanged()).thenReturn(changed);
        when(program.canSave()).thenReturn(canSave);
        DomainFile file = mock(DomainFile.class);
        when(file.isInWritableProject()).thenReturn(true);
        when(program.getDomainFile()).thenReturn(file);
        return provider;
    }

    public void testBulkSaveOnlyRetriesOutstandingWrites() throws Exception {
        Program first = mock(Program.class), second = mock(Program.class);
        ProgramProvider provider = closeFixture(first, true, true);
        when(provider.getAllOpenPrograms()).thenReturn(new Program[]{first, second, first});
        DomainFile one = mock(DomainFile.class), two = mock(DomainFile.class);
        when(first.getDomainFile()).thenReturn(one);
        when(second.getDomainFile()).thenReturn(two);
        when(one.isInWritableProject()).thenReturn(true);
        when(two.isInWritableProject()).thenReturn(true);
        when(second.getName()).thenReturn("second");
        when(second.canSave()).thenReturn(true);
        var dirty = new java.util.concurrent.atomic.AtomicBoolean(true);
        when(first.isChanged()).thenAnswer(inv -> dirty.get());
        when(second.isChanged()).thenReturn(true, true, true, true, false);
        org.mockito.Mockito.doAnswer(inv -> { dirty.set(false); return null; }).when(one).save(any());
        doThrow(new IOException("disk full")).doNothing().when(two).save(any());
        var service = new ProgramScriptService(provider, new NoopThreadingStrategy());
        javax.swing.SwingUtilities.invokeAndWait(() -> {
            try (var managers = mockStatic(AutoAnalysisManager.class)) {
                var manager = mock(AutoAnalysisManager.class);
                managers.when(() -> AutoAnalysisManager.getAnalysisManager(any())).thenReturn(manager);
                var failure = (Map<?, ?>)((Response.Ok) service.saveAllOpenPrograms()).data();
                assertEquals(false, failure.get("success"));
                assertEquals(1, failure.get("saved_count"));
                var retry = (Map<?, ?>)((Response.Ok) service.saveAllOpenPrograms()).data();
                assertEquals(true, retry.get("success"));
                assertEquals(1, retry.get("saved_count"));
                assertEquals(1, retry.get("unchanged_count"));
            }
        });
        verify(one).save(any());
        verify(two, times(2)).save(any());
    }

    public void testCleanProtectedFileIsSkippedButDirtyFileBlocksClose() throws Exception {
        var program = mock(Program.class);
        var provider = closeFixture(program, false, false);
        var file = mock(DomainFile.class);
        when(program.getDomainFile()).thenReturn(file);
        when(file.isInWritableProject()).thenReturn(true);
        when(file.isReadOnly()).thenReturn(true);
        var service = new ProgramScriptService(provider, new NoopThreadingStrategy());
        when(provider.getCurrentProgram()).thenReturn(program);
        var single = (Map<?, ?>)((Response.Ok) service.saveCurrentProgram()).data();
        assertEquals(true, single.get("unchanged"));
        var clean = (Map<?, ?>)((Response.Ok) service.saveAllOpenPrograms()).data();
        assertEquals(true, clean.get("success"));
        assertEquals(1, clean.get("unchanged_count"));
        when(program.isChanged()).thenReturn(true);
        assertTrue(service.saveCurrentProgram() instanceof Response.Err);
        var failure = service.saveAllOpenPrograms();
        assertEquals(false, ((Map<?, ?>)((Response.Ok) failure).data()).get("success"));
        assertTrue(failure.toJson().contains("dirty_read_only"));
        verify(file, never()).save(any());
    }

    public void testDetachedFileCannotBeReportedAsSaved() throws Exception {
        var program = mock(Program.class);
        var provider = closeFixture(program, false, true);
        when(provider.getCurrentProgram()).thenReturn(program);
        var file = program.getDomainFile();
        when(file.isInWritableProject()).thenReturn(false);
        var service = new ProgramScriptService(provider, new NoopThreadingStrategy());
        assertTrue(service.saveCurrentProgram() instanceof Response.Err);
        assertTrue(service.saveAllOpenPrograms().toJson().contains("transient DomainFileProxy"));
        assertTrue(service.closeProgram("fixture.bin", true) instanceof Response.Err);
        verify(file, never()).save(any());
        verify(provider, never()).closeProgram(program);
    }

    public void testHeadlessCloseRejectsUnconfirmedSave() throws Exception {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, true, true);
        var service = new ProgramScriptService(provider, new NoopThreadingStrategy());
        try (MockedStatic<AutoAnalysisManager> managers = mockStatic(AutoAnalysisManager.class)) {
            managers.when(() -> AutoAnalysisManager.getAnalysisManager(program))
                .thenReturn(mock(AutoAnalysisManager.class));
            var result = service.closeProgram("fixture.bin", true);
            assertTrue(result instanceof Response.Err);
            assertTrue(((Response.Err) result).message().contains("still modified"));
            verify(program.getDomainFile()).save(any());
            verify(provider, never()).closeProgram(program);
        }
    }

    public void testHeadlessCloseSavesBeforeRelease() throws Exception {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, true, true);
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        try (MockedStatic<AutoAnalysisManager> managers = mockStatic(AutoAnalysisManager.class)) {
            managers.when(() -> AutoAnalysisManager.getAnalysisManager(program))
                .thenReturn(mock(AutoAnalysisManager.class));
            var file = program.getDomainFile();
            var dirty = new java.util.concurrent.atomic.AtomicBoolean(true);
            when(program.isChanged()).thenAnswer(inv -> dirty.get());
            org.mockito.Mockito.doAnswer(inv -> { dirty.set(false); return null; }).when(file).save(any());
            assertTrue(svc.closeProgram("fixture.bin", true) instanceof Response.Ok);
            var order = inOrder(file, provider);
            order.verify(file).save(any());
            order.verify(provider).closeProgram(program);
        }
    }

    public void testHeadlessCloseSavesEditsProducedByPendingAnalysis() throws Exception {
        var program = mock(Program.class);
        var provider = closeFixture(program, false, true);
        var file = program.getDomainFile();
        var dirty = new java.util.concurrent.atomic.AtomicBoolean();
        when(program.isChanged()).thenAnswer(inv -> dirty.get());
        var service = new ProgramScriptService(provider, new NoopThreadingStrategy());
        try (MockedStatic<AutoAnalysisManager> managers = mockStatic(AutoAnalysisManager.class)) {
            var manager = mock(AutoAnalysisManager.class);
            managers.when(() -> AutoAnalysisManager.hasAutoAnalysisManager(program)).thenReturn(true);
            managers.when(() -> AutoAnalysisManager.getAnalysisManager(program)).thenReturn(manager);
            org.mockito.Mockito.doAnswer(inv -> { dirty.set(true); return null; })
                .when(manager).waitForAnalysis(null, TaskMonitor.DUMMY);
            org.mockito.Mockito.doAnswer(inv -> { dirty.set(false); return null; }).when(file).save(any());
            assertTrue(service.closeProgram("fixture.bin", true) instanceof Response.Ok);
            var order = inOrder(manager, file, provider);
            order.verify(manager).waitForAnalysis(null, TaskMonitor.DUMMY);
            order.verify(file).save(any());
            order.verify(provider).closeProgram(program);
        }
    }

    public void testHeadlessCloseSaveFailureKeepsProgramOpen() throws Exception {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, true, true);
        var file = program.getDomainFile();
        doThrow(new IOException("fixture save failure")).when(file).save(any());
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        try (MockedStatic<AutoAnalysisManager> managers = mockStatic(AutoAnalysisManager.class)) {
            managers.when(() -> AutoAnalysisManager.getAnalysisManager(program))
                .thenReturn(mock(AutoAnalysisManager.class));
            Response result = svc.closeProgram("fixture.bin", true);
            assertTrue(result instanceof Response.Err);
            assertTrue(((Response.Err) result).message().contains("fixture save failure"));
            verify(provider, never()).closeProgram(program);
        }
    }

    public void testHeadlessCloseUnwritableChangedProgramKeepsProgramOpen() {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, true, false);
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        assertTrue(svc.closeProgram("fixture.bin", true) instanceof Response.Err);
        verify(provider, never()).closeProgram(program);
    }

    public void testHeadlessCloseExplicitDiscardDoesNotSave() throws Exception {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, true, true);
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        assertTrue(svc.closeProgram("fixture.bin", false) instanceof Response.Ok);
        verify(program.getDomainFile(), never()).save(any());
        verify(program, never()).save(any(String.class), any(TaskMonitor.class));
        verify(provider).closeProgram(program);
    }

    public void testHeadlessCloseUnchangedProgramDoesNotSave() throws Exception {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, false, false);
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        assertTrue(svc.closeProgram("fixture.bin", true) instanceof Response.Ok);
        verify(program.getDomainFile(), never()).save(any());
        verify(program, never()).save(any(String.class), any(TaskMonitor.class));
        verify(provider).closeProgram(program);
    }

    public void testAnalysisStatusDoesNotInventFlagsOnNativeFailure() {
        Program program = mock(Program.class);
        ProgramProvider provider = closeFixture(program, false, true);
        when(program.getFunctionManager()).thenReturn(mock(FunctionManager.class));
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        try (MockedStatic<AutoAnalysisManager> managers = mockStatic(AutoAnalysisManager.class)) {
            managers.when(() -> AutoAnalysisManager.getAnalysisManager(program))
                .thenThrow(new IllegalStateException("fixture unavailable"));
            Response result=svc.analysisStatus("fixture.bin");
            assertTrue(result instanceof Response.Ok);
            String json=result.toJson();
            assertTrue(json,json.contains("\"analysis_state\":\"unknown\""));
            assertTrue(json,json.contains("Native analysis status unavailable"));
            assertFalse(json,json.contains("\"analyzed\":false"));
            assertFalse(json,json.contains("\"analyzing\":false"));
        }
    }

    public void testSwitchProgramRequiresName() {
        Response r = scripts.switchProgram("");
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("Program name is required"));
    }

    public void testOpenProgramFromProjectRequiresPath() {
        Response r = scripts.openProgramFromProject("");
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("Program path is required"));
    }

    public void testImportFileRequiresFilePath() {
        Response r = scripts.importFile("", "/", "", "", true);
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("file_path is required"));
    }

    public void testListProjectFilesRequiresOpenProject() {
        Response r = scripts.listProjectFiles("/");
        assertTrue(r instanceof Response.Err);
        assertTrue(((Response.Err) r).message().contains("No project is currently open"));
    }

    public void testMissingProgramAndNativeOpenFailureRemainDistinct() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        when(provider.getProject()).thenReturn(mock(Project.class));
        when(provider.openProgramFromProjectChecked("/missing")).thenThrow(new java.io.FileNotFoundException());
        ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
        assertEquals("Program not found in project: /missing",
                ((Response.Err) svc.openProgramFromProject("/missing", false)).message());
        assertTrue(((Response.Err) svc.openProgramFromProject("/blocked", false))
                .message().startsWith("Failed to open program"));
        verify(provider, never()).setCurrentProgram(any(Program.class));
    }

    public void testHeadlessOpenProgramDelegatesToProvider() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        Program program = mock(Program.class);
        FunctionManager functions = mock(FunctionManager.class);

        when(provider.getProject()).thenReturn(project);
        when(provider.openProgramFromProjectChecked("/ap1.bin")).thenReturn(program);
        when(program.getName()).thenReturn("ap1.bin");
        when(program.getFunctionManager()).thenReturn(functions);
        when(functions.getFunctionCount()).thenReturn(123);

        ProgramScriptService svc =
            new ProgramScriptService(provider, new NoopThreadingStrategy());
        Response r = svc.openProgramFromProject("/ap1.bin", false);

        assertTrue(r instanceof Response.Ok);
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) ((Response.Ok) r).data();
        assertEquals("ap1.bin", data.get("name"));
        assertEquals("/ap1.bin", data.get("path"));
        assertEquals(123, data.get("function_count"));
        verify(provider).openProgramFromProjectChecked("/ap1.bin");
        verify(provider).setCurrentProgram(program);
    }

    public void testHeadlessOpenAlreadySuppressedDoesNotSaveProgram() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        Program program = mock(Program.class);
        FunctionManager functions = mock(FunctionManager.class);
        when(provider.getProject()).thenReturn(project);
        when(provider.openProgramFromProjectChecked("/pcm-profile.bin")).thenReturn(program);
        when(program.getName()).thenReturn("pcm-profile.bin");
        when(program.getFunctionManager()).thenReturn(functions);
        when(program.canSave()).thenReturn(true);

        try (MockedStatic<GhidraProgramUtilities> flags = mockStatic(GhidraProgramUtilities.class)) {
            flags.when(() -> GhidraProgramUtilities.shouldAskToAnalyze(program)).thenReturn(false);
            ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
            assertTrue(svc.openProgramFromProject("/pcm-profile.bin", false) instanceof Response.Ok);
            flags.verify(() -> GhidraProgramUtilities.markProgramNotToAskToAnalyze(program), never());
            verify(program, never()).save(any(String.class), any(TaskMonitor.class));
        }
    }

    public void testHeadlessOpenUnsuppressedStillMarksPromptFlagOnce() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        Program program = mock(Program.class);
        FunctionManager functions = mock(FunctionManager.class);
        when(provider.getProject()).thenReturn(project);
        when(provider.openProgramFromProjectChecked("/fresh.bin")).thenReturn(program);
        when(program.getName()).thenReturn("fresh.bin");
        when(program.getFunctionManager()).thenReturn(functions);
        // Offline test classpath omits some Ghidra save dependencies.
        // Unwritable Project still proves the suppression hook executes.
        when(program.canSave()).thenReturn(false);

        try (MockedStatic<GhidraProgramUtilities> flags = mockStatic(GhidraProgramUtilities.class)) {
            flags.when(() -> GhidraProgramUtilities.shouldAskToAnalyze(program)).thenReturn(true);
            ProgramScriptService svc = new ProgramScriptService(provider, new NoopThreadingStrategy());
            assertTrue(svc.openProgramFromProject("/fresh.bin", false) instanceof Response.Ok);
            flags.verify(() -> GhidraProgramUtilities.markProgramNotToAskToAnalyze(program), times(1));
            verify(program, never()).save(any(String.class), any(TaskMonitor.class));
        }
    }

    public void testHeadlessImportDelegatesToProgramProvider() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        when(provider.getProject()).thenReturn(project);

        Path input = Files.createTempFile("ghidra-headless-import-", ".bin");
        Files.write(input, new byte[]{0x01, 0x02, 0x03, 0x04});
        try {
            ProgramScriptService svc =
                new ProgramScriptService(provider, new NoopThreadingStrategy());

            when(provider.importProgramDetailed(
                any(File.class),
                org.mockito.ArgumentMatchers.eq("/firmware"),
                org.mockito.ArgumentMatchers.eq(""),
                org.mockito.ArgumentMatchers.eq("")))
                .thenReturn(ProgramProvider.BinaryImportResult.failure(
                    "Import failed (IOException): synthetic failure", "synthetic importer log"));

            Response r = svc.importFile(
                input.toFile().getAbsolutePath(), "/firmware", "", "", false);

            assertTrue(r instanceof Response.Err);
            String message = ((Response.Err) r).message();
            assertTrue(message.contains("Import failed in headless mode"));
            assertTrue(message.contains("IOException"));
            assertTrue(message.contains("synthetic importer log"));
            verify(provider).importProgramDetailed(
                any(File.class),
                org.mockito.ArgumentMatchers.eq("/firmware"),
                org.mockito.ArgumentMatchers.eq(""),
                org.mockito.ArgumentMatchers.eq(""));
        } finally {
            Files.deleteIfExists(input);
        }
    }

    public void testHeadlessListProjectFilesUsesProviderProject() {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        ProjectData projectData = mock(ProjectData.class);
        DomainFolder root = mock(DomainFolder.class);

        when(provider.getProject()).thenReturn(project);
        when(project.getName()).thenReturn("headless-regression");
        when(project.getProjectData()).thenReturn(projectData);
        when(projectData.getRootFolder()).thenReturn(root);
        when(root.getPathname()).thenReturn("/");
        when(root.getFolders()).thenReturn(new DomainFolder[0]);
        when(root.getFiles()).thenReturn(new DomainFile[0]);

        ProgramScriptService svc =
            new ProgramScriptService(provider, new NoopThreadingStrategy());
        Response r = svc.listProjectFiles("/");

        assertTrue(r instanceof Response.Ok);
        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) ((Response.Ok) r).data();
        assertEquals("headless-regression", data.get("project_name"));
        assertEquals("/", data.get("current_folder"));
    }

    public void testHeadlessCreateFolderUsesProviderProject() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        ProjectData projectData = mock(ProjectData.class);
        DomainFolder root = mock(DomainFolder.class);
        DomainFolder created = mock(DomainFolder.class);

        when(provider.getProject()).thenReturn(project);
        when(project.getProjectData()).thenReturn(projectData);
        when(projectData.getRootFolder()).thenReturn(root);
        when(root.getFolder("firmware")).thenReturn(null);
        when(root.createFolder("firmware")).thenReturn(created);
        when(created.getPathname()).thenReturn("/firmware");

        ProgramScriptService svc =
            new ProgramScriptService(provider, new NoopThreadingStrategy());
        Response r = svc.createFolder("/firmware", "");

        assertTrue(r instanceof Response.Ok);
        verify(root).createFolder("firmware");
    }

    public void testHeadlessDeleteFileClosesThroughProviderBeforeDelete() throws Exception {
        ProgramProvider provider = mock(ProgramProvider.class);
        Project project = mock(Project.class);
        ProjectData projectData = mock(ProjectData.class);
        DomainFile domainFile = mock(DomainFile.class);
        Program program = mock(Program.class);

        when(provider.getProject()).thenReturn(project);
        when(project.getProjectData()).thenReturn(projectData);
        when(projectData.getFile("/probe")).thenReturn(domainFile);
        when(provider.getAllOpenPrograms()).thenReturn(new Program[]{program});
        when(program.getDomainFile()).thenReturn(domainFile);
        when(domainFile.getPathname()).thenReturn("/probe");
        when(provider.closeProgram(program)).thenReturn(true);

        ProgramScriptService svc =
            new ProgramScriptService(provider, new NoopThreadingStrategy());
        Response r = svc.deleteFile("/probe");

        assertTrue(r instanceof Response.Ok);
        verify(provider).closeProgram(program);
        verify(domainFile).delete();
    }

    public void testRunScriptInlineGatedByDefault() {
        if (!SecurityConfig.getInstance().areScriptsAllowed()) {
            Response r = scripts.runScriptInline("System.out.println(1);", "", "");
            assertTrue(r instanceof Response.Err);
            assertTrue(((Response.Err) r).message().contains("Script execution disabled"));
        }
    }
}
