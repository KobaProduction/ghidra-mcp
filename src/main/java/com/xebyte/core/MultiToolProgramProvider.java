package com.xebyte.core;

import ghidra.app.services.ProgramManager;
import ghidra.framework.model.Project;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;

import java.util.*;
import java.util.concurrent.atomic.AtomicReference;

/**
 * ProgramProvider that searches across all registered PluginTools AND
 * running CodeBrowser tools discovered via ToolManager.
 *
 * Used by ServerManager to aggregate programs from multiple CodeBrowser
 * windows within the same Ghidra JVM. Thread-safe.
 */
public class MultiToolProgramProvider implements ProgramProvider {

    private final Map<String, PluginTool> tools;
    private final AtomicReference<String> activeToolId;

    public MultiToolProgramProvider(Map<String, PluginTool> tools,
                                    AtomicReference<String> activeToolId) {
        this.tools = tools;
        this.activeToolId = activeToolId;
    }

    @Override
    public Project getProject() {
        PluginTool tool = getActiveTool();
        return tool == null ? null : tool.getProject();
    }

    private List<ProgramManager> findAllProgramManagers() {
        return findAllProgramManagers(getProject());
    }

    /** Collect managers only from the selected project, including CodeBrowsers
     * that did not register their own plugin. Never create or open a tool. */
    private List<ProgramManager> findAllProgramManagers(Project project) {
        if (project == null) return List.of();
        Set<PluginTool> candidates = new LinkedHashSet<>();
        PluginTool active = getActiveTool();
        if (active != null) candidates.add(active);
        candidates.addAll(tools.values());
        try {
            var manager = project.getToolManager();
            if (manager != null) Collections.addAll(candidates, manager.getRunningTools());
        } catch (IllegalStateException unavailable) {
            // The project may be closing while its CodeBrowsers are enumerated.
            return List.of();
        }
        List<ProgramManager> managers = new ArrayList<>();
        for (PluginTool candidate : candidates) {
            if (candidate.getProject() != project) continue;
            var pm = candidate.getService(ProgramManager.class);
            if (pm != null) managers.add(pm);
        }
        return managers;
    }

    private static boolean accessible(Project project, Program program) {
        if (program == null || program.isClosed()) return false;
        var file = program.getDomainFile();
        return file != null && project.getProjectLocator().equals(file.getProjectLocator())
                && SecurityConfig.getInstance().isPathInProjectScope(file.getPathname());
    }

    @Override
    public Program getCurrentProgram() {
        Project project = getProject();
        for (ProgramManager pm : findAllProgramManagers(project)) {
            Program p = pm.getCurrentProgram();
            if (accessible(project, p)) return p;
        }
        return null;
    }

    @Override
    public Program getProgram(String name) {
        if (name == null || name.trim().isEmpty()) return getCurrentProgram();
        String search = name.trim();
        if (search.startsWith("/")) return ServiceUtils.findOpenProgram(this, search);

        // Keep legacy name and substring resolution, but never choose a window
        // by iteration order when multiple handles match at the same priority.
        Program best = null;
        int rank = 0;
        boolean ambiguous = false;
        for (Program program : getAllOpenPrograms()) {
            int match = matchRank(program, search);
            if (match > rank) {
                best = program;
                rank = match;
                ambiguous = false;
            } else if (match == rank && match > 0) {
                ambiguous = true;
            }
        }
        return ambiguous ? null : best;
    }

    private static int matchRank(Program program, String search) {
        String actual = program.getName();
        if (actual.equalsIgnoreCase(search)) return 3;
        if (program.getDomainFile().getPathname().toLowerCase(Locale.ROOT)
                .contains(search.toLowerCase(Locale.ROOT))) return 2;
        int dot = actual.lastIndexOf('.');
        return dot > 0 && actual.substring(0, dot).equalsIgnoreCase(search) ? 1 : 0;
    }

    @Override
    public Program[] getAllOpenPrograms() {
        Project project = getProject();
        Set<Program> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        for (ProgramManager pm : findAllProgramManagers(project)) {
            for (Program program : pm.getAllOpenPrograms()) {
                if (accessible(project, program)) seen.add(program);
            }
        }
        return seen.toArray(new Program[0]);
    }

    @Override
    public void setCurrentProgram(Program program) {
        for (ProgramManager pm : findAllProgramManagers()) {
            for (Program prog : pm.getAllOpenPrograms()) {
                if (prog == program) {
                    pm.setCurrentProgram(program);
                    return;
                }
            }
        }
    }

    /**
     * Find a ProgramManager from any registered or running tool.
     */
    public ProgramManager findProgramManager() {
        List<ProgramManager> managers = findAllProgramManagers();
        return managers.isEmpty() ? null : managers.get(0);
    }

    /**
     * Close every open instance of the program at the given project path.
     */
    public boolean closeProgramByPath(String path) {
        boolean closed = false;
        if (path == null || path.trim().isEmpty()) {
            return false;
        }
        Project project = getProject();
        for (ProgramManager pm : findAllProgramManagers(project)) {
            for (Program prog : pm.getAllOpenPrograms()) {
                if (accessible(project, prog) && prog.getDomainFile().getPathname().equals(path.trim())) {
                    // ignoreChanges=true: this exists to make way for a delete
                    // (see callers), so there is nothing to save for. Passing
                    // false would let Ghidra fall back to its own interactive
                    // "Save changes?" dialog, which blocks the Swing event
                    // thread -- and with it every other MCP request -- until a
                    // human dismisses it.
                    pm.closeProgram(prog, true);
                    closed = true;
                }
            }
        }
        return closed;
    }

    /**
     * Get the currently active PluginTool.
     */
    public PluginTool getActiveTool() {
        String id = activeToolId.get();
        // ServerManager selects a replacement when a tool deregisters. Fail
        // closed during the handover rather than guessing another project.
        return id == null ? null : tools.get(id);
    }
}
