package com.xebyte.headless;

import com.xebyte.core.*;
import ghidra.program.model.listing.Program;
import ghidra.framework.model.ProjectLocator;
import ghidra.util.Msg;

import java.io.File;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Program and project management endpoints for headless mode.
 * Only passed to AnnotationScanner in GhidraMCPHeadlessServer,
 * so this category is absent from the GUI plugin schema.
 */
@McpToolGroup(value = "headless", description = "Headless server program management (no GUI required)")
public class HeadlessManagementService {

    private static final String DEFAULT_PROJECT_ROOT = "/projects";
    private static final String DEFAULT_EXPORT_ROOT = "/artifacts/exports";

    private final HeadlessProgramProvider programProvider;
    private final GhidraServerManager serverManager;
    private final ArtifactStageStore artifactStageStore;
    // One bounded, immutable, source-specific enumeration; no Ghidra handles.
    private volatile FirmwareContainerInventory.Snapshot preparedFirmware;
    private volatile FirmwareExistingBinding.Plan preparedExisting;

    public HeadlessManagementService(HeadlessProgramProvider programProvider,
                                     GhidraServerManager serverManager) {
        this.programProvider = programProvider;
        this.serverManager = serverManager;
        ArtifactStageStore stageStore = null;
        try {
            stageStore = ArtifactStageStore.fromSecurityConfig();
        } catch (Exception e) {
            Msg.warn(this, "Artifact staging unavailable: " + e.getMessage());
        }
        this.artifactStageStore = stageStore;
    }

    // ========================================================================
    // Storage diagnostics
    // ========================================================================


    @McpTool(path = "/get_storage_info",
            description = "Report configured artifact/project/script roots and whether they are present and writable. "
                + "Local project storage is independent from Ghidra Server credentials.",
            category = "headless")
    public Response getStorageInfo() {
        SecurityConfig security = SecurityConfig.getInstance();
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("file_root", storageRootInfo(security.getFileRoot()));
        info.put("project_root", storageRootInfo(
            security.getProjectRoot() == null ? DEFAULT_PROJECT_ROOT : security.getProjectRoot()));
        info.put("script_root", storageRootInfo(security.getScriptRoot()));
        info.put("local_projects_require_server", false);
        return Response.ok(info);
    }

    private static Map<String, Object> storageRootInfo(String path) {
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("path", path == null ? "" : path);
        if (path == null || path.isEmpty()) {
            info.put("configured", false);
            info.put("exists", false);
            info.put("writable", false);
            return info;
        }
        File file = new File(path);
        info.put("configured", true);
        info.put("exists", file.isDirectory());
        info.put("writable", file.isDirectory() && file.canWrite());
        return info;
    }

    // ========================================================================
    // Internal artifact staging
    // ========================================================================

    private ArtifactStageStore requireArtifactStageStore() {
        if (artifactStageStore == null) {
            throw new IllegalStateException(
                "artifact staging unavailable; configure GHIDRA_MCP_FILE_ROOT");
        }
        return artifactStageStore;
    }

    @McpTool(path = "/artifact_stage_begin", method = "POST",
            description = "Begin an internal chunked artifact transfer into Ghidra-local staging. "
                + "This is intended for trusted orchestrators; callers should import the returned "
                + "staged path and then cancel the stage to delete temporary bytes.",
            category = "headless")
    public Response artifactStageBegin(
            @Param(value = "name", source = ParamSource.BODY,
                description = "Plain artifact filename used as the staged basename.") String name,
            @Param(value = "size_bytes", source = ParamSource.BODY,
                description = "Exact artifact size in bytes.") long sizeBytes,
            @Param(value = "sha256", source = ParamSource.BODY, defaultValue = "",
                description = "Optional expected SHA-256 digest.") String sha256) {
        try {
            return Response.ok(requireArtifactStageStore().begin(name, sizeBytes, sha256));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        }
    }

    @McpTool(path = "/artifact_stage_write", method = "POST",
            description = "Append one base64-encoded binary chunk at the exact next offset of an internal artifact stage.",
            category = "headless")
    public Response artifactStageWrite(
            @Param(value = "stage_id", source = ParamSource.BODY) String stageId,
            @Param(value = "offset", source = ParamSource.BODY) long offset,
            @Param(value = "data_base64", source = ParamSource.BODY) String dataBase64) {
        try {
            return Response.ok(requireArtifactStageStore().write(stageId, offset, dataBase64));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        }
    }

    @McpTool(path = "/artifact_stage_finish", method = "POST",
            description = "Verify size/SHA-256 and commit an internal artifact stage. "
                + "Returns the Ghidra-local filesystem path for immediate import.",
            category = "headless")
    public Response artifactStageFinish(
            @Param(value = "stage_id", source = ParamSource.BODY) String stageId) {
        try {
            return Response.ok(requireArtifactStageStore().finish(stageId));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        }
    }

    @McpTool(path = "/artifact_file_delete", method = "POST",
            description = "Delete one file under GHIDRA_MCP_FILE_ROOT after a trusted "
                + "orchestrator has copied it out. Project storage is outside this root.",
            category = "headless")
    public Response artifactFileDelete(
            @Param(value = "path", source = ParamSource.BODY) String path) {
        try {
            return Response.ok(requireArtifactStageStore().deleteFile(path));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        }
    }

    @McpTool(path = "/artifact_file_read", method = "POST",
            description = "Read one file under GHIDRA_MCP_FILE_ROOT in bounded base64 chunks. "
                + "Intended for trusted orchestrators copying exports out of the isolated "
                + "Ghidra artifact area without exposing project storage.",
            category = "headless")
    public Response artifactFileRead(
            @Param(value = "path", source = ParamSource.BODY) String path,
            @Param(value = "offset", source = ParamSource.BODY, defaultValue = "0") long offset,
            @Param(value = "length", source = ParamSource.BODY, defaultValue = "1048576") int length) {
        try {
            return Response.ok(requireArtifactStageStore().readFile(path, offset, length));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        }
    }

    @McpTool(path = "/artifact_stage_cancel", method = "POST",
            description = "Delete one internal artifact stage and all of its temporary bytes.",
            category = "headless")
    public Response artifactStageCancel(
            @Param(value = "stage_id", source = ParamSource.BODY) String stageId) {
        try {
            return Response.ok(requireArtifactStageStore().cancel(stageId));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        } finally {
            clearPreparedFirmware();
        }
    }

    private void clearPreparedFirmware() {
        var previous = preparedFirmware;
        preparedFirmware = null;
        preparedExisting = null;
        if (previous != null) previous.releaseSections();
    }

    @McpTool(path = "/inventory_firmware_container", method = "POST",
            description = "Read native FV executable-section provenance and DEPEX from an approved staged firmware artifact. Does not import programs or establish complete corpus coverage.",
            category = "headless")
    public Response inventoryFirmwareContainer(
            @Param(value = "file_path", source = ParamSource.BODY) String filePath,
            @Param(value = "sha256", source = ParamSource.BODY) String sha256) {
        if (filePath == null || filePath.isBlank() || SecurityConfig.getInstance().getFileRoot() == null
                || SecurityConfig.getInstance().getFileRoot().isBlank())
            return Response.err("Configured file root and staged path required");
        File file = resolveWithinRootOrLog(filePath, "/inventory_firmware_container");
        if (file == null) return Response.err(FILE_ROOT_DENY);
        clearPreparedFirmware();
        try {
            var prepared = FirmwareContainerInventory.prepare(file, sha256);
            preparedFirmware = prepared;
            return Response.ok(prepared.inventory());
        } catch (Exception e) { return Response.err("Native firmware inventory failed: " + e.getMessage()); }
    }

    @McpTool(path = "/import_firmware_section", method = "POST",
            description = "Import one exact native PE or TE firmware section with verified source and section digests, persistent provenance and readback. No raw fallback or overwrite.",
            category = "headless")
    public Response importFirmwareSection(
            @Param(value = "file_path", source = ParamSource.BODY) String filePath,
            @Param(value = "sha256", source = ParamSource.BODY) String sha256,
            @Param(value = "section_path", source = ParamSource.BODY) String sectionPath,
            @Param(value = "section_sha256", source = ParamSource.BODY) String sectionSha) {
        if (filePath == null || filePath.isBlank() || SecurityConfig.getInstance().getFileRoot() == null
                || SecurityConfig.getInstance().getFileRoot().isBlank())
            return Response.err("Configured file root and staged path required");
        File file = resolveWithinRootOrLog(filePath, "/import_firmware_section");
        if (file == null) return Response.err(FILE_ROOT_DENY);
        try { return Response.ok(FirmwareContainerInventory.importSection(programProvider,file,sha256,sectionPath,sectionSha,preparedFirmware)); }
        catch (Exception e) { return Response.err("Native firmware section import failed: " + e.getMessage()); }
    }

    @McpTool(path = "/match_firmware_existing", method = "POST",
            description = "Preflight an exact saved firmware folder against prepared native source sections and original FileBytes. No mutations.",
            category = "headless")
    public Response matchFirmwareExisting(
            @Param(value = "file_path", source = ParamSource.BODY) String filePath,
            @Param(value = "sha256", source = ParamSource.BODY) String sha,
            @Param(value = "folder", source = ParamSource.BODY) String folder) {
        preparedExisting=null;
        if(filePath==null || filePath.isBlank() || SecurityConfig.getInstance().getFileRoot()==null ||
            SecurityConfig.getInstance().getFileRoot().isBlank()) return Response.err("Configured file root and staged path required");
        File file=resolveWithinRootOrLog(filePath,"/match_firmware_existing");
        if(file==null)return Response.err(FILE_ROOT_DENY);
        try {
            var snapshot = preparedFirmware;
            if (snapshot != null) snapshot.releaseSections();
            var plan=FirmwareExistingBinding.prepare(programProvider,file,sha,folder,snapshot);
            preparedExisting=plan;
            return Response.ok(plan.describe());
        } catch(Exception e) {return Response.err("Existing firmware preflight failed: "+e.getMessage());}
    }

    @McpTool(path = "/bind_firmware_existing_section", method = "POST",
            description = "Bind one exactly matched existing saved program to verified native firmware provenance without importing or replacing analysis. Optional repair_compact_pe_mappings restores only a verified compact PE32 uninitialized block and invalidates the analyzed flag.",
            category = "headless")
    public Response bindFirmwareExistingSection(
            @Param(value = "file_path", source = ParamSource.BODY) String filePath,
            @Param(value = "sha256", source = ParamSource.BODY) String sha,
            @Param(value = "section_path", source = ParamSource.BODY) String section,
            @Param(value = "section_sha256", source = ParamSource.BODY) String sectionSha,
            @Param(value = "program_path", source = ParamSource.BODY) String path,
            @Param(value = "domain_file_id", source = ParamSource.BODY) String fileId,
            @Param(value = "repair_compact_pe_mappings", source = ParamSource.BODY, defaultValue = "false") boolean repairCompactPeMappings) {
        if(filePath==null || filePath.isBlank() || SecurityConfig.getInstance().getFileRoot()==null ||
            SecurityConfig.getInstance().getFileRoot().isBlank())return Response.err("Configured file root and staged path required");
        File file=resolveWithinRootOrLog(filePath,"/bind_firmware_existing_section");
        if(file==null)return Response.err(FILE_ROOT_DENY);
        try {return Response.ok(FirmwareExistingBinding.bind(programProvider,file,sha,section,sectionSha,path,fileId,preparedExisting,repairCompactPeMappings));}
        catch(Exception e){return Response.err("Existing firmware provenance binding failed: "+e.getMessage());}
    }

    // ========================================================================
    // Program management
    // ========================================================================

    @McpTool(path = "/load_program", method = "POST",
            description = "Load a binary file into the headless server for analysis. "
                + "For raw firmware (no recognizable header), pass `language` (e.g. 'ARM:LE:32:Cortex') "
                + "and optionally `compiler_spec` (e.g. 'default'); the file is then imported as raw binary "
                + "with the requested processor. When `language` is omitted, the loader auto-detects the format.",
            category = "headless")
    public Response loadProgram(
            @Param(value = "file", source = ParamSource.BODY, description = "Absolute path to the binary file") String filePath,
            @Param(value = "language", source = ParamSource.BODY, defaultValue = "",
                description = "Optional Ghidra language ID for raw binaries (e.g. 'ARM:LE:32:Cortex', 'x86:LE:64:default'). Leave empty to auto-detect.") String languageId,
            @Param(value = "compiler_spec", source = ParamSource.BODY, defaultValue = "",
                description = "Optional compiler-spec ID (e.g. 'default', 'gcc', 'windows'). Only consulted when `language` is set; falls back to the language default when empty.") String compilerSpecId) {
        if (filePath == null || filePath.isEmpty()) {
            return Response.err("file path required");
        }
        // Enforce the GHIDRA_MCP_FILE_ROOT allow-list before touching the disk.
        // resolveWithinFileRoot canonicalizes the path (resolving symlinks and
        // `..`) and returns null when a root is configured and the path escapes
        // it; with no root configured it returns the canonical path unchanged.
        // filePath is non-null here, so a null result means "outside the root".
        SecurityConfig security = SecurityConfig.getInstance();
        Path resolved = security.resolveWithinFileRoot(filePath);
        if (resolved == null) {
            // Log the configured root server-side for the operator, but keep it
            // out of the client response so we don't disclose the filesystem
            // layout to the (untrusted) caller.
            Msg.warn(this, "Rejected /load_program for '" + filePath
                + "': outside configured GHIDRA_MCP_FILE_ROOT ("
                + security.getFileRoot() + ")");
            return Response.err("Access denied: path is outside the configured file root");
        }
        File file = resolved.toFile();
        if (!file.exists()) {
            return Response.err("File not found: " + filePath);
        }
        // Normalize once so the provider call and the error messages all use the
        // same trimmed values (a doc-copied " ARM:LE:32:Cortex " otherwise passes
        // the non-empty check but fails lookup with a confusing message).
        String normalizedLanguageId = (languageId == null) ? "" : languageId.trim();
        String normalizedCompilerSpecId = (compilerSpecId == null) ? "" : compilerSpecId.trim();
        boolean hasLanguage = !normalizedLanguageId.isEmpty();
        Program program = hasLanguage
            ? programProvider.loadProgramFromFileWithLanguage(file, normalizedLanguageId, normalizedCompilerSpecId)
            : programProvider.loadProgramFromFile(file);
        if (program != null) {
            String langOut = program.getLanguageID() != null
                ? program.getLanguageID().getIdAsString() : "";
            return Response.ok(JsonHelper.mapOf(
                "success", true,
                "program", program.getName(),
                "language", langOut));
        }
        if (hasLanguage) {
            return Response.err("Failed to load program with language '" + normalizedLanguageId
                + "' from: " + filePath);
        }
        return Response.err("Failed to load program from: " + filePath
            + " (auto-detect failed; for raw firmware pass `language`, e.g. 'ARM:LE:32:Cortex')");
    }

    /**
     * Resolve a caller-supplied filesystem path against {@code GHIDRA_MCP_FILE_ROOT},
     * matching the containment {@link #loadProgram} already applies. Returns the
     * canonical {@link File} when allowed, or {@code null} (after a server-side
     * log that keeps the configured root out of the client response) when a root
     * is configured and the path escapes it. With no root set the path is
     * returned canonicalized — pre-v5.4.1 behavior, so general users are
     * unaffected.
     */
    private File resolveWithinRootOrLog(String userPath, String endpoint) {
        SecurityConfig security = SecurityConfig.getInstance();
        Path resolved = security.resolveWithinFileRoot(userPath);
        if (resolved == null) {
            Msg.warn(this, "Rejected " + endpoint + " for '" + userPath
                + "': outside configured GHIDRA_MCP_FILE_ROOT (" + security.getFileRoot() + ")");
            return null;
        }
        return resolved.toFile();
    }

    private static final String FILE_ROOT_DENY =
        "Access denied: path is outside the configured file root";

    // ========================================================================
    // Project management
    // ========================================================================

    @McpTool(path = "/rename_project", method = "POST",
            description = "Rename a closed local project in the same directory without overwriting existing files.",
            category = "headless")
    public Response renameProject(
            @Param(value = "projectPath", source = ParamSource.BODY) String projectPath,
            @Param(value = "newName", source = ParamSource.BODY) String newName) {
        SecurityConfig security = SecurityConfig.getInstance();
        if (programProvider.hasProject() || security.getProjectRoot() == null) {
            return Response.err("Rename requires an idle worker and configured project root");
        }
        if (projectPath == null || newName == null || security.resolveWithinProjectRoot(projectPath) == null) {
            return Response.err("Invalid project path or name");
        }
        try {
            Path path = ProjectRename.rename(Path.of(security.getProjectRoot()), Path.of(projectPath), newName);
            return Response.ok(JsonHelper.mapOf("success", true, "name", newName, "project_path", path.toString()));
        } catch (java.io.IOException | IllegalArgumentException e) {
            return Response.err("Project rename failed: " + e.getMessage());
        }
    }

    @McpTool(path = "/create_project", method = "POST",
            description = "Create and open a local Ghidra project. Shared Ghidra Server credentials are not required.",
            category = "headless")
    public Response createProject(
            @Param(value = "parentDir", source = ParamSource.BODY, defaultValue = "",
                description = "Optional project parent. Empty uses GHIDRA_MCP_PROJECT_ROOT (/projects in Docker).") String parentDir,
            @Param(value = "name", source = ParamSource.BODY, description = "Plain project name.") String name) {
        if (name == null || name.isEmpty()) return Response.err("name required");
        String invalid = HeadlessPaths.validateFilename(name);
        if (invalid != null) return Response.err("invalid project name: " + invalid);

        SecurityConfig security = SecurityConfig.getInstance();
        String configuredRoot = security.getProjectRoot();
        String requested = (parentDir == null || parentDir.isEmpty())
                ? (configuredRoot == null ? DEFAULT_PROJECT_ROOT : configuredRoot)
                : parentDir;
        Path resolved = security.resolveWithinProjectRoot(requested);
        if (resolved == null) return Response.err("Access denied: path is outside the configured project root");
        File parent = resolved.toFile();
        if (!parent.exists() && !parent.mkdirs() && !parent.isDirectory()) {
            return Response.err("Could not create project parent: " + parent.getAbsolutePath());
        }
        if (!parent.isDirectory() || !parent.canWrite()) {
            return Response.err("Project parent is not a writable directory: " + parent.getAbsolutePath());
        }

        try {
            boolean ok = programProvider.createProject(parent.getAbsolutePath(), name);
            if (!ok) return Response.err("Failed to create project");
            ProjectLocator locator = new ProjectLocator(parent.getAbsolutePath(), name);
            return Response.ok(JsonHelper.mapOf(
                "success", true,
                "name", name,
                "project_path", locator.getMarkerFile().getAbsolutePath(),
                "project_storage_dir", locator.getProjectDir().getAbsolutePath(),
                "server_required", false));
        } catch (Exception e) {
            return Response.err(e.getMessage());
        }
    }

    @McpTool(path = "/open_project", method = "POST", description = "Open an existing Ghidra project (.gpr file or directory)", category = "headless")
    public Response openProject(
            @Param(value = "path", source = ParamSource.BODY) String projectPath) {
        if (projectPath == null || projectPath.isEmpty()) {
            return Response.err("Project path required");
        }
        SecurityConfig security = SecurityConfig.getInstance();
        Path resolvedProject = security.resolveWithinProjectRoot(projectPath);
        if (resolvedProject == null) {
            return Response.err("Access denied: path is outside the configured project root");
        }
        projectPath = resolvedProject.toString();
        boolean success = programProvider.openProject(projectPath);
        if (success) {
            return Response.ok(JsonHelper.mapOf("success", true, "project", programProvider.getProjectName()));
        }
        return Response.err("Failed to open project: " + projectPath);
    }

    @McpTool(path = "/close_project", method = "POST", description = "Close the currently open project", category = "headless")
    public Response closeProject() {
        if (!programProvider.hasProject()) {
            return Response.err("No project currently open");
        }
        String projectName = programProvider.getProjectName();
        programProvider.closeProject();
        return Response.ok(JsonHelper.mapOf("success", true, "closed", projectName));
    }

    @McpTool(path = "/load_program_from_project", method = "POST", description = "Load a program from the open project. Returns structured diagnostics on failure (available paths, server-binding state) so the operator can tell server-side-checkout-but-not-shared from path-typo from server-unreachable. See discussion #119.", category = "headless")
    public Response loadProgramFromProject(
            @Param(value = "path", source = ParamSource.BODY, description = "Program path within the project") String programPath) {
        if (programPath == null || programPath.isEmpty()) {
            return Response.err("Program path required");
        }
        if (!programProvider.hasProject()) {
            return Response.err("No project open. Call /open_project first.");
        }

        HeadlessProgramProvider.ProgramLoadResult res =
            programProvider.loadProgramFromProjectDetailed(programPath);

        if (res.success) {
            Map<String, Object> ok = new LinkedHashMap<>();
            ok.put("success", true);
            ok.put("program", res.program.getName());
            ok.put("path", programPath);
            return Response.ok(ok);
        }

        // Structured failure — exposed so a Docker-headless user can tell
        // "wrong path" from "project not bound to server" from "server
        // unreachable" without needing to read Ghidra logs in the container.
        Map<String, Object> diagnostics = new LinkedHashMap<>();
        diagnostics.put("project_open", true);
        diagnostics.put("project_name", programProvider.getProjectName());
        HeadlessProgramProvider.ServerBindingInfo binding = programProvider.getProjectServerInfo();
        if (binding != null) {
            diagnostics.put("project_server_bound", binding.serverBound);
            if (binding.serverBound) {
                diagnostics.put("server", binding.serverInfo);
                diagnostics.put("server_repo", binding.repoName);
            }
        }
        if (res.availablePaths != null) {
            diagnostics.put("available_program_paths", res.availablePaths);
        }
        if (res.serverHint != null && !res.serverHint.isEmpty()) {
            diagnostics.put("suggestion", res.serverHint);
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", false);
        body.put("error", res.error);
        body.put("requested_path", programPath);
        body.put("diagnostics", diagnostics);
        return Response.ok(body);
    }

    @McpTool(path = "/checkin_program", method = "POST", description = "Check a program back in to the shared Ghidra Server as a new version (the write-back path GhidraServerManager.checkinFile can't provide — see #119). Requires a shared (server-bound) project opened via /open_project and the file checked out. Saves pending edits and releases the open program first so keep_checked_out=false can actually drop the server checkout. Returns version_before/version/version_bumped.", category = "headless")
    public Response checkinProgram(
            @Param(value = "path", source = ParamSource.BODY, description = "Project path of the file (e.g. '/scratch/writetest'); empty uses the current program") String path,
            @Param(value = "comment", source = ParamSource.BODY, description = "Checkin comment") String comment,
            @Param(value = "keep_checked_out", source = ParamSource.BODY, defaultValue = "false", description = "Keep the file checked out after the new version lands") boolean keepCheckedOut) {
        if (!programProvider.hasProject()) {
            return Response.err("No project open. Call /open_project first.");
        }
        Map<String, Object> res = programProvider.checkinProgram(path, comment, keepCheckedOut);
        return Response.ok(res);
    }

    @McpTool(path = "/get_project_info", description = "Get info about the currently open project, including server-binding state. A shared (server-bound) project is required for /server/version_control/checkout to deliver content the headless can open; if `project_server_bound` is false, the open project is local-only.", category = "headless")
    public Response getProjectInfo() {
        if (!programProvider.hasProject()) {
            return Response.ok(JsonHelper.mapOf("has_project", false));
        }
        List<HeadlessProgramProvider.ProjectFileInfo> files = programProvider.listProjectFiles();
        int programCount = (int) files.stream().filter(f -> "Program".equals(f.contentType)).count();

        Map<String, Object> info = new LinkedHashMap<>();
        info.put("has_project", true);
        info.put("project_name", programProvider.getProjectName());
        info.put("file_count", files.size());
        info.put("program_count", programCount);

        // Server-binding visibility (#119) — lets the operator confirm at
        // a glance whether checkout flows will actually deliver content
        // their /load_program_from_project can pick up.
        HeadlessProgramProvider.ServerBindingInfo binding = programProvider.getProjectServerInfo();
        if (binding != null) {
            info.put("project_server_bound", binding.serverBound);
            if (binding.serverBound) {
                info.put("server", binding.serverInfo);
                info.put("server_repo", binding.repoName);
            }
        }
        return Response.ok(info);
    }

    // ========================================================================
    // GZF export / import
    // ========================================================================

    @McpTool(path = "/export_program", method = "POST",
            description = "Export a program to a GZF (Ghidra packed-database) file on disk. The resulting .gzf "
                + "can be imported into any Ghidra GUI (File \u2192 Import) or back into a project via "
                + "/import_program. Resolution order: (1) the in-memory program with that name (captures live "
                + "analyst edits); (2) a DomainFile in the open project (on-disk state). Output is written to "
                + "`output_dir/output_name` (defaults: /artifacts/exports and `<program>.gzf`). Refuses to overwrite "
                + "an existing file.",
            category = "headless")
    public Response exportProgram(
            @Param(value = "program_name", source = ParamSource.BODY,
                description = "Program name or project path (e.g. 'myprog' or '/myprog').") String programName,
            @Param(value = "output_dir", source = ParamSource.BODY, defaultValue = "/artifacts/exports",
                description = "Directory the .gzf will be written to. Must already exist.") String outputDir,
            @Param(value = "output_name", source = ParamSource.BODY, defaultValue = "",
                description = "Output file name. Defaults to `<program>.gzf`. `.gzf` is appended if missing.") String outputName) {
        if (programName == null || programName.isEmpty()) {
            return Response.err("program_name required");
        }
        String dirPath = (outputDir == null || outputDir.isEmpty()) ? "/artifacts/exports" : outputDir;
        File dir = resolveWithinRootOrLog(dirPath, "/export_program");
        if (dir == null) return Response.err(FILE_ROOT_DENY);
        if (!dir.isDirectory()) {
            return Response.err("output_dir not a directory: " + dir.getAbsolutePath());
        }
        String name;
        if (outputName == null || outputName.isEmpty()) {
            name = HeadlessPaths.safeBasename(programName) + ".gzf";
        } else {
            String invalid = HeadlessPaths.validateFilename(outputName);
            if (invalid != null) {
                return Response.err("invalid output_name: " + invalid);
            }
            name = outputName;
        }
        if (!name.toLowerCase().endsWith(".gzf")) {
            name = name + ".gzf";
        }
        File out = new File(dir, name);
        if (!HeadlessPaths.isWithin(dir, out)) {
            return Response.err("output_name escapes output_dir: " + name);
        }

        HeadlessProgramProvider.ExportResult res = programProvider.exportProgramToGzf(programName, out);
        if (!res.success) {
            return Response.err(res.error);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("program", res.programName);
        body.put("path", res.outputPath);
        body.put("size_bytes", res.sizeBytes);
        body.put("content_type", "GZF");
        return Response.ok(body);
    }

    @McpTool(path = "/import_program", method = "POST",
            description = "Import a GZF (Ghidra packed-database) file into the open project. The GZF must already "
                + "exist on disk at `gzf_path` (typically staged on a shared volume by the orchestrator). Lands at "
                + "`target_folder/target_name` (defaults: `/` and the GZF basename sans `.gzf`). Set `overwrite=true` "
                + "to replace an existing program at the destination; otherwise the call fails on collision.",
            category = "headless")
    public Response importProgram(
            @Param(value = "gzf_path", source = ParamSource.BODY,
                description = "Absolute path to the .gzf file on disk.") String gzfPath,
            @Param(value = "target_folder", source = ParamSource.BODY, defaultValue = "/",
                description = "Destination folder in the project. Intermediate folders are created.") String targetFolder,
            @Param(value = "target_name", source = ParamSource.BODY, defaultValue = "",
                description = "Destination file name in the project. Defaults to the GZF basename sans `.gzf`.") String targetName,
            @Param(value = "overwrite", source = ParamSource.BODY, defaultValue = "false",
                description = "When true, delete any existing program at the destination before importing.") boolean overwrite) {
        if (gzfPath == null || gzfPath.isEmpty()) {
            return Response.err("gzf_path required");
        }
        File gzf = resolveWithinRootOrLog(gzfPath, "/import_program");
        if (gzf == null) return Response.err(FILE_ROOT_DENY);

        HeadlessProgramProvider.ImportResult res =
            programProvider.importProgramFromGzf(gzf, targetFolder, targetName, overwrite);
        if (!res.success) {
            return Response.err(res.error);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("project", programProvider.getProjectName());
        body.put("folder", res.folderPath);
        body.put("program", res.programName);
        body.put("content_type", res.contentType);
        return Response.ok(body);
    }

    // ========================================================================
    // GAR project archive / restore
    // ========================================================================

    @McpTool(path = "/archive_project", method = "POST",
            description = "Archive the currently open project to a Ghidra-native .gar file. The result can be "
                + "restored into any Ghidra GUI via File \u2192 Restore Project, or back into a headless instance "
                + "via /restore_project. Captures the entire project (all programs, folders, settings, "
                + "version-control metadata) \u2014 unlike /export_program which ships a single program as .gzf. "
                + "Output is written to `output_dir/output_name` (defaults: /artifacts/exports and `<project>.gar`). "
                + "Refuses to overwrite an existing file. Callers should /save_all_programs first to flush "
                + "pending in-memory edits.",
            category = "headless")
    public Response archiveProject(
            @Param(value = "output_dir", source = ParamSource.BODY, defaultValue = "/artifacts/exports",
                description = "Directory the .gar will be written to. Must already exist.") String outputDir,
            @Param(value = "output_name", source = ParamSource.BODY, defaultValue = "",
                description = "Output file name. Defaults to `<project>.gar`. `.gar` is appended if missing.") String outputName) {
        String dirPath = (outputDir == null || outputDir.isEmpty()) ? "/artifacts/exports" : outputDir;
        File dir = resolveWithinRootOrLog(dirPath, "/archive_project");
        if (dir == null) return Response.err(FILE_ROOT_DENY);
        if (!dir.isDirectory()) {
            return Response.err("output_dir not a directory: " + dir.getAbsolutePath());
        }
        String projectName = programProvider.getProjectName();
        String name;
        if (outputName == null || outputName.isEmpty()) {
            name = HeadlessPaths.safeBasename(projectName == null ? "project" : projectName) + ".gar";
        } else {
            String invalid = HeadlessPaths.validateFilename(outputName);
            if (invalid != null) {
                return Response.err("invalid output_name: " + invalid);
            }
            name = outputName;
        }
        if (!name.toLowerCase().endsWith(".gar")) {
            name = name + ".gar";
        }
        File out = new File(dir, name);
        if (!HeadlessPaths.isWithin(dir, out)) {
            return Response.err("output_name escapes output_dir: " + name);
        }

        HeadlessProgramProvider.ArchiveResult res = programProvider.archiveCurrentProject(out);
        if (!res.success) {
            return Response.err(res.error);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        body.put("project", res.projectName);
        body.put("path", res.outputPath);
        body.put("size_bytes", res.sizeBytes);
        body.put("content_type", "GAR");
        return Response.ok(body);
    }

    @McpTool(path = "/restore_project", method = "POST",
            description = "Restore a Ghidra .gar archive into a fresh on-disk project at `parent_dir/project_name`. "
                + "Closes any currently-open project first. The restored project is NOT re-opened automatically; "
                + "follow up with /open_project so owner reset and project bookkeeping run via the same code path "
                + "as a user-driven open. Fails loudly if the destination project already exists.",
            category = "headless")
    public Response restoreProject(
            @Param(value = "gar_path", source = ParamSource.BODY,
                description = "Absolute path to the .gar file on disk.") String garPath,
            @Param(value = "parent_dir", source = ParamSource.BODY, defaultValue = "",
                description = "Project parent; empty uses GHIDRA_MCP_PROJECT_ROOT (/projects in Docker).") String parentDir,
            @Param(value = "project_name", source = ParamSource.BODY,
                description = "Name of the new project to create from the archive.") String projectName) {
        if (garPath == null || garPath.isEmpty()) {
            return Response.err("gar_path required");
        }
        File gar = resolveWithinRootOrLog(garPath, "/restore_project");
        if (gar == null) return Response.err(FILE_ROOT_DENY);
        String invalid = HeadlessPaths.validateFilename(projectName);
        if (invalid != null) return Response.err("invalid project_name: " + invalid);

        SecurityConfig security = SecurityConfig.getInstance();
        String configuredRoot = security.getProjectRoot();
        String requestedParent = (parentDir == null || parentDir.isEmpty())
                ? (configuredRoot == null ? DEFAULT_PROJECT_ROOT : configuredRoot)
                : parentDir;
        Path resolvedParent = security.resolveWithinProjectRoot(requestedParent);
        if (resolvedParent == null) {
            return Response.err("Access denied: parent_dir is outside the configured project root");
        }
        File projectParent = resolvedParent.toFile();
        if (!projectParent.exists() && !projectParent.mkdirs() && !projectParent.isDirectory()) {
            return Response.err("Could not create parent_dir: " + projectParent.getAbsolutePath());
        }

        HeadlessProgramProvider.RestoreResult res =
            programProvider.restoreProject(gar, projectParent.getAbsolutePath(), projectName);
        if (!res.success) {
            return Response.err(res.error);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("success", true);
        ProjectLocator locator = new ProjectLocator(projectParent.getAbsolutePath(), projectName);
        body.put("project", res.projectName);
        body.put("project_path", locator.getMarkerFile().getAbsolutePath());
        body.put("project_storage_dir", res.projectDir);
        return Response.ok(body);
    }

    // ========================================================================
    // Server status
    // ========================================================================

    @McpTool(path = "/server/status", description = "Check headless server connection status", category = "headless")
    public Response serverStatus() {
        return Response.text(serverManager.getStatus());
    }
}
