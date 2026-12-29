package com.xebyte.core;

import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.nio.file.Path;
import static com.xebyte.core.FunctionNavigationTest.*;

/** Create a disposable editor.gpr for Control Panel acceptance. Never reuse a populated root. */
public final class EditorProjectFixture {
    private EditorProjectFixture() {}

    private static Path emptyRoot(String name) throws Exception {
        String env = System.getenv(name);
        if (env == null || env.isBlank()) throw new IllegalArgumentException(name + " required");
        var root = Path.of(env).toRealPath();
        try (var files = Files.list(root)) {
            if (files.findAny().isPresent()) throw new IllegalArgumentException(name + " must be empty");
        }
        return root;
    }

    public static void main(String[] args) throws Exception {
        Path projects = emptyRoot("GHIDRA_MCP_PROJECT_ROOT");
        Path files = emptyRoot("GHIDRA_MCP_FILE_ROOT");
        if (projects.equals(files)) throw new IllegalArgumentException("Separate fixture roots required");
        DirectCallRecoveryTest.initializeGhidra();
        var project = GhidraProject.createProject(projects.toString(), "editor", false);
        project.setDeleteOnClose(false);
        var provider = new HeadlessProgramProvider(project.getProject());
        try {
            var origin = load(provider, files, "/Boot",
                    "ffd0c3" + "90".repeat(13) + "e80b000000e806000000c3" + "90".repeat(5) + "c3");
            var target = load(provider, files, "/Library", "90c3");
            var src = function(origin, "ReadClock", 0, 3);
            var dst = function(target, "ReadTicks", 1, 1);
            function(origin, "ReadTemperature", 32, 1);
            function(origin, "CollectReadings", 16, 11);
            int tx = target.startTransaction("Export fixture function");
            try { target.getSymbolTable().addExternalEntryPoint(dst.getEntryPoint()); }
            finally { target.endTransaction(tx, true); }
            tx = origin.startTransaction("Import fixture function");
            try {
                var location = origin.getExternalManager().addExtFunction("clock", "ReadTicks", null, SourceType.IMPORTED);
                origin.getReferenceManager().addExternalReference(src.getEntryPoint(), 0, location,
                        SourceType.USER_DEFINED, RefType.COMPUTED_CALL);
                origin.getExternalManager().setExternalPath("clock", target.getDomainFile().getPathname(), true);
            } finally { origin.endTransaction(tx, true); }
            for (var program : new Program[] {origin, target}) {
                var path = program.getDomainFile().getPathname();
                var result = new ProgramScriptService(provider, null).saveCurrentProgram(path);
                if (!(result instanceof Response.Ok)) throw new IllegalStateException(result.toJson());
                System.out.println("Saved " + path);
            }
        } finally {
            provider.closeAllPrograms();
            project.close();
        }
    }
}
