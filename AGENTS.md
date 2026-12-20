# AGENTS.md — ghidra-mcp Project

You are a coding agent working on **ghidra-mcp**, a Model Context Protocol server that bridges Ghidra's reverse engineering capabilities with AI tools.

## Project Context

- **Repo**: https://github.com/KobaProduction/ghidra-mcp
- **Version**: 7.0.0
- **Language** Java 21

## Directory Structure

- `src/main/java/com/xebyte/mcp` contains standalone stdio and Streamable HTTP transports.
- `src/main/java/com/xebyte/headless` and `core` provide native Ghidra APIs.
- `src/test/java` contains unit tests and isolated engine integration tests.
- `tests/endpoints.json` describes the combined route inventory.

## Current Priorities

1. Maintain headless server parity with GUI plugin endpoints
2. Keep `tests/endpoints.json` in sync with Java endpoint registrations
3. Maintain CI/CD pipeline health
4. Community PR reviews

## Native capability integration boundary

For Briareus integration, expose existing Ghidra APIs and installed extension
capabilities through reliable MCP contracts. The acceptance target is usable
native operations, accurate evidence, explicit unresolved results, and
persistence/readback, not perfect recovery of a particular binary. Do not build
a parallel analyzer, board-specific recovery algorithm or second analysis
database, or change live Ghidra settings to obtain expected counts. Native
algorithm limitations belong to a separate engine-development task. Preserve
existing evidence adapters and fix actual adapter defects; do not disguise
missing MCP operations as upstream limitations.

The integration requirements and owner decision are recorded in Briareus
issues #576/#572/#574 and its analysis owner guide.

## Build and verification

Set `GHIDRA_INSTALL_DIR` to an unpacked Ghidra installation. Use JDK 21 and the Gradle wrapper.
Run focused checks during development and `./gradlew engineTest mcpJar buildExtension` before committing.
Use `gradlew.bat` on Windows. The live test starts its own loopback JVM with temporary project roots.
Keep the changelog current. Use a linked worktree and respect publication instructions.
Keep project-specific profiles and firmware out of engine startup and CI. The Briareus Rust Hand owns project routing.

## Project-session lifecycle

Headless project routing separates persistent project state from session-local open-program handles.

- A project being present and healthy does **not** mean any program is currently open in its worker session.
- Idle project sessions may be auto-released. The default timeout is 900 seconds unless deployment settings override it. Releasing a session closes the worker's open-program handles; it does not delete the project or its saved analysis.
- If an operation returns `Program not found` or `No program loaded`, do not infer project corruption. First inspect the project session, list project files, and reopen the required program with `load_program_from_project` / `open_program` using its project path.
- If the project session itself is not active, reacquire/open the project first; the router will assign an eligible idle worker.
- Only treat a program as missing or damaged after confirming that its project file is absent or fails to open with a concrete backend diagnostic.
- Worker count is capacity, not project ownership. A worker may serve a project session and later be reused after release. Do not assume one permanent worker per repository/project unless an explicit affinity feature is added.
- Prefer explicit recovery guidance over hidden auto-open behavior. Automatic program reopen may be added as a convenience, but it must preserve unambiguous project-path selection and must not hide real open/import failures.
