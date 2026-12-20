# Ghidra MCP

This fork provides a Java 21 Ghidra extension, a headless engine and a standalone MCP client transport. Briareus runs the Java engine behind Ghidra Hand. The Rust Hand owns worker leases, transfers, managed jobs and the public native catalog. Analyzer-G projects that catalog into its command vocabulary.

## Build and run

Set `JAVA_HOME` to a JDK 21 installation and `GHIDRA_INSTALL_DIR` to the unpacked Ghidra directory. Use `gradlew.bat` on Windows.

```sh
./gradlew engineTest mcpJar buildExtension
java -jar build/libs/ghidra-mcp-stdio.jar
```

Install the ZIP from `build/distributions` using File > Install Extensions in Ghidra, restart, enable the plugin and start its server. The standalone JAR also works with a headless engine. Configure the MCP client to launch the JAR over stdio as shown in [.mcp.json](.mcp.json). Use an absolute JAR path when the client starts in another directory.

- `GHIDRA_MCP_URL` selects one engine, defaulting to `http://127.0.0.1:8089`.
- Set `GHIDRA_MCP_AUTH_TOKEN` on both sides for an authenticated engine. Keep credentials outside the repository.
- `GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS=1` requires explicit program arguments for operations with selectors.
- `java -jar build/libs/ghidra-mcp-stdio.jar --transport streamable-http` starts a stateless JSON endpoint at `http://127.0.0.1:8081/mcp`. Set `MCP_HOST` and `MCP_PORT` to override the listener. HTTP requires a Bearer token and rejects browser origins. Keep the listener private.
- Use the engine's project paths for direct standalone calls. `import_file` reads an engine-visible file under the configured file root. Briareus users should continue using Hand's workspace transfer tools.

The Java transport discovers the active inventory from `/mcp/schema` on first use. Restart the transport after updating the engine. Only the engine's advertised tools are available. The former standalone project pool, lazy groups, external debugger and oracle proxies are retired. For multiple concurrent projects use Briareus Ghidra Hand. Native debugger routes depend on the Ghidra GUI and installed launchers.

## Verification and deployment

See [testing](docs/TESTING.md), [Docker configurations](docker/README.md), [BSim and processor checks](tools/README.md), [security](SECURITY.md) and [contributing](CONTRIBUTING.md). The [combined route catalog](tests/endpoints.json) includes GUI and headless routes. The list returned by the connected engine is authoritative.

## Saved debugger evidence

On project-backed providers, pass optional `trace_reference=/Traces/boot#42`
to `get_function_documentation` with the program and function entry. This
reads snapshot 42 in a closed Ghidra Debugger trace in the same project.
The event thread's top frame must map to an instruction in the function,
and known snapshot bytes must match. A valid `trace_proof` identifies the
files, executable hash, snapshot, event time, thread, PCs and instruction.
Missing or mismatched evidence returns `verified=false`. Calls without
the parameter keep the original response.

The check establishes what a trusted recording contains at one point.
It cannot authenticate the recorder, validate a behavior description or
collect live execution. Use recordings from a trusted source only.

## Agent reverse-engineering storage model

The headless Docker deployment separates three concerns:

- `/artifacts` — shared inputs/outputs managed by Ghidra Hand
  (`inbox/`, `exports/`, `scripts/`);
- `/projects` — persistent local Ghidra projects (`.gpr` + `.rep`);
- `/app/ghidra_scripts` — built-in, version-controlled scripts copied from this
  repository at image build time.

Local project creation/import/analysis does not depend on Ghidra Server credentials. Use `get_storage_info` to verify the configured roots and writeability before staging a new reverse-engineering project.
Set `GHIDRA_MCP_PROJECT_ROOT=/projects` and `GHIDRA_MCP_FILE_ROOT=/artifacts`.
Ghidra Server remains optional for collaborative repository/version-control workflows.

Agent-authored one-off Java scripts live under `/artifacts/scripts` and are selected
through `GHIDRA_MCP_SCRIPT_ROOT`. Ghidra may use the ephemeral
`/tmp/ghidra-script-cache` while compiling/executing a script; no persistent script
volume is mounted into `$HOME`.

## 📄 License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

This project was originally derived from [LaurieWired/GhidraMCP](https://github.com/LaurieWired/GhidraMCP) in August 2025 and has since been substantially rewritten and extended. We acknowledge LaurieWired's original work as the starting point. See [NOTICE](NOTICE) for license attribution.

### Powered by

[![JetBrains logo.](https://resources.jetbrains.com/storage/products/company/brand/logos/jetbrains.svg)](https://jb.gg/OpenSource)

Tooling provided by JetBrains through their [Open Source Support Program](https://jb.gg/OpenSource).

## 👥 Contributors

This project has benefited from the work of dedicated contributors:

### Core Contributors

**[@heeen](https://github.com/heeen)** — Significant contributions including:
- Fuzzy function matching and structured diff for cross-binary comparison (#13)
- Script execution improvements and bug fixes (#12)
- New API endpoints: `save_program`, `exit_ghidra`, `delete_function`, `create_memory_block`, `run_script_inline` (#11)

**[@huehuehuehueing](https://github.com/huehuehuehueing)** — Significant contributions including:
- Address-space prefix support — added `<space>:<hex>` syntax (e.g., `mem:1000`, `code:ff00`) to address parsing across the entire endpoint surface, unlocking multi-space targets like embedded firmware (#84, closes #65)
- Optional `program` parameter + required-param schema fixes — made `program` optional on every endpoint with a sane currentProgram fallback, and fixed several required-vs-optional schema bugs the catalog had inherited (#92)
- Seeded #44 (data-type / enum tools) — the issue that motivated the v5.0 enum + struct enforcement layer


- **Ghidra Team** - For the incredible reverse engineering platform
- **Model Context Protocol** - For the standardized AI integration framework
- **Contributors** - For testing, feedback, and improvements

---

## 🔗 Related Projects

- [re-universe](https://github.com/bethington/re-universe) — Ghidra BSim PostgreSQL platform for large-scale binary similarity analysis. Pairs perfectly with GhidraMCP for AI-driven reverse engineering workflows.

---

**Ready for production deployment with enterprise-grade reliability and comprehensive binary analysis capabilities.**
