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

## Headless worker operations

One JVM runs one native HTTP operation at a time. Health, metadata and the
operation control route stay available while the execution lane is occupied.
The pending queue accepts 32 entries and 64 MiB of pending request bodies.
Waiting expires after 30 seconds. Set `X-Ghidra-Priority` to 0 (default),
1 or 2. Equal ranks run in admission order. Each ten seconds waiting adds
one rank to prevent starvation. Project routing, multi-step jobs, durable
records and cross-worker reservations belong to the caller.

Use a fresh `X-Ghidra-Operation-Id` UUID for each native call. A repeated UUID
with identical method, raw URI, content type and body joins its original
execution or returns the cached response. A different request with the same
UUID returns HTTP 409. Clients without a UUID can still execute normally,
but their replies are released immediately. No operation is replayed by
the server after a worker restart.

The same bearer authentication as native endpoints applies to these controls.

- `GET /worker/operations` returns the worker generation and active and queued IDs.
- `GET /worker/operations?id=<uuid>` reports queued, running, completed,
  cancelled, queue_timeout, shutting_down or unknown, plus elapsed times.
  Completed means the handler returned. Inspect the native reply for errors.
- `GET /worker/operations?id=<uuid>&result=1` retrieves the original response.
- `POST /worker/operations?id=<uuid>` cancels only waiting work. Running operations
  continue to their own completion. Check the returned state.

Tracked operations have a fixed TTL from completion. Set `GHIDRA_MCP_CACHE_TTL_SECONDS`
(default 900, range 1–604800). Reads never extend it. The summary reports
`cache_backend` and `cache_ttl_seconds`. Each JVM keeps up to 4096 detailed
receipts. Evicting a receipt retains a compact ID guard until expiry. The number
of guards scales with throughput and TTL. History does not consume queue slots.
Responses over 64 MiB reach the original client with `X-Ghidra-Result-Cache: too_large`.
Only their status is retained, with `result_available: false`.

- Without `GHIDRA_MCP_VALKEY_URL`, responses use a 64 MiB in-memory budget.
  Payloads may expire before their IDs. Restarting the JVM clears this cache.
- Set `GHIDRA_MCP_VALKEY_URL=redis://valkey:6379/0` to require Valkey.
  Use `rediss://` for TLS. Supply `GHIDRA_MCP_VALKEY_USERNAME` and
  `GHIDRA_MCP_VALKEY_PASSWORD` through secrets. Set a unique
  `GHIDRA_MCP_VALKEY_NAMESPACE` per deployment (default `ghidra-mcp`).
  Each worker port must have a single owner in that namespace. Keep the
  store private as responses can contain project data. Startup probes SET, GET
  and GETRANGE. Status reads fetch at most 4352 bytes. Failed checks stop startup. Runtime failures return HTTP 503
  (`cache_unavailable`) for affected requests. Restore connectivity and query
  the ID before deciding how to recover. Each request opens fresh connections.
  Completed receipts use SET NX PXAT with an absolute expiry fixed at completion.
  Keep worker and Valkey clocks synchronized. These receipts survive
  worker restarts while the key exists. Eviction or a Valkey reset can lose them.
  Running work and the queue remain local. This cache cannot guarantee exactly-once execution.

Treat a missing, expired or unknown receipt as unconfirmed. Never resend
a write on the basis of an HTTP timeout. Poll the receipt by UUID instead.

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
