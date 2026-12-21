# Runtime variants

`docker-compose.briareus.yaml` runs the Java engine only. Briareus Ghidra Hand supplies the public interface and manages the worker pool. Keep the existing private network, external volumes and supervisor FIFO.

`docker-compose.yaml` is the standalone variant. It runs one headless worker and the Java MCP transport from the same image build. Set `GHIDRA_MCP_AUTH_TOKEN` in the local environment and attach the private `coolify` network. The MCP client connects to `http://ghidra-mcp:8081/mcp` with a Bearer token. Terminate TLS at a trusted proxy for remote access. No host ports are published here.

Use [Java verification](../docs/TESTING.md) to check a local installation. The image build also exercises compact PE, filesystem support and the processor decoder.

## Automatic UEFI analysis

The image sets `GHIDRA_MCP_AUTO_UEFI=true` for all workers. Import an executable section through the firmware container API and run normal analysis. The initial pass checks FFS provenance and the PE or TE entry, applies the supported phase signature, propagates table types and discovers referenced GUIDs. No script invocation or permission to run user scripts is needed. The standalone JAR outside Docker leaves the additional pass off unless the environment variable is set.

Inspect `firmware.complete` in the native `/run_analysis` result. A successful native analysis can still leave unsupported entry types or blocked candidates. `firmware.guids.unreferenced_guids` contains bounded read-only matches. `firmware.tables.entry_call_arguments` reports table arguments observed at direct calls without changing callee signatures. Neither list confirms service dependencies. Use `/verify_firmware_evidence` to recheck a saved module. Service analysis and intermodule linking retain their existing project stages.

The automatic pass skips previously analyzed programs and ordinary binaries. Setting `GHIDRA_MCP_AUTO_UEFI=false` disables the additional pass and leaves the existing explicit operations and early protection of referenced GUIDs available. Do not chain the upstream `UEFIHelper.java` after this pass. It can replace instructions and assign an application signature to a PEIM.

BuildKit mounts the synthetic fixture for the image build only. A passing build must print `FIRMWARE_AUTO_SMOKE_PASS` after analysis, save, reopen and a second invocation using the runtime worker classpath.

## Firmware link workers

Use POST `/run_firmware_relations` with no open programs. Pass `scope_sha256` and
`request_json` containing an ordered `programs` array of exact paths (objects
with `path` and optional verified `service_sha256`), boolean `services` and an
array of `refresh` paths (empty for full scope). A complete plan returns a
single-use cursor when work remains. Send the cursor alone inside the next
request JSON with the same scope to persist one source and verify after
reopen. Send `cancel: true` alongside the cursor to release a pending plan.
One owner holds one transient plan for up to 15 idle minutes. Replan on
interruption. Previous targets are checked again. Only native Program
property maps persist. Each verified source returns sorted triples of
zero-based target index, import count and service count (-1 if unavailable)
and a SHA-256 over the ordered identities and saved relation hashes.
The snapshot cache falls back to native target reads when its budget runs out.

The headless `/batch_firmware_relations` operation uses a single project owner.
It reads distinct saved targets in parallel and joins all workers before
writing the open source. `GHIDRA_MCP_LINK_THREADS=auto` sizes a separate,
reusable computation pool by available processors and batch size (up to 32
targets). Idle threads expire after 30 seconds. Set a positive integer to
lower the width or use 1 for serial preparation.
Project-session count and decompiler parallelism remain independent.
