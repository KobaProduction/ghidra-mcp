# Project structure

- `src/main/java/com/xebyte/core/` contains the native services and annotation scanner.
- `src/main/java/com/xebyte/headless/` contains project storage, file import and the authenticated HTTP engine.
- `src/main/java/com/xebyte/mcp/` contains the standalone Java transport and tools discovered from the engine schema.
- `processors/`, `ghidra_scripts/` and `scripts/` contain language definitions and optional Java utilities.
- `src/test/java/` contains the test suite. `tests/endpoints.json` is the union of routes across modes.
- `docker-compose.briareus.yaml` runs the Java engine behind Ghidra Hand. Standalone deployment is documented in [Docker](../docker/README.md).

See [build instructions](../README.md) and [verification](TESTING.md).
