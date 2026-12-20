# Testing the Java engine and MCP transports

Use JDK 21 and point `GHIDRA_INSTALL_DIR` at a local Ghidra installation. The standard test task can run isolated HTTP transport tests.

```sh
./gradlew test --tests com.xebyte.mcp.GhidraMcpTest
./gradlew engineTest mcpJar buildExtension
```

The second command is the release check. It uses JUnit in a clean JVM so Ghidra can install its serialization filter. The live test launches a separate authenticated server on loopback with temporary storage. It checks creation, duplicate rejection and persistence after reopening. No existing project or server is required.

Enable `FIRMWARE_UTILS_FIXTURE=1` with ghidra-firmware-utils installed. Add `FIRMWARE_COMPACT_PE_FIXTURE=1` only when testing an installation with the compact PE loader patch. These switches do not alter the installed distribution.

For the processor module use `tools/validation/sunplus_processor_fixtures_local.sh` with a new `SUNPLUS_FIXTURE_OUT` directory and the Sunplus language installed. The Audio Rush image and its acceptance profile are maintained separately.
