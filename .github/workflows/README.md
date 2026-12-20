# Java release checks

The test workflow builds the extension and checks the processor fixtures, endpoint catalog, Java MCP protocol and service tests. The release workflows ship the extension ZIP and a standalone Java MCP JAR. The self-hosted Windows regression uses the Gradle wrapper, JDK 21 and an isolated headless instance. It does not deploy to an operator's running GUI. See [testing](../../docs/TESTING.md).
