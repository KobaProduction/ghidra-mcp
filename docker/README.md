# Runtime variants

`docker-compose.briareus.yaml` runs the Java engine only. Briareus Ghidra Hand supplies the public interface and manages the worker pool. Keep the existing private network, external volumes and supervisor FIFO.

`docker-compose.yaml` is the standalone variant. It runs one headless worker and the Java MCP transport from the same image build. Set `GHIDRA_MCP_AUTH_TOKEN` in the local environment and attach the private `coolify` network. The MCP client connects to `http://ghidra-mcp:8081/mcp` with a Bearer token. Terminate TLS at a trusted proxy for remote access. No host ports are published here.

Use [Java verification](../docs/TESTING.md) to check a local installation. The image build also exercises compact PE, filesystem support and the processor decoder.
