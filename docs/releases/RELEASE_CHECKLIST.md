# Release checklist

1. Verify the supported JDK and Ghidra versions and the release metadata.
2. Run the [Java checks](../TESTING.md) on an isolated installation, including the active optional processor tests.
3. Check `tests/endpoints.json` against the Java registrations. Review changes in the headless schema against Ghidra Hand.
4. Verify the extension ZIP, the runnable `ghidra-mcp-stdio.jar`, their licenses and installation instructions. Confirm a fresh CLI can initialize and call a tool.
5. Review the changelog and CI results before publishing an authorized release.
6. Verify both downloadable artifacts match the intended build after publication.
