# Local validation

The scripts under `validation/` use a local Ghidra installation for processor tests. See [testing](../docs/TESTING.md). The SDK, donor comparisons and firmware-specific profile are maintained in the Audio Rush project.

The Java BSim reference index launcher lives in [scripts/bsim](../scripts/bsim/BuildReferenceIndex.java). Set `GHIDRA_INSTALL_DIR` and run `java scripts/bsim/BuildReferenceIndex.java --index /path/to/index --add /path/to/reference`. Repeat `--add` for multiple files. Use `--list` to inspect an index. Temporary projects are disposable. A remote index must already exist.
