# Contributing to Ghidra MCP

Thank you for your interest in contributing to Ghidra MCP! This guide explains how to contribute tools, fixes, and improvements.

## Quick Links

- **Issues**: [GitHub Issues](https://github.com/bethington/ghidra-mcp/issues)
- **Discussions**: [GitHub Discussions](https://github.com/bethington/ghidra-mcp/discussions)
- **Documentation**: [docs/README.md](docs/README.md)
- **Tools Reference**: [tests/endpoints.json](tests/endpoints.json)

If your team depends on Ghidra MCP in production or client work, please consider [sponsoring the project](https://github.com/sponsors/bethington) to help fund maintenance and compatibility updates.

---

## How this project uses AI

To be upfront: AI tooling assists with code, reviews, and drafting on this project. To keep that from getting in the way of the humans here, the maintainer commits to:

- **A human reviews and posts every maintainer action.** Closing, merging, commenting on, or editing an issue or PR is done by a person, not by automation. Your issue text is never edited by a bot.
- **Draft / WIP PRs are left alone.** If you mark a PR draft, its work won't be merged or cherry-picked until you mark it ready. To have your work land, it goes through your PR — with your authorship — not by lifting the commit around you.
- **Claims about your work get checked before they're posted.** If a summary of your PR is wrong, that's a bug — please call it out and it'll be fixed.

If you ever see any of this violated, flag it. It's a standard, not a nicety.

---

## Types of Contributions

### 1. Bug Reports
**When**: You found something broken

**How**:
1. Check [existing issues](https://github.com/bethington/ghidra-mcp/issues) first
2. Create new issue with:
   - Clear title: "Connection timeout when decompiling large functions"
   - Environment: OS, Ghidra version, binary size
   - Steps to reproduce
   - Expected vs actual behavior
   - Error message or logs

**Example**:
```
Title: Decompile timeout on binary > 10MB

Environment:
- OS: Windows 11
- Ghidra: 12.1
- Binary: 12MB x86-64

Steps:
1. Load 12MB binary in Ghidra
2. Wait for analysis
3. Call decompile_function("main")

Error: RequestTimeout after 30 seconds

Expected: Decompilation completes or returns gracefully
```

---

### 2. Feature Requests
**When**: You want a new MCP tool or capability

**How**:
1. Search [existing discussions](https://github.com/bethington/ghidra-mcp/discussions)
2. Open Discussion or Issue with:
   - Use case: Why do you need this?
   - Proposed solution
   - Alternative approaches considered
   - Priority (critical/high/medium/low)

**Example**:
```
Title: Add tool to analyze register usage patterns

Use Case:
Need to find functions that don't follow calling convention
for obfuscation analysis

Proposed Solution:
New tool: analyze_register_usage(function_name)
Returns: {"register_changes": {...}, "violations": [...]}

Priority: Medium - helpful for malware analysis
```

---

### 3. Code Contributions

#### 3a. Fix a Bug
**Steps**:

1. Fork repository
   ```bash
   git clone https://github.com/YOUR-USERNAME/ghidra-mcp.git
   cd ghidra-mcp
   ```

2. Create feature branch
   ```bash
   git checkout -b fix/connection-timeout-issue
   ```

3. Make changes and test
   ```bash
   mvn clean test  # Run tests
   ./gradlew engineTest mcpJar buildExtension
   ```

4. Commit with clear message
   ```bash
   git commit -m "Fix: Increase default timeout for large binaries

   - Changed REQUEST_TIMEOUT from 30s to 60s
   - Added per-endpoint timeout configuration
   - Updated documentation with timeout guidelines
   
   Fixes #123"
   ```

5. Push and create Pull Request
   ```bash
   git push origin fix/connection-timeout-issue
   ```

#### 3b. Add a New MCP Tool

**Requirements**:
- Solves a real problem (check discussions first)
- Follows existing code patterns
- Includes error handling
- Has docstring with parameters/return
- Tested (manual or automated)

**Steps**:

Implement the Java endpoint, update `tests/endpoints.json`, and verify it through `/mcp/schema`. Add Java tests for both valid and rejected calls.

## Code Style & Standards

## Resource Ownership Checklist

Use this checklist whenever you touch Ghidra services, headless code, or bundled scripts.

- `DecompInterface`, emulators, and other disposable Ghidra helpers must be owned by the smallest possible scope and released in `finally`.
- Ghidra transactions started with `startTransaction(...)` must always end in `finally` with the correct success flag.
- Opened `Program`, `DomainObject`, or project resources must be released on every exit path.
- `ProcessBuilder` or `subprocess` launches must have an explicit lifecycle decision: either detached fire-and-forget with a comment explaining why, or a waited/observed child with exit-code handling.
- Child-process stdout/stderr streams must be drained and closed. Prefer try-with-resources in Java.
- Long-running waits need a timeout or an explicit justification for blocking indefinitely.
- If a script intentionally blocks on an external tool, surface enough logging to show what command ran and whether it exited cleanly.
- New endpoints and automation paths should prefer bounded network timeouts over unbounded waits.

### Java (GhidraMCPPlugin.java)

```java
// Use clear naming
private String analyzeFunction(String functionName) {
    // Comment complex logic
    
    // Handle errors explicitly
    try {
        // Implementation
    } catch (Exception e) {
        logger.error("Error analyzing function: " + e.getMessage());
        return null;
    }
}
```

## Testing

### Java Tests
```java
// src/test/java/com/xebyte/GhidraMCPPluginTest.java

@Test
public void testDecompileFunction() {
    String result = ghidra.decompile("main");
    assertNotNull(result);
    assertTrue(result.contains("void"));
}
```

**Run tests**:
```bash
mvn test
```

See the [Java test guide](docs/TESTING.md).

## Pull Request Process

1. **Before Submitting**:
   - [ ] Fork and create feature branch
   - [ ] Make changes following code style
   - [ ] Run tests: `mvn test` and `pytest`
   - [ ] Update documentation
   - [ ] Test changes manually if possible

2. **Create PR**:
   ```markdown
   ## Description
   Brief summary of changes
   
   Fixes #123
   
   ## Changes
   - Change 1
   - Change 2
   
   ## Testing
   Describe testing performed
   
   ## Checklist
   - [x] Tests added/updated
   - [x] Documentation updated
   - [x] No breaking changes
   ```

3. **Review Process**:
   - Maintainer reviews code
   - May request changes
   - Once approved, merges to main
   - Included in next release

---

## Contribution Ideas

### Quick Wins (1-2 hours)
- [ ] Fix typos in documentation
- [ ] Add error handling example to docs
- [ ] Create unit test for existing tool
- [ ] Add tool to TOOL_REFERENCE.md if missing
- [ ] Update example scripts with new features

### Medium Tasks (4-8 hours)
- [ ] Write comprehensive example script
- [ ] Add performance benchmarks
- [ ] Create troubleshooting guide section
- [ ] Improve error messages
- [ ] Add logging to problematic areas

### Larger Features (1-2 weeks)
- [ ] Implement new MCP tool
- [ ] Add comprehensive test suite
- [ ] Create web dashboard UI
- [ ] Implement auto-update system
- [ ] Add Docker support

---

## Development Setup

Follow the [Java 21 build and test workflow](README.md).

## Commit Message Convention

```
<type>(<scope>): <subject>

<body>

<footer>
```

**Types**:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation
- `style`: Code style
- `refactor`: Code refactoring
- `test`: Tests
- `perf`: Performance

**Example**:
```
feat(tools): Add batch_analyze_structures tool

- Implements bulk structure discovery
- 90% API call reduction vs individual calls
- Tested on 3 large binaries

Closes #123
```

---

## Getting Help

- **Questions**: Open GitHub Discussion
- **Issues**: Check existing issues first
- **Documentation**: See DOCUMENTATION_INDEX.md
- **Examples**: See examples/ directory
- **API**: See tests/endpoints.json

---

## Code of Conduct

- Be respectful and constructive
- Assume good intent
- Focus on code, not people
- Help others learn
- Report harassment to maintainers

---

## License

By contributing, you agree that your contributions will be licensed under the same Apache 2.0 license as the project.

---

## What Happens After PR

1. Automated tests run (CI/CD)
2. Maintainer reviews code
3. Feedback provided (if needed)
4. Changes merged to `main`
5. Included in next release
6. You're added to contributors list!

---

## Recognition

Contributors are recognized in:
- `CHANGELOG.md` - Release notes
- GitHub profile - As contributor
- `CONTRIBUTORS.md` - List of contributors

---

## Questions?

Open a GitHub Discussion or issue. The community is here to help!

---

**Thank you for contributing to Ghidra MCP! 🚀**
