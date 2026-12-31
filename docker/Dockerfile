# GhidraMCP Headless Server Docker Image
# Multi-stage build for minimal runtime image

# =============================================================================
# Stage 1: Builder - Download Ghidra and build the plugin
# =============================================================================
FROM eclipse-temurin:21-jdk AS builder

# Build arguments
# GHIDRA_DATE must match the asset filename of the chosen version on the
# upstream NSA/ghidra GitHub release. The Maven project normally pins its own
# Ghidra version, so the Docker build explicitly overrides that property below.
ARG GHIDRA_VERSION=12.1.3
ARG GHIDRA_DATE=20260817

# Install build dependencies
RUN apt-get update && apt-get install -y \
    wget \
    unzip \
    maven \
    build-essential \
    patch \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Download Ghidra
WORKDIR /opt
RUN wget -q \
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_DATE}.zip" \
    -O ghidra.zip || \
    wget -q \
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC.zip" \
    -O ghidra.zip

RUN unzip -q ghidra.zip && \
    rm ghidra.zip && \
    mv ghidra_* ghidra

COPY patches/ghidra-firmware-utils/compressed-section-stream.patch /tmp/compressed-section-stream.patch
# Build the pinned upstream PC firmware extension against this exact Ghidra.
# Includes its native EFI decompressor, GUID database and EDK II archives.
RUN --mount=type=cache,id=ghidra-firmware-gradle,target=/root/.gradle,sharing=locked \
    set -eux; \
    FW_COMMIT=2361aa838b1aaf2575edb14d33f6bc84ec37490a; \
    FW_SHA=66cedc78375c3f252d410bc24efbdbd56a36d12bebe1edcf9f0e3d91ed2246da; \
    mkdir -p /tmp/ghidra-firmware-utils; \
    wget -q "https://codeload.github.com/al3xtjames/ghidra-firmware-utils/tar.gz/${FW_COMMIT}" -O /tmp/firmware-utils.tar.gz; \
    echo "${FW_SHA}  /tmp/firmware-utils.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/firmware-utils.tar.gz -C /tmp/ghidra-firmware-utils --strip-components=1; \
    cd /tmp/ghidra-firmware-utils; \
    patch --batch --fuzz=0 -p1 < /tmp/compressed-section-stream.patch; \
    GHIDRA_INSTALL_DIR=/opt/ghidra ./gradlew --no-daemon buildExtension; \
    unzip -q dist/*_ghidra-firmware-utils.zip -d /opt/ghidra/Ghidra/Extensions; \
    test -s /opt/ghidra/Ghidra/Extensions/ghidra-firmware-utils/lib/ghidra-firmware-utils.jar; \
    test -s /opt/ghidra/Ghidra/Extensions/ghidra-firmware-utils/os/linux_x86_64/libefidecompress.so; \
    cd /opt; \
    rm -rf /tmp/ghidra-firmware-utils /tmp/firmware-utils.tar.gz

# Build the complete native C-generator fixes from the exact source bundled
# with the Ghidra 12.1.3 distribution.  Installing SLEIGH alone is NOT enough:
# the pinned PCM 256-target recovery, native unbounded branches and safe PM
# pointer arithmetic all depend on the patched native decompiler executable.
# Keep source patches in the image build, rather than shipping an opaque binary.
COPY patches/ghidra-12.1.3 /tmp/ghidra-native-patches
ARG DECOMPILER_BUILD_JOBS
RUN set -eux; \
    test "${GHIDRA_VERSION}" = "12.1.3"; \
    ROOT=/opt/ghidra; \
    CPP="${ROOT}/Ghidra/Features/Decompiler/src/decompile/cpp"; \
    test -f "${CPP}/Makefile"; \
    for patchfile in \
      native-word-addressed-ptradd-guard.patch \
      native-unresolved-branchind-c.patch \
      native-explicit-selfloop-c.patch; do \
        patch --batch --forward -p1 -d "${ROOT}" \
          < "/tmp/ghidra-native-patches/${patchfile}"; \
    done; \
    cpus=$(nproc); \
    if [ -r /sys/fs/cgroup/cpu.max ]; then \
        read -r quota period < /sys/fs/cgroup/cpu.max; \
        if [ "$quota" != max ] && [ "$quota" -lt "$((cpus * period))" ]; then cpus=$((quota / period)); fi; \
    fi; \
    jobs=${DECOMPILER_BUILD_JOBS:-$((cpus > 1 ? cpus / 2 : 1))}; \
    case "$jobs" in 0*|*[!0-9]*) echo "Expected positive DECOMPILER_BUILD_JOBS" >&2; exit 1 ;; esac; \
    echo "Build CPUs=$cpus jobs=$jobs"; \
    make -C "${CPP}" ghidra_opt -j"$jobs"; \
    install -m 0755 "${CPP}/ghidra_opt" \
      "${ROOT}/Ghidra/Features/Decompiler/os/linux_x86_64/decompile"; \
    test -x "${ROOT}/Ghidra/Features/Decompiler/os/linux_x86_64/decompile"; \
    sha256sum "${ROOT}/Ghidra/Features/Decompiler/os/linux_x86_64/decompile"

# Preserve file-backed sections of valid compact PE images in the native parser.
# Compile against the exact released Ghidra classes before installing Maven jars.
COPY docker/patch-compact-pe.sh /tmp/patch-compact-pe.sh
RUN set -eux; \
    /bin/sh /tmp/patch-compact-pe.sh /opt/ghidra \
      /tmp/ghidra-native-patches/java-compact-pe-raw-offset.patch /tmp/Base-compact-pe.jar; \
    mv /tmp/Base-compact-pe.jar /opt/ghidra/Ghidra/Features/Base/lib/Base.jar; \
    rm /tmp/patch-compact-pe.sh

# Fix unsigned DEX method_id_item.class_idx in the pinned Ghidra release.
# Compile the one-method patch from bundled sources, preserving the binary layout.
COPY docker/patch-dex-method-class.sh /tmp/patch-dex-method-class.sh
RUN set -eux; \
    /bin/sh /tmp/patch-dex-method-class.sh /opt/ghidra \
      /tmp/ghidra-native-patches/java-dex-method-class-unsigned.patch /tmp/FileFormats-dex.jar; \
    mv /tmp/FileFormats-dex.jar /opt/ghidra/Ghidra/Features/FileFormats/lib/FileFormats.jar; \
    rm /tmp/patch-dex-method-class.sh

# Set Ghidra environment
ENV GHIDRA_HOME=/opt/ghidra
ENV PATH="${GHIDRA_HOME}:${PATH}"

# Install Ghidra JARs into a persistent BuildKit Maven cache. Reuse this
# cache in the plugin compilation step even when Coolify forces a rebuild.
RUN --mount=type=cache,id=ghidra-provider-maven,target=/root/.m2,sharing=locked \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Generic/lib/Generic.jar \
        -DgroupId=ghidra -DartifactId=Generic -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/SoftwareModeling/lib/SoftwareModeling.jar \
        -DgroupId=ghidra -DartifactId=SoftwareModeling -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Project/lib/Project.jar \
        -DgroupId=ghidra -DartifactId=Project -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Docking/lib/Docking.jar \
        -DgroupId=ghidra -DartifactId=Docking -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Utility/lib/Utility.jar \
        -DgroupId=ghidra -DartifactId=Utility -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Gui/lib/Gui.jar \
        -DgroupId=ghidra -DartifactId=Gui -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/FileSystem/lib/FileSystem.jar \
        -DgroupId=ghidra -DartifactId=FileSystem -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Help/lib/Help.jar \
        -DgroupId=ghidra -DartifactId=Help -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Features/Base/lib/Base.jar \
        -DgroupId=ghidra -DartifactId=Base -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Features/Decompiler/lib/Decompiler.jar \
        -DgroupId=ghidra -DartifactId=Decompiler -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/DB/lib/DB.jar \
        -DgroupId=ghidra -DartifactId=DB -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Framework/Emulation/lib/Emulation.jar \
        -DgroupId=ghidra -DartifactId=Emulation -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Debug/Debugger-api/lib/Debugger-api.jar \
        -DgroupId=ghidra -DartifactId=Debugger-api -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Debug/Framework-TraceModeling/lib/Framework-TraceModeling.jar \
        -DgroupId=ghidra -DartifactId=Framework-TraceModeling -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Debug/ProposedUtils/lib/ProposedUtils.jar \
        -DgroupId=ghidra -DartifactId=ProposedUtils -Dversion=${GHIDRA_VERSION} -Dpackaging=jar && \
    mvn -q install:install-file -Dfile=/opt/ghidra/Ghidra/Debug/Debugger-rmi-trace/lib/Debugger-rmi-trace.jar \
        -DgroupId=ghidra -DartifactId=Debugger-rmi-trace -Dversion=${GHIDRA_VERSION} -Dpackaging=jar

# Application compilation is isolated from the expensive patched-Ghidra base.
# Changing src/, pom.xml or lib/ must not invalidate the firmware, native
# decompiler, PE patch, or installed Maven dependencies above.
FROM builder AS plugin-builder

# Copy source code
WORKDIR /build
COPY pom.xml .
COPY src ./src
COPY lib ./lib

# Build the plugin with headless profile (skip tests for Docker build)
RUN --mount=type=cache,id=ghidra-provider-maven,target=/root/.m2,sharing=locked \
    mvn -B package -P headless -DskipTests -Dghidra.version=${GHIDRA_VERSION} -q

# =============================================================================
# Stage 2: Runtime - Minimal image with Ghidra and plugin
# =============================================================================
# NOTE: must be a JDK (not JRE) — Ghidra's GhidraScript OSGi loader uses
# javax.tools.ToolProvider.getSystemJavaCompiler() to compile .java scripts on
# the fly. That returns null on a JRE, causing
# "AssertException: Can't find java compiler" when running any Java script.
FROM eclipse-temurin:21-jdk

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    curl \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Copy Ghidra from builder
COPY --from=builder /opt/ghidra /opt/ghidra

# Install the project-local Sunplus SPHE audio-DSP language module and compile
# its SLEIGH source as part of the immutable image. No runtime volume or
# entrypoint mutation is required.
COPY processors/SunplusSPHEAudioDSP /opt/ghidra/Ghidra/Processors/SunplusSPHEAudioDSP
RUN set -eux; \
    LANG_DIR=/opt/ghidra/Ghidra/Processors/SunplusSPHEAudioDSP/data/languages; \
    /opt/ghidra/support/sleigh \
      "$LANG_DIR/sunplus_sphe_audio_dsp.slaspec" \
      "$LANG_DIR/sunplus_sphe_audio_dsp.sla"; \
    chmod 0644 "$LANG_DIR/sunplus_sphe_audio_dsp.sla"; \
    test -s "$LANG_DIR/sunplus_sphe_audio_dsp.sla"


# Set environment variables
ENV GHIDRA_HOME=/opt/ghidra
ENV GHIDRA_MCP_PORT=8089
# Only first analysis of imports with verified native FFS provenance.
ENV GHIDRA_MCP_AUTO_UEFI=true
ENV JAVA_OPTS="-Xmx4g -XX:+UseG1GC"

# Create directories
RUN mkdir -p /app /data /projects /artifacts/inbox /artifacts/exports /artifacts/scripts /tmp/ghidra-script-cache

COPY ghidra_scripts /app/ghidra_scripts
COPY docker/FirmwareUtilsSmoke.java /app/firmware-smoke/FirmwareUtilsSmoke.java
COPY docker/CompactPeSmoke.java /app/firmware-smoke/CompactPeSmoke.java
COPY docker/sunplus-smoke.sh /app/sunplus-smoke.sh

# Copy entrypoint script and fix line endings (Windows -> Unix)
COPY docker/entrypoint.sh /app/
RUN sed -i 's/\r$//' /app/entrypoint.sh && chmod +x /app/entrypoint.sh

# Drop root. The Eclipse Temurin base image may already reserve UID/GID 1000,
# so do not create a named account at a fixed numeric id. The deployment bind
# mounts are owned by 1000:1000; run with those numeric ids directly.
RUN mkdir -p /home/ghidra \
    && chown -R 1000:1000 /app /data /projects /artifacts /home/ghidra /tmp/ghidra-script-cache
ENV HOME=/home/ghidra
USER 1000:1000

# Exercise actual headless extension discovery, archives and JNI loading under
# the runtime UID. The marker is required: analyzeHeadless may exit zero even
# when an individual script fails. This does not run UEFIHelper on user data.
RUN set -eux; \
    SMOKE="$(mktemp -d)"; \
    trap 'rm -rf -- "$SMOKE"' EXIT; \
    printf '\303' > "$SMOKE/fixture.bin"; \
    /opt/ghidra/support/analyzeHeadless "$SMOKE" firmware-utils-smoke \
      -import "$SMOKE/fixture.bin" -loader BinaryLoader \
      -processor x86:LE:64:default -cspec gcc -noanalysis \
      -scriptPath /app/firmware-smoke -postScript FirmwareUtilsSmoke.java \
      -postScript CompactPeSmoke.java \
      -deleteProject > "$SMOKE/smoke.log" 2>&1 || { cat "$SMOKE/smoke.log"; exit 1; }; \
    cat "$SMOKE/smoke.log"; \
    if grep -Eq 'REPORT SCRIPT ERROR|ERROR Abort' "$SMOKE/smoke.log"; then exit 1; fi; \
    grep -Fq 'FirmwareUtilsSmoke.java> FIRMWARE_UTILS_SMOKE_PASS' "$SMOKE/smoke.log"; \
    grep -Fq 'CompactPeSmoke.java> COMPACT_PE_SMOKE_PASS' "$SMOKE/smoke.log"

# These tests exercise Ghidra and its patches, not the MCP application JAR.
# Run them before the JAR COPY so ordinary Java edits reuse their results.
# Require the architecture smoke test PASS marker under the same runtime UID.
RUN /bin/sh /app/sunplus-smoke.sh

# The MCP JAR is deliberately copied after independent Ghidra smoke tests.
COPY --from=plugin-builder /build/target/GhidraMCP-*.jar /app/GhidraMCP.jar

# Exercise real first-analysis routing, native UUIDUtils, PEI typing and
# readback in the shipped worker classpath. Never run the mutating helper.
RUN --mount=type=bind,source=src/test/java/com/xebyte/headless/FirmwareAutoSmoke.java,target=/app/FirmwareAutoSmoke.java,ro \
    /app/entrypoint.sh --firmware-auto-smoke


# Expose port
EXPOSE 8089 8090 8091 8092 8093

# Volume for persistent data and projects
VOLUME ["/data", "/projects", "/artifacts"]

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD curl -f http://localhost:${GHIDRA_MCP_PORT}/check_connection || exit 1

# Set working directory
WORKDIR /app

# Entrypoint
ENTRYPOINT ["/app/entrypoint.sh"]

# Worker ports are owned by entrypoint.sh; no implicit CLI port override.
CMD []
