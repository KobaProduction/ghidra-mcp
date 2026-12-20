#!/usr/bin/env bash
# Run from the repository root with a JDK 21, Ghidra installation and GCC.
set -euo pipefail
: "${GHIDRA_INSTALL_DIR:?Set GHIDRA_INSTALL_DIR to the local Ghidra installation}"
work=$(mktemp -d /tmp/ghidra-bulk-XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/classes"
export CLASSPATH="$work/classes:$(find -L "$GHIDRA_INSTALL_DIR/Ghidra" -name '*.jar' -printf '%p:')"
javac -proc:none -d "$work/classes" -sourcepath src/main/java \
    src/main/java/com/xebyte/core/{BulkDecompiler,FunctionService}.java tests/performance/BulkBench.java
for i in {1..100}; do
    echo "__attribute__((noinline)) unsigned bench_$i(unsigned x, unsigned n){for (unsigned j=0;j<n;j++){x=x*$i+(x>>3);if(x&4)x^=j+$i;} return x;}"
done >"$work/sample.c"
echo 'int main(){return bench_3(10,4);}' >>"$work/sample.c"
gcc -O2 -o "$work/sample" "$work/sample.c"
timeout 360 java -Xmx2g -Djava.awt.headless=true -Djava.system.class.loader=ghidra.GhidraClassLoader \
    com.xebyte.core.BulkBench "$work" "$work/sample"
