#!/bin/sh
# Runtime image acceptance. Use only the architecture smoke script;
# compiling the entire user-script bundle can fail on unrelated Java sources.
set -eu

ghidra_home=${GHIDRA_HOME:-/opt/ghidra}
script_source=${1:-/app/ghidra_scripts}
test -r "$ghidra_home/Ghidra/Processors/SunplusSPHEAudioDSP/data/languages/sunplus_sphe_audio_dsp.sla"

smoke=$(mktemp -d)
trap 'rm -rf -- "$smoke"' EXIT
mkdir "$smoke/scripts" "$smoke/projects"
for name in SunplusDSPDecodeSmoke.java; do
    cp "$script_source/$name" "$smoke/scripts/$name"
done

# All 36 words exercised by SunplusDSPDecodeSmoke, matching the CI fixture.
# POSIX octal escapes work in dash as well as bash.
printf '\031\202\017\012\000\017\200\002\072\200\002\032\012\000\037\030\002\120\042\342\037\017\002\366\015\000\257\030\003\157\004\000\100\004\000\140\012\000\000\012\000\005\046\352\017\042\152\004\030\024\105\034\016\040\005\000\000\002\200\000\017\047\370\017\060\370\052\340\252\052\140\101\056\342\312\120\000\240\130\000\300\014\060\000\014\300\000\011\000\020\004\000\037\020\022\102\016\032\017\163\010\035\142\142\016\041\030\017' > "$smoke/decode.bin"
test "$(wc -c < "$smoke/decode.bin")" -eq 108

run_checked() {
    marker=$1
    log=$2
    shift 2
    if ! "$ghidra_home/support/analyzeHeadless" "$@" > "$log" 2>&1; then
        cat "$log"
        return 1
    fi
    cat "$log"
    # analyzeHeadless can exit zero after a script load or execution error.
    if grep -Eq 'REPORT SCRIPT ERROR|ERROR Abort' "$log"; then
        return 1
    fi
    grep -Fq "$marker" "$log"
}

run_checked 'SunplusDSPDecodeSmoke.java> SUNPLUS_DSP_DECODE_SMOKE=PASS' "$smoke/decode.log" \
    "$smoke/projects" sunplus-smoke -import "$smoke/decode.bin" \
    -loader BinaryLoader -processor SunplusSPHEAudioDSP:BE:16:default \
    -cspec default -noanalysis -scriptPath "$smoke/scripts" \
    -postScript SunplusDSPDecodeSmoke.java -deleteProject

echo SUNPLUS_IMAGE_ACCEPTANCE_PASS
