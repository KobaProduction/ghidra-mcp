#!/bin/sh
# Build the version-specific Java DEX method index patch from Ghidra's bundled source.
# Write a new jar; never edit the input distribution in place.
set -eu
if [ "$#" -ne 3 ]; then
    echo "Usage: $0 GHIDRA_ROOT PATCH_FILE OUTPUT_JAR" >&2
    exit 2
fi
root=$1
patch_file=$2
output=$3
base="$root/Ghidra/Features/FileFormats/lib"
package=ghidra/file/formats/android/dex/format
# This patch is tied to the exact bundled source and binary API.
grep -Fxq 'application.version=12.1.3' "$root/Ghidra/application.properties"
test -f "$base/FileFormats.jar" && test -f "$base/FileFormats-src.zip" && test -f "$patch_file"
test ! -e "$output"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir "$work/src" "$work/classes"
unzip -q "$base/FileFormats-src.zip" "$package/MethodIDItem.java" -d "$work/src"
patch --batch --forward -p7 -d "$work/src" < "$patch_file"
classpath=$(find "$root/Ghidra" -type f -name '*.jar' | paste -sd: -)
test -n "$classpath"
javac -proc:none --release 21 -cp "$classpath" -d "$work/classes" \
    "$work/src/$package/MethodIDItem.java"
cp "$base/FileFormats.jar" "$work/FileFormats.jar"
jar --update --file "$work/FileFormats.jar" \
    -C "$work/classes" "$package/MethodIDItem.class"
jar tf "$work/FileFormats.jar" > "$work/entries"
grep -Fxq "$package/MethodIDItem.class" "$work/entries"
install -m 0644 "$work/FileFormats.jar" "$output"
