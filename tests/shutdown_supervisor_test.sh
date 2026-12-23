#!/usr/bin/env bash
# Isolated SIGTERM regression: run the real worker-pool supervisor with fake JVMs.
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
supervisor=""
cleanup() {
  if [[ -n "$supervisor" ]] && kill -0 "$supervisor" 2>/dev/null; then
    kill -TERM "$supervisor" 2>/dev/null || true
    wait "$supervisor" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
cat > "$tmp/java" <<'JAVA'
#!/usr/bin/env bash
trap 'printf "TERM_RECEIVED\n" >> "$SHUTDOWN_TEST_EVENTS"; sleep 1; printf "JAVA_CLOSED\n" >> "$SHUTDOWN_TEST_EVENTS"; exit 0' TERM
printf 'JAVA_STARTED\n' >> "$SHUTDOWN_TEST_EVENTS"
while :; do sleep 0.1; done
JAVA
chmod +x "$tmp/java"
# Redirect the image-only /data worker-home path to an isolated temporary root.
# Other paths are already configurable through environment variables.
sed "s@/data/workers/@$tmp/data-workers/@g" "$repo/docker/entrypoint.sh" > "$tmp/entrypoint.sh"
export PATH="$tmp:$PATH" GHIDRA_HOME="$tmp" GHIDRA_MCP_WORKER_COUNT=2
export GHIDRA_MCP_WORKER_PID_DIR="$tmp/workers"
export GHIDRA_MCP_WORKER_CONTROL_FIFO="$tmp/control.fifo"
export SHUTDOWN_TEST_EVENTS="$tmp/events"
bash "$tmp/entrypoint.sh" > "$tmp/output" 2>&1 &
supervisor=$!
for _ in $(seq 1 100); do
  [[ $(grep -c '^JAVA_STARTED$' "$tmp/events" 2>/dev/null || true) == 2 ]] && break
  sleep 0.1
done
[[ $(grep -c '^JAVA_STARTED$' "$tmp/events") == 2 ]]
kill -TERM "$supervisor"
wait "$supervisor"
supervisor=""
[[ $(grep -c '^TERM_RECEIVED$' "$tmp/events") == 2 ]]
[[ $(grep -c '^JAVA_CLOSED$' "$tmp/events") == 2 ]]
[[ ! -e "$tmp/control.fifo" ]]
echo 'SHUTDOWN_SUPERVISOR_TEST_PASS'
