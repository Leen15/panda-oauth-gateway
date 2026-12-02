#!/usr/bin/env bash
# Isolated, destructive replica and Sentinel quorum availability test.
# Do not point this script at non-test Compose projects.
set -Eeuo pipefail

cd "$(dirname "$0")/.."
control_dir=".tmp/sentinel-availability"
test_log="$control_dir/test-output.log"
mkdir -p "$control_dir"
rm -f "$control_dir"/*

compose() {
  docker compose -f compose.sentinel-test.yaml "$@"
}

runner_pid=""
cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$runner_pid" ]] && kill -0 "$runner_pid" 2>/dev/null; then
    kill "$runner_pid" 2>/dev/null || true
    wait "$runner_pid" 2>/dev/null || true
  fi
  if [[ "$status" -ne 0 ]]; then
    echo "Sentinel availability test failed (status $status)" >&2
    [[ ! -f "$test_log" ]] || cat "$test_log" >&2
    compose logs --no-color --tail 55 sentinel-1 sentinel-2 sentinel-3 valkey-1 valkey-2 valkey-3 >&2 || true
  fi
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

wait_for_marker() {
  local marker="$1"
  local seconds="${2:-120}"
  for ((elapsed=0; elapsed<seconds; elapsed++)); do
    if [[ -f "$control_dir/$marker" ]]; then
      echo "[sentinel-availability] $marker"
      return 0
    fi
    if [[ -n "$runner_pid" ]] && ! kill -0 "$runner_pid" 2>/dev/null; then
      echo "Go test exited before $marker" >&2
      return 1
    fi
    sleep 1
  done
  echo "Timeout waiting for $marker" >&2
  return 1
}

echo "[sentinel-availability] start isolated Valkey/Sentinel cluster"
compose up -d --wait valkey-1 valkey-2 valkey-3 sentinel-1 sentinel-2 sentinel-3

echo "[sentinel-availability] start Go test without Docker socket access"
compose run --rm --no-deps \
  -e SENTINEL_AVAILABILITY_TEST=1 \
  -e SENTINEL_CONTROL_DIR=/availability \
  -v "$PWD/$control_dir:/availability" \
  tester go test -count=1 -timeout=240s -v ./internal/storage -run '^TestSentinelAvailabilityRecovery$' \
  >"$test_log" 2>&1 &
runner_pid=$!

wait_for_marker availability-replica-ready 180
echo "[sentinel-availability] terminate replica valkey-2"
compose kill valkey-2
touch "$control_dir/availability-replica-stopped"

wait_for_marker availability-replica-checked 80
echo "[sentinel-availability] restore replica valkey-2"
compose start valkey-2
touch "$control_dir/availability-replica-restored"

wait_for_marker availability-one-sentinel-ready 90
echo "[sentinel-availability] stop sentinel-3; majority remains"
compose kill sentinel-3
touch "$control_dir/availability-one-sentinel-stopped"

wait_for_marker availability-one-sentinel-checked 70
echo "[sentinel-availability] stop sentinel-2; majority unavailable"
compose kill sentinel-2
touch "$control_dir/availability-two-sentinels-stopped"

wait_for_marker availability-quorum-checked 70
echo "[sentinel-availability] restore both Sentinel processes"
compose start sentinel-2 sentinel-3
touch "$control_dir/availability-quorum-restored"

wait "$runner_pid"
runner_pid=""
cat "$test_log"
echo "[sentinel-availability] all scenarios verified"
