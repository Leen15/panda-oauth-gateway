#!/usr/bin/env bash
# A disposable, test-only Sentinel fault-injection harness.
# Runs against six isolated Compose containers and never touches Kubernetes.
set -Eeuo pipefail

cd "$(dirname "$0")/.."
control_dir=".tmp/sentinel-test"
test_log="$control_dir/test-output.log"
mkdir -p "$control_dir"
rm -f "$control_dir"/acked-rotation-ready "$control_dir"/primary-1-killed \
      "$control_dir"/new-primary-verified "$control_dir"/old-primary-restarted \
      "$control_dir"/race-ready "$control_dir"/race-start \
      "$control_dir"/race-primary-killed "$test_log"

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
    echo "Sentinel failover test failed (status $status)" >&2
    [[ ! -f "$test_log" ]] || cat "$test_log" >&2
    compose logs --no-color --tail 50 sentinel-1 sentinel-2 sentinel-3 valkey-1 valkey-2 valkey-3 >&2 || true
  fi
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
  exit "$status"
}
trap cleanup EXIT

wait_for_marker() {
  local marker="$1"
  local seconds="${2:-150}"
  for ((elapsed=0; elapsed<seconds; elapsed++)); do
    if [[ -f "$control_dir/$marker" ]]; then
      echo "[sentinel-test] reached $marker"
      return 0
    fi
    if [[ -n "$runner_pid" ]] && ! kill -0 "$runner_pid" 2>/dev/null; then
      echo "Go test stopped before marker $marker" >&2
      return 1
    fi
    sleep 1
  done
  echo "Timeout while waiting for $marker" >&2
  return 1
}

current_primary() {
  local node role
  for node in valkey-1 valkey-2 valkey-3; do
    role="$(compose exec -T "$node" valkey-cli --raw ROLE 2>/dev/null | head -n 1 || true)"
    if [[ "$role" == "master" ]]; then
      echo "$node"
      return 0
    fi
  done
  return 1
}

echo "[sentinel-test] start isolated Valkey/Sentinel topology"
compose up -d --wait valkey-1 valkey-2 valkey-3 sentinel-1 sentinel-2 sentinel-3

echo "[sentinel-test] run Go failover test in private Compose network"
compose run --rm --no-deps tester >"$test_log" 2>&1 &
runner_pid=$!

wait_for_marker acked-rotation-ready 180
first_primary="$(current_primary)"
if [[ "$first_primary" != "valkey-1" ]]; then
  echo "Expected initial primary valkey-1, got $first_primary" >&2
  exit 1
fi
echo "[sentinel-test] kill $first_primary after ACKed token rotation"
compose kill "$first_primary"
touch "$control_dir/primary-1-killed"

wait_for_marker new-primary-verified 100
echo "[sentinel-test] restart old primary and verify it rejoins as replica"
compose start valkey-1
touch "$control_dir/old-primary-restarted"

wait_for_marker race-ready 100
race_primary="$(current_primary)"
if [[ -z "$race_primary" ]]; then
  echo "No primary available for second fault" >&2
  exit 1
fi

echo "[sentinel-test] interrupt $race_primary during ongoing token rotations"
touch "$control_dir/race-start"
sleep 0.2
compose kill "$race_primary"
touch "$control_dir/race-primary-killed"

wait "$runner_pid"
runner_pid=""
cat "$test_log"
echo "[sentinel-test] failover verification completed"
