#!/usr/bin/env bash
# End-to-end test: two iOS simulators exchanging messages through the real Python node.
#
#   xat/scripts/e2e.sh [output-dir]          (default: xat/build/e2e)
#
# Environment:
#   SIM_A, SIM_B     simulator names                  (default: "iPhone 17", "iPhone 17 Pro")
#   B_NODE_URL       node URL typed into B's Settings (default: the Mac's LAN address if
#                    it has one, as a real iPhone would use; otherwise localhost)
#
# WARNING: removes the xat app (with its chats and settings) from both simulators first.
set -euo pipefail

XAT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(dirname "$XAT")"
OUT="${1:-$XAT/build/e2e}"
SIM_A="${SIM_A:-iPhone 17}"
SIM_B="${SIM_B:-iPhone 17 Pro}"
BUNDLE=kalokagathia.xat
NODE=https://localhost:8000
LAN_IP="$(ipconfig getifaddr en0 2>/dev/null || true)"
B_NODE_URL="${B_NODE_URL:-https://${LAN_IP:-localhost}:8000}"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/xat-e2e.XXXXXX")"
NODE_PID=""
BOOTED=()

log() { printf '\n[e2e %s] %s\n' "$(date +%H:%M:%S)" "$*"; }

udid() {
  xcrun simctl list devices available -j | python3 -I -c '
import json, sys
name = sys.argv[1]
found = [d["udid"] for runtime, ds in sorted(json.load(sys.stdin)["devices"].items())
         if "iOS-26" in runtime for d in ds if d["name"] == name]
sys.exit("no iOS 26 simulator named " + name) if not found else print(found[-1])' "$1"
}

stop_node() {
  if [ -n "$NODE_PID" ]; then
    kill "$NODE_PID" 2>/dev/null || true
    wait "$NODE_PID" 2>/dev/null || true
    NODE_PID=""
  fi
}

start_node() {
  if curl -ks --max-time 2 "$NODE/getnotesjson" >/dev/null; then
    echo "something is already listening on $NODE; stop it first" >&2
    exit 1
  fi
  "$ROOT/E2EE/run_node.sh" >>"$OUT/e2e_node.log" 2>&1 &
  NODE_PID=$!
  for _ in $(seq 1 180); do
    curl -ks --max-time 2 "$NODE/getnotesjson" >/dev/null && return 0
    kill -0 "$NODE_PID" 2>/dev/null || break
    sleep 1
  done
  echo "the node did not start, see $OUT/e2e_node.log" >&2
  exit 1
}

cleanup() {
  local pids
  pids="$(jobs -p)"
  [ -n "$pids" ] && kill $pids 2>/dev/null || true
  stop_node
  for device in ${BOOTED[@]+"${BOOTED[@]}"}; do xcrun simctl shutdown "$device" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

A="$(udid "$SIM_A")"
B="$(udid "$SIM_B")"
[ "$A" != "$B" ] || { echo "SIM_A and SIM_B must differ" >&2; exit 1; }
: >"$OUT/e2e_node.log"

log "building once for the simulator"
xcodebuild build-for-testing -project "$XAT/xat.xcodeproj" -scheme xatE2E \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath "$WORK/dd" -quiet >"$OUT/e2e_build.log" 2>&1 \
  || { tail -40 "$OUT/e2e_build.log"; exit 1; }
XCTESTRUN="$(find "$WORK/dd/Build/Products" -name '*.xctestrun' | head -1)"
APP="$WORK/dd/Build/Products/Debug-iphonesimulator/xat.app"

log "booting $SIM_A (A=$A) and $SIM_B (B=$B)"
for device in "$A" "$B"; do
  if xcrun simctl boot "$device" 2>/dev/null; then BOOTED+=("$device"); fi
  xcrun simctl bootstatus "$device" -b >/dev/null
  xcrun simctl uninstall "$device" "$BUNDLE" 2>/dev/null || true
  # Settings written with `simctl spawn … defaults write` outlive the app: reset them too.
  xcrun simctl spawn "$device" defaults delete "$BUNDLE" >/dev/null 2>&1 || true
  xcrun simctl install "$device" "$APP"
done

# run <udid> <test method> : runs one side of one phase.
run() {
  local device="$1" test="$2"
  if TEST_RUNNER_E2E_DIR="$WORK" TEST_RUNNER_E2E_NODE_URL="$B_NODE_URL" \
     xcodebuild test-without-building -xctestrun "$XCTESTRUN" \
       -destination "platform=iOS Simulator,id=$device" \
       -only-testing:"xatUITests/EndToEndTests/$test" \
       -resultBundlePath "$WORK/$test.xcresult" >"$OUT/e2e_$test.log" 2>&1 \
     && grep -q "Executed 1 test, with 0 failures" "$OUT/e2e_$test.log"; then
    echo "  PASS $test"
  else
    echo "  FAIL $test (see $OUT/e2e_$test.log)"
    grep -E "error:|XCTAssert|Executed" "$OUT/e2e_$test.log" | head -20
    return 1
  fi
}

# shoot <udid> <marker> <file> <pid> : captures the screen a test is holding for us.
shoot() {
  local device="$1" marker="$2" file="$3" pid="$4"
  while [ ! -f "$WORK/$marker.ready" ]; do
    kill -0 "$pid" 2>/dev/null || return 0     # the test ended early; `wait` reports it
    sleep 0.5
  done
  xcrun simctl io "$device" screenshot "$OUT/$file" >/dev/null 2>&1
  touch "$WORK/$marker.done"
  echo "  screenshot $OUT/$file"
}

log "starting the node"
start_node

log "phase 1: A creates an invite; it is moved to B's pasteboard"
run "$A" testInviterCreatesInvite
xcrun simctl pbpaste "$A" | xcrun simctl pbcopy "$B"
INVITE_LENGTH="$(xcrun simctl pbpaste "$B" | tr -d '[:space:]' | wc -c | tr -d ' ')"
[ "$INVITE_LENGTH" = 172 ] || { echo "unexpected invite length $INVITE_LENGTH" >&2; exit 1; }

log "phase 2: B joins (node $B_NODE_URL), 4 messages each way, A relaunches before the 4th"
run "$A" testInviterConversation & PID_A=$!
run "$B" testJoinerJoinsAndConverses & PID_B=$!
shoot "$A" inviter e2e_A_chat.png "$PID_A" & SHOT_A=$!
shoot "$B" joiner e2e_B_chat.png "$PID_B" & SHOT_B=$!
RESULT=0
wait "$PID_A" || RESULT=1
wait "$PID_B" || RESULT=1
wait "$SHOT_A" "$SHOT_B"
curl -ks "$NODE/getnotesjson" | python3 -I -m json.tool >"$OUT/e2e_getnotesjson.json"
[ "$RESULT" = 0 ] || exit 1
python3 -I "$XAT/scripts/check_notes.py" "$OUT/e2e_getnotesjson.json" 9 | tee "$OUT/e2e_notes_check.txt"

log "phase 3: node down, A sends and relaunches"
stop_node
run "$A" testInviterSendsWhileNodeIsDown & PID_A=$!
shoot "$A" offline e2e_A_offline.png "$PID_A"
wait "$PID_A"

log "phase 3: node back (empty board), A retries, B receives and replies"
start_node
run "$B" testJoinerReceivesRetried & PID_B=$!
run "$A" testInviterRetries
shoot "$B" joiner-retry e2e_B_retry.png "$PID_B"
wait "$PID_B"
run "$A" testInviterReceivesFinalReply & PID_A=$!
shoot "$A" inviter-retry e2e_A_retry.png "$PID_A"
wait "$PID_A"
curl -ks "$NODE/getnotesjson" | python3 -I -m json.tool >"$OUT/e2e_getnotesjson_after_retry.json"
python3 -I "$XAT/scripts/check_notes.py" "$OUT/e2e_getnotesjson_after_retry.json" 2 \
  | tee "$OUT/e2e_notes_check_after_retry.txt"

log "ALL PHASES PASSED — evidence in $OUT"
