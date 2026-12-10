#!/usr/bin/env bash
# End-to-end test of the network: three Python nodes, two iOS simulators whose only seed is
# https://localhost:18000 (the app's default), and the real UI.
#
#   a) pair by invite and exchange messages with every node up
#   b) kill the seed node: messages flow through the nodes learned by peer exchange
#   c) kill every node: new messages stay pending on the phones; restart one node, empty:
#      it catches up from the phones and the messages are delivered
#   d) relaunch one app (that node still up): history persists, messages still flow;
#      then the seed returns, empty, and gets the whole conversation
#
#   xat/scripts/e2e_p2p.sh [output-dir]      (default: xat/build/e2e_p2p)
#
# Environment: SIM_A, SIM_B   simulator names (default: "iPhone 17", "iPhone 17 Pro")
#              DERIVED_DATA   Xcode derived data directory (default: a temporary one)
#
# Ports 18000-18002 must be free. Port 8000 is never touched.
# WARNING: removes the xat app (with its chats and settings) from both simulators first.
set -euo pipefail

XAT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT="$(dirname "$XAT")"
OUT="${1:-$XAT/build/e2e_p2p}"
SIM_A="${SIM_A:-iPhone 17}"
SIM_B="${SIM_B:-iPhone 17 Pro}"
BUNDLE=kalokagathia.xat
PORTS="18000 18001 18002"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/xat-p2p.XXXXXX")"
DD="${DERIVED_DATA:-$WORK/dd}"
BOOTED=()
SUMMARY="$OUT/p2p_summary.txt"
: >"$SUMMARY"

log() { printf '\n[p2p %s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$SUMMARY"; }
say() { printf '  %s\n' "$*" | tee -a "$SUMMARY"; }
die() { say "FAIL: $*"; exit 1; }

udid() {
  xcrun simctl list devices available -j | python3 -I -c '
import json, sys
name = sys.argv[1]
found = [d["udid"] for runtime, ds in sorted(json.load(sys.stdin)["devices"].items())
         if "iOS-26" in runtime for d in ds if d["name"] == name]
sys.exit("no iOS 26 simulator named " + name) if not found else print(found[-1])' "$1"
}

up() { curl -ks --max-time 2 "https://localhost:$1/inventory" >/dev/null; }

# start_node <port> : 18001 and 18002 join through 18000.
start_node() {
  local port="$1" boot=()
  up "$port" && die "something is already listening on port $port"
  [ "$port" != 18000 ] && boot=(-b localhost:18000)
  printf '\n=== start %s ===\n' "$(date +%H:%M:%S)" >>"$OUT/p2p_node_$port.log"
  PORT="$port" "$ROOT/E2EE/run_node.sh" --public-addr "localhost:$port" ${boot[@]+"${boot[@]}"} \
    >>"$OUT/p2p_node_$port.log" 2>&1 &
  echo $! >"$WORK/node-$port.pid"
  for _ in $(seq 1 180); do
    up "$port" && { say "node $port up (--public-addr localhost:$port ${boot[*]-})"; return 0; }
    kill -0 "$(cat "$WORK/node-$port.pid")" 2>/dev/null || break
    sleep 1
  done
  die "node $port did not start, see $OUT/p2p_node_$port.log"
}

stop_node() {
  local port="$1" file="$WORK/node-$1.pid"
  [ -f "$file" ] || return 0
  kill "$(cat "$file")" 2>/dev/null || true
  wait "$(cat "$file")" 2>/dev/null || true
  rm -f "$file"
  up "$port" && die "node $port is still answering"
  say "node $port killed"
}

cleanup() {
  local pids
  pids="$(jobs -p)"
  for port in $PORTS; do
    [ -f "$WORK/node-$port.pid" ] && kill "$(cat "$WORK/node-$port.pid")" 2>/dev/null || true
  done
  [ -n "$pids" ] && kill $pids 2>/dev/null || true
  for device in ${BOOTED[@]+"${BOOTED[@]}"}; do xcrun simctl shutdown "$device" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT

STARTED="$(date '+%Y-%m-%d %H:%M:%S')"
A="$(udid "$SIM_A")"
B="$(udid "$SIM_B")"
[ "$A" != "$B" ] || die "SIM_A and SIM_B must differ"
for port in $PORTS; do
  up "$port" && die "something is already listening on port $port"
  rm -f "$OUT/p2p_node_$port.log"
done

log "building once for the simulator"
xcodebuild build-for-testing -project "$XAT/xat.xcodeproj" -scheme xatE2E \
  -destination 'generic/platform=iOS Simulator' -derivedDataPath "$DD" -quiet >"$OUT/p2p_build.log" 2>&1 \
  || { tail -40 "$OUT/p2p_build.log"; exit 1; }
XCTESTRUN="$(ls -t "$DD"/Build/Products/xatE2E_*.xctestrun | head -1)"
APP="$DD/Build/Products/Debug-iphonesimulator/xat.app"

log "booting $SIM_A (A=$A) and $SIM_B (B=$B)"
for device in "$A" "$B"; do
  xcrun simctl boot "$device" 2>/dev/null || true
  BOOTED+=("$device")
  xcrun simctl bootstatus "$device" -b >/dev/null
  xcrun simctl uninstall "$device" "$BUNDLE" 2>/dev/null || true
  # Settings written with `simctl spawn … defaults write` outlive the app: reset them too.
  xcrun simctl spawn "$device" defaults delete "$BUNDLE" >/dev/null 2>&1 || true
  xcrun simctl install "$device" "$APP"
done

# run <udid> <test method> : runs one side.
run() {
  local device="$1" test="$2"
  if TEST_RUNNER_E2E_DIR="$WORK" \
     xcodebuild test-without-building -xctestrun "$XCTESTRUN" \
       -destination "platform=iOS Simulator,id=$device" \
       -only-testing:"xatUITests/EndToEndTests/$test" \
       -resultBundlePath "$WORK/$test.xcresult" >"$OUT/p2p_$test.log" 2>&1 \
     && grep -q "Executed 1 test, with 0 failures" "$OUT/p2p_$test.log"; then
    say "PASS $test"
  else
    say "FAIL $test (see $OUT/p2p_$test.log)"
    grep -E "error:|XCTAssert|Executed" "$OUT/p2p_$test.log" | head -20
    return 1
  fi
}

# Takes the screenshots the tests ask for, until killed.
screenshots() {
  while true; do
    for request in "$WORK"/*.shot; do
      [ -e "$request" ] || continue
      name="$(basename "$request" .shot)"
      if [ "${name%%-*}" = A ]; then device="$A"; else device="$B"; fi
      xcrun simctl io "$device" screenshot "$OUT/p2p_$name.png" >/dev/null 2>&1 || true
      rm -f "$request"
      touch "$WORK/$name.done"
      echo "  screenshot $OUT/p2p_$name.png"
    done
    sleep 0.5
  done
}

# Waits until both tests stand at a checkpoint.
meet() {
  local step="$1"
  for _ in $(seq 1 900); do
    [ -f "$WORK/A.$step.reached" ] && [ -f "$WORK/B.$step.reached" ] && { say "both apps finished step $step"; return 0; }
    kill -0 "$PID_A" 2>/dev/null && kill -0 "$PID_B" 2>/dev/null || break
    sleep 0.5
  done
  wait "$PID_A" || true
  wait "$PID_B" || true
  die "a test did not reach checkpoint $step"
}
release() { touch "$WORK/go.$1"; }

notes_on() { curl -ks --max-time 3 "https://localhost:$1/inventory" | python3 -I -c 'import json,sys; print(len(json.load(sys.stdin)["hashes"]))'; }

# expect_notes <step> <port> <count> : waits for the node to hold exactly that many
# notes, saves its output and checks that it is only ciphertext at changing addresses.
expect_notes() {
  local step="$1" port="$2" count="$3" have=0
  for _ in $(seq 1 90); do
    have="$(notes_on "$port" 2>/dev/null || echo 0)"
    [ "$have" -ge "$count" ] && break
    sleep 1
  done
  local dump="$OUT/p2p_getnotesjson_${step}_$port.json"
  curl -ks "https://localhost:$port/getnotesjson" | python3 -I -m json.tool >"$dump"
  python3 -I "$XAT/scripts/check_notes.py" "$dump" "$count" >"$OUT/p2p_check_${step}_$port.txt" \
    || { cat "$OUT/p2p_check_${step}_$port.txt"; die "node $port: expected $count ciphertext notes, has $have"; }
  say "node $port /getnotesjson: $(grep '^notes:' "$OUT/p2p_check_${step}_$port.txt")"
}

hashes_in() { python3 -I -c 'import json,sys; print("\n".join(sorted(json.load(open(sys.argv[1]))["notes"])))' "$1"; }

log "starting three nodes"
for port in $PORTS; do start_node "$port"; done

screenshots & SHOTS=$!

log "pairing: A creates an invite; it is moved to B's pasteboard"
run "$A" testInviterCreatesInvite
xcrun simctl pbpaste "$A" | xcrun simctl pbcopy "$B"
INVITE_LENGTH="$(xcrun simctl pbpaste "$B" | tr -d '[:space:]' | wc -c | tr -d ' ')"
[ "$INVITE_LENGTH" = 172 ] || die "unexpected invite length $INVITE_LENGTH"

log "a) B joins; messages both ways with all nodes up"
run "$A" testInviter & PID_A=$!
run "$B" testJoiner & PID_B=$!
meet a
for port in $PORTS; do expect_notes a "$port" 3; done
for port in $PORTS; do
  curl -ks "https://localhost:$port/peers" | python3 -I -m json.tool >"$OUT/p2p_peers_a_$port.json"
done
grep -q '"phone"' "$OUT"/p2p_peers_a_*.json && die "a node publishes its phones"
say "phones registered at node 18000: $(grep -c 'new phone peer' "$OUT/p2p_node_18000.log" || true) (none listed in /peers)"

log "b) killing the seed node 18000"
stop_node 18000
release a
meet b
up 18000 && die "node 18000 came back"
for port in 18001 18002; do expect_notes b "$port" 5; done

log "c) killing every node"
stop_node 18001
stop_node 18002
release b
meet offline
for port in $PORTS; do up "$port" && die "node $port is up while the phones are offline"; done
say "no node answered: A3/B3 were written and stayed pending on the phones"

log "c) restarting node 18002 alone (empty board, nobody to replicate from)"
start_node 18002
release offline
meet c
expect_notes c 18002 7
LATE="$(comm -13 <(hashes_in "$OUT/p2p_getnotesjson_b_18002.json") <(hashes_in "$OUT/p2p_getnotesjson_c_18002.json") | wc -l | tr -d ' ')"
[ "$LATE" = 2 ] || die "expected the 2 notes created while no node was up, found $LATE"
say "node 18002 now has the $LATE notes created while every node was down"
if awk '/^=== start/{part=""} {part=part"\n"$0} END{print part}' "$OUT/p2p_node_18002.log" | grep -q "replicated"; then
  die "node 18002 replicated from another node"
fi
say "its log shows no node-to-node replication: the phones pushed the notes"

log "d) B relaunches with node 18002 up"
release c
meet d
expect_notes d 18002 9

log "d) node 18000 returns, empty, and receives the whole conversation"
start_node 18000
expect_notes d 18000 9
release d

RESULT=0
wait "$PID_A" || RESULT=1
wait "$PID_B" || RESULT=1
kill "$SHOTS" 2>/dev/null || true
stop_node 18000
stop_node 18002
for device in "$A" "$B"; do
  xcrun simctl spawn "$device" log show --start "$STARTED" --info --style compact \
    --predicate 'subsystem == "kalokagathia.xat"' >"$OUT/p2p_applog_$([ "$device" = "$A" ] && echo A || echo B).log" 2>/dev/null || true
done
[ "$RESULT" = 0 ] || die "a UI test failed"

log "ALL STEPS PASSED — evidence in $OUT"
