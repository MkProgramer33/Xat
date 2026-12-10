#!/usr/bin/env python3
"""
End-to-end test of the node API and node<->node replication.

Starts three real nodes (A on BASE, B and C on BASE+1/+2 with `-b localhost:BASE`),
later a fourth on BASE+3 with `--public-addr`, exercises them over HTTP(S) and stops them. Exit status 0 = everything passed.

    cd E2EE && .venv/bin/python dag/tests/replication_test.py [--base-port 8000] [--http]
"""

import argparse
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests
import urllib3

DAG_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(DAG_DIR))
from dag import NoteDAG  # noqa: E402

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PHONE_TTL = 4
DIFFICULTY = 3  # must match the node
TO = "aa" * 32

parser = argparse.ArgumentParser()
parser.add_argument("--base-port", type=int, default=8000)
parser.add_argument("--http", action="store_true")
args = parser.parse_args()

SCHEME = "http" if args.http else "https"
A, B, C = (f"localhost:{args.base_port + i}" for i in range(3))
D = f"127.0.0.1:{args.base_port + 3}"  # started with --public-addr
LOG_DIR = Path(tempfile.mkdtemp(prefix="dag-replication-"))
HTTP = requests.Session()
HTTP.trust_env = False
procs = {}
checks = 0


def check(condition, label):
    global checks
    if not condition:
        raise AssertionError(label)
    checks += 1
    print(f"  ok  {label}")


def call(method, node, path, body=None, status=200):
    r = HTTP.request(method, f"{SCHEME}://{node}{path}", json=body, verify=False, timeout=10)
    assert r.status_code == status, f"{method} {node}{path} -> {r.status_code}: {r.text[:200]}"
    return r


def get(node, path):
    return call("GET", node, path).json()


def post(node, path, body):
    return call("POST", node, path, body).json()


def wait_for(predicate, timeout, label):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        try:
            if predicate():
                check(True, f"{label} ({time.monotonic() - start:.1f} s)")
                return
        except requests.ConnectionError:
            pass
        time.sleep(0.2)
    check(False, f"{label} (timed out after {timeout} s)")


def start(node, boot=None, extra=()):
    port = node.rsplit(":", 1)[1]
    cmd = [sys.executable, str(DAG_DIR / "main.py"), "-p", port,
           "--phone-ttl", str(PHONE_TTL), *extra]
    if boot:
        cmd += ["-b", boot]
    if args.http:
        cmd += ["--http"]
    print(f"$ python dag/main.py {' '.join(cmd[2:])}")
    log = open(LOG_DIR / f"node-{port}.log", "a")
    procs[node] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    log.close()
    wait_for(lambda: procs[node].poll() is None and get(node, "/inventory"), 20, f"{node} up")


def stop(node):
    proc = procs.pop(node)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def peer_addrs(node):
    return {p["addr"] for p in get(node, "/peers")["peers"]}


def has(node, h):
    return h in get(node, "/inventory")["hashes"]


def add_note(node, content):
    h = post(node, "/addnote", {"to": TO, "c": content})["hash"]
    print(f"  /addnote on {node} -> {h}")
    return h


def run():
    for node in (A, B, C, D):
        port = int(node.rsplit(":", 1)[1])
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                sys.exit(f"port {port} is already in use; pass --base-port")

    print("\n[1] three nodes, gossip")
    start(A)
    start(B, boot=A)
    start(C, boot=A)
    for node in (A, B, C):
        wait_for(lambda n=node: peer_addrs(n) == {A, B, C} - {n}, 15,
                 f"{node} knows the other two nodes")

    print("\n[2] /addnote on A replicates to B and C")
    first = add_note(A, "hello from A")
    for node in (B, C):
        wait_for(lambda n=node: has(n, first), 10, f"note reaches {node}")
    original = get(A, f"/getnotesjson?to={TO}")["notes"]
    check(get(B, "/getnotesjson")["notes"] == original == get(C, "/getnotesjson")["notes"],
          "identical note_dict on all three")
    check(get(B, f"/getnotesjson?to={'bb' * 32}")["notes"] == {}, "?to= filters")
    check(post(B, "/getnotesbyhash", {"hashes": [first, "0" * 64]})["notes"]
          == {first: original[first]}, "/getnotesbyhash returns only found notes")

    print("\n[3] /putnotes with notes mined elsewhere")
    miner = NoteDAG(difficulty=DIFFICULTY)
    parent = miner.add_note("mined outside: parent", pubkey=TO)
    child = miner.add_note("mined outside: child ñ 🕯️", pubkey=None)
    ph, ch = parent.compute_hash(), child.compute_hash()
    check(child.parents == [ph], "child references parent")

    res = post(B, "/putnotes", {"notes": [child.to_dict()]})
    print(f"  /putnotes (child first) -> {res}")
    check(res == {"accepted": [ch], "rejected": 0}, "note with unknown parent accepted")
    res = post(B, "/putnotes", {"notes": [parent.to_dict(), child.to_dict()]})
    print(f"  /putnotes (parent + repeat) -> {res}")
    check(res == {"accepted": [ph, ch], "rejected": 0}, "idempotent")
    check(len(get(B, "/inventory")["hashes"]) == 3, "no duplicates")
    check(post(B, "/getnotesbyhash", {"hashes": [ph, ch]})["notes"]
          == {ph: parent.to_dict(), ch: child.to_dict()}, "fields preserved (not re-mined)")
    childs = get(B, "/getchilds")
    check(childs[ph] == 1 and childs[ch] == 0, "late parent is not a tip")
    for node in (A, C):
        wait_for(lambda n=node: has(n, ph) and has(n, ch), 10, f"pushed notes reach {node}")

    tampered = dict(parent.to_dict())
    for i in range(1000):  # make sure the altered hash really misses the target
        tampered["content"] = f"tampered {i}"
        if not NoteDAG(DIFFICULTY)._meets_target(
                type(parent).from_dict(tampered).compute_hash()):
            break
    before = set(get(B, "/inventory")["hashes"])
    res = post(B, "/putnotes", {"notes": [tampered]})
    print(f"  /putnotes (tampered) -> {res}")
    check(res == {"accepted": [], "rejected": 1}, "tampered note rejected")

    def mined(**override):
        """A note with valid PoW that breaks one type/size rule."""
        note = type(parent).from_dict(parent.to_dict())
        for k, v in override.items():
            setattr(note, k, v)
        miner.mine(note)
        return note.to_dict()

    bad = [
        mined(content="x" * (64 * 1024 + 1)),
        mined(content=7),
        mined(parents=[ph] * 9),
        mined(parents=["abc"]),
        mined(pubkey="zz" * 32),
        {**parent.to_dict(), "nonce": str(parent.nonce)},
        {**parent.to_dict(), "timestamp": True},
        {**parent.to_dict(), "content": "\ud800"},
        {k: v for k, v in parent.to_dict().items() if k != "pubkey"},
        "not a note",
    ]
    res = post(B, "/putnotes", {"notes": bad})
    check(res == {"accepted": [], "rejected": len(bad)}, f"{len(bad)} malformed notes rejected")
    check(set(get(B, "/inventory")["hashes"]) == before, "nothing rejected was stored")
    limit = mined(content="x" * (64 * 1024))
    check(post(B, "/putnotes", {"notes": [limit]})["rejected"] == 0, "64 KiB content accepted")
    for path, body in (("/putnotes", []), ("/getnotesbyhash", {}),
                       ("/addnote", {"to": "short", "c": "x"}),
                       ("/register", {"addr": "a/b:1", "kind": "phone", "node_id": "p"}),
                       ("/register", {"addr": "h:1", "kind": "toaster", "node_id": "p"}),
                       ("/register", {"addr": "h:1", "kind": "phone"})):
        call("POST", B, path, body, status=400)
    check(True, "invalid requests get 400")
    call("GET", B, "/addpeer?peer=" + C)
    check(C in call("GET", B, "/getpeerstore").text, "/addpeer and /getpeerstore work")

    print(f"\n[4] phone registration and pruning (--phone-ttl {PHONE_TTL})")
    # A listening socket plays the phone, to prove nodes never connect to it.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.setblocking(False)
    phone = f"127.0.0.1:{listener.getsockname()[1]}"
    body = {"addr": phone, "kind": "phone", "node_id": "phone-1"}
    res = post(A, "/register", body)
    print(f"  /register -> {res}")
    check(res["self"] == A and {p["addr"] for p in res["peers"]} == {B, C},
          "response has self + nodes, without the caller")
    quiet = {"addr": "none", "kind": "phone", "node_id": "phone-2"}
    res = post(A, "/register", quiet)
    check({(p["addr"], p["kind"]) for p in res["peers"]} == {(B, "node"), (C, "node")},
          "a phone sending 'none' registers and is told about nodes only")
    check({p["kind"] for p in get(A, "/peers")["peers"]} == {"node"}, "/peers lists no phones")
    check(phone not in call("GET", A, "/getpeerstore").text
          and phone not in call("GET", A, "/").text, "nor do the debug endpoints")
    for _ in range(PHONE_TTL):  # heartbeat well past the TTL, only for phone-1
        time.sleep(1.5)
        post(A, "/register", body)
    wait_for(lambda: "pruned phone 'phone-2'" in log_text(A), PHONE_TTL + 3, "silent phone pruned")
    check("pruned phone 'phone-1'" not in log_text(A), "heartbeat keeps the phone alive")
    wait_for(lambda: "pruned phone 'phone-1'" in log_text(A), PHONE_TTL + 6,
             "phone pruned once silent")
    try:
        listener.accept()
        connected = True
    except BlockingIOError:
        connected = False
    listener.close()
    check(not connected, "no node ever connected to the phone")

    # All phones advertise the same thing ("none"): they are told apart by node_id.
    for node_id in ("twin-1", "twin-2", "twin-1"):
        post(A, "/register", {"addr": "none", "kind": "phone", "node_id": node_id})
    check(all(log_text(A).count(f"new phone peer none ('{i}')") == 1 for i in ("twin-1", "twin-2")),
          "phones are keyed by node_id, not addr")
    post(A, "/register", {"addr": B, "kind": "phone", "node_id": "impostor"})
    check((B, "node") in {(p["addr"], p["kind"]) for p in get(A, "/peers")["peers"]},
          "a phone cannot replace a node entry with the same addr")
    call("POST", A, "/register", {"addr": "none", "kind": "node", "node_id": "n"}, status=400)
    check(True, "'none' is refused for nodes")

    print("\n[5] --public-addr and peer exchange")
    start(D, boot=C, extra=("--public-addr", D))
    check(get(D, "/peers")["self"] == D, "node advertises --public-addr as self")
    for node in (A, B, C):
        wait_for(lambda n=node: D in peer_addrs(n), 15, f"{node} learns {D} (joined via C)")
    res = post(B, "/register", {"addr": "192.0.2.20:6000", "kind": "phone", "node_id": "p3"})
    check({(p["addr"], p["kind"]) for p in res["peers"]} == {(n, "node") for n in (A, C, D)},
          "a phone learns every other node from any one node")
    wait_for(lambda: first in get(D, "/inventory")["hashes"], 10, f"{D} replicates old notes")
    stop(D)
    ghost = "127.0.0.1:1"  # nothing listens there
    post(A, "/register", {"addr": ghost, "kind": "node", "node_id": "ghost"})
    check(ghost in peer_addrs(A), "a known node is listed at once, before being dialed")
    wait_for(lambda: not {D, ghost} & (peer_addrs(A) | peer_addrs(B) | peer_addrs(C)), 40,
             "dead nodes disappear from every node")
    time.sleep(7)
    check(not {D, ghost} & (peer_addrs(A) | peer_addrs(B) | peer_addrs(C)),
          "and stay gone")

    print("\n[6] kill A: B and C carry on")
    stop(A)
    second = add_note(B, "hello from B, bootstrap is gone")
    wait_for(lambda: has(C, second), 10, f"note reaches {C} without A")
    wait_for(lambda: A not in peer_addrs(B) | peer_addrs(C), 30, "A no longer advertised")
    wait_for(lambda: f"pruned node {A}" in log_text(B) and f"pruned node {A}" in log_text(C),
             30, "A pruned after 5 failures")
    time.sleep(7)
    check(peer_addrs(B) == {C} and peer_addrs(C) == {B}, "dead node is not resurrected")

    print("\n[7] A comes back empty and catches up")
    start(A)
    wait_for(lambda: set(get(A, "/inventory")["hashes"]) == set(get(B, "/inventory")["hashes"]),
             15, "restarted A has every note again")

    for node in (A, B, C):
        check("Traceback" not in log_text(node), f"no stack traces in {node} log")


def log_text(node):
    return (LOG_DIR / f"node-{node.rsplit(':', 1)[1]}.log").read_text()


if __name__ == "__main__":
    print(f"node logs: {LOG_DIR}")
    try:
        run()
        print(f"\nPASS ({checks} checks)")
    except AssertionError as e:
        print(f"\nFAIL: {e}")
        sys.exit(1)
    finally:
        for node in list(procs):
            stop(node)
        print("all nodes stopped")
