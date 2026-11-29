#!/usr/bin/env python3
"""
Node identity and pin publication (spec §4.1, node side).

Checks that each node keeps one TLS key across restarts, that its pin equals the value openssl
computes from the certificate, and that /identity, /peers and /register carry pins
(learned by each node from its peer's /identity and checked against the TLS certificate).

    cd E2EE && .venv/bin/python dag/tests/identity_test.py [--base-port 8200]

Uses ports base..base+4. Exit status 0 = everything passed.
"""

import argparse
import hashlib
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import requests
import urllib3

DAG_DIR = Path(__file__).resolve().parent.parent
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

parser = argparse.ArgumentParser()
parser.add_argument("--base-port", type=int, default=8200)
args = parser.parse_args()

BASE = args.base_port
HTTP = requests.Session()
HTTP.trust_env = False
WORK = Path(tempfile.mkdtemp(prefix="dag-identity-"))
procs = {}
checks = 0


def check(condition, label):
    global checks
    if not condition:
        raise AssertionError(label)
    checks += 1
    print(f"  ok  {label}")


def openssl_pin(cert_pem: Path) -> str:
    """The pin as computed by hand with openssl (the command documented in identity.py)."""
    pipeline = (f"openssl x509 -in '{cert_pem}' -pubkey -noout"
                " | openssl pkey -pubin -outform der"
                " | openssl dgst -sha256 -binary | base64 | tr -d '\\n'")
    return subprocess.run(["bash", "-c", pipeline], check=True,
                          capture_output=True, text=True).stdout.strip()


def get(port, path, scheme="https"):
    r = HTTP.get(f"{scheme}://localhost:{port}{path}", verify=False, timeout=10)
    assert r.status_code == 200, f"GET {port}{path} -> {r.status_code}"
    return r.json()


def wait_for(predicate, timeout, label):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        try:
            if predicate():
                check(True, f"{label} ({time.monotonic() - start:.1f} s)")
                return
        except (requests.ConnectionError, requests.HTTPError):
            pass
        time.sleep(0.3)
    check(False, f"{label} (timed out after {timeout} s)")


def log_path(port):
    return WORK / f"node-{port}.log"


def start(port, identity_dir=None, boot=None, extra=()):
    cmd = [sys.executable, str(DAG_DIR / "main.py"), "-p", str(port), "--phone-ttl", "4", *extra]
    if identity_dir is not None:
        cmd += ["--identity-dir", str(identity_dir)]
    if boot:
        cmd += ["-b", boot]
    scheme = "http" if "--http" in extra else "https"
    with open(log_path(port), "a") as log:
        procs[port] = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT)
    wait_for(lambda: procs[port].poll() is None and get(port, "/identity", scheme), 20,
             f"node {port} up")


def stop(port):
    proc = procs.pop(port)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run():
    for port in range(BASE, BASE + 5):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                sys.exit(f"port {port} is already in use; pass --base-port")

    P1, P2, PA, PB, PH = BASE, BASE + 1, BASE + 2, BASE + 3, BASE + 4

    print("\n[1] first start creates a key pair, /identity reports its pin")
    dir1 = WORK / "identity-1"
    start(P1, identity_dir=dir1)
    ident = get(P1, "/identity")
    check(set(ident) == {"addr", "node_id", "pin_sha256"}, "/identity has addr, node_id, pin_sha256")
    check(ident["addr"] == f"localhost:{P1}", "/identity addr is the advertised address")
    expected = openssl_pin(dir1 / "cert.pem")
    check(ident["pin_sha256"] == expected, f"pin equals openssl's value ({expected})")
    check(f"Node pin_sha256: {expected}" in log_path(P1).read_text(), "pin printed at startup")
    key_mode = stat.S_IMODE((dir1 / "key.pem").stat().st_mode)
    check(key_mode == 0o600, f"private key is mode 0600 (got {oct(key_mode)})")
    cert_before = sha(dir1 / "cert.pem")
    stop(P1)

    print("\n[2] restart with the same identity dir reuses the key")
    start(P1, identity_dir=dir1)
    check(get(P1, "/identity")["pin_sha256"] == expected, "pin is the same after restart")
    check(sha(dir1 / "cert.pem") == cert_before, "certificate file was not regenerated")
    stop(P1)

    print("\n[3] a different identity dir is a different identity")
    other = WORK / "identity-other"
    start(P1, identity_dir=other)
    check(get(P1, "/identity")["pin_sha256"] != expected, "new dir gives a new pin")
    stop(P1)

    print("\n[4] default identity dir is dag/.node_identity/<port>/ and is reused")
    default_dir = DAG_DIR / ".node_identity" / str(P2)
    try:
        start(P2)
        check(default_dir.is_dir(), "default dir created under dag/.node_identity/<port>")
        pin_default = get(P2, "/identity")["pin_sha256"]
        check(pin_default == openssl_pin(default_dir / "cert.pem"), "default dir pin matches openssl")
        stop(P2)
        start(P2)
        check(get(P2, "/identity")["pin_sha256"] == pin_default, "default identity survives restart")
        stop(P2)
    finally:
        shutil.rmtree(DAG_DIR / ".node_identity" / str(P2), ignore_errors=True)

    print("\n[5] an incomplete identity dir is refused, not silently regenerated")
    broken = WORK / "identity-broken"
    broken.mkdir()
    shutil.copy(dir1 / "cert.pem", broken / "cert.pem")
    result = subprocess.run([sys.executable, str(DAG_DIR / "main.py"), "-p", str(P1),
                             "--identity-dir", str(broken)], capture_output=True, text=True,
                            timeout=30)
    check(result.returncode != 0 and "incomplete node identity" in result.stderr,
          "startup fails with a clear error")
    check(not (broken / "key.pem").exists(), "no key was generated over the incomplete dir")

    print("\n[6] pins travel in /peers and /register, learned from /identity")
    dir_a, dir_b = WORK / "identity-a", WORK / "identity-b"
    start(PA, identity_dir=dir_a)
    start(PB, identity_dir=dir_b, boot=f"localhost:{PA}")
    pin_a, pin_b = openssl_pin(dir_a / "cert.pem"), openssl_pin(dir_b / "cert.pem")

    def node_pin_in(port, addr):
        for p in get(port, "/peers")["peers"]:
            if p["addr"] == addr:
                return p.get("pin_sha256")
        return "absent"

    wait_for(lambda: node_pin_in(PA, f"localhost:{PB}") == pin_b, 20,
             f"A's /peers carries B's pin")
    wait_for(lambda: node_pin_in(PB, f"localhost:{PA}") == pin_a, 20,
             f"B's /peers carries A's pin")
    res = get(PA, "/peers")
    phones = [p for p in res["peers"] if p["kind"] == "phone"]
    nodes = [p for p in res["peers"] if p["kind"] == "node"]
    check(all("pin_sha256" in p for p in nodes), "every node entry has a pin_sha256 key")
    check(all("pin_sha256" not in p for p in phones), "phone entries carry no pin")
    reg = requests.post(f"https://localhost:{PA}/register", verify=False, timeout=10,
                        json={"addr": "192.0.2.30:7000", "kind": "phone", "node_id": "pinphone"})
    reg_nodes = {p["addr"]: p.get("pin_sha256") for p in reg.json()["peers"] if p["kind"] == "node"}
    check(reg_nodes.get(f"localhost:{PB}") == pin_b, "/register response carries pins too")
    check(all(p.get("pin_sha256") is None for p in reg.json()["peers"] if p["kind"] == "phone"),
          "/register phone entries carry no pin")

    print("\n[7] the pin of a node is refreshed, not replaced, when its key changes")
    # Stop B and restart it with a brand-new identity on the same port: A must refuse to
    # switch the pin silently. It keeps the old pin, counts failures and prunes B.
    stop(PB)
    start(PB, identity_dir=WORK / "identity-b2", boot=f"localhost:{PA}")
    # A re-checks each pin at most every 60 s (identity_ttl), so allow for that.
    wait_for(lambda: "presents a different key" in log_path(PA).read_text(), 100,
             "A notices B's key changed")
    check(node_pin_in(PA, f"localhost:{PB}") == pin_b, "A keeps B's old pin")
    check("Traceback" not in log_path(PA).read_text(), "no stack traces in A's log")
    stop(PB)

    print("\n[8] --http nodes have no TLS identity and publish a null pin")
    start(PH, extra=("--http",))
    check(get(PH, "/identity", scheme="http")["pin_sha256"] is None, "http node pin is null")
    stop(PH)

    for port in (P1, P2, PA, PB, PH):
        if port in procs:
            stop(port)
    check("Traceback" not in log_path(PA).read_text(), "no stack traces in A's log")


if __name__ == "__main__":
    print(f"node logs: {WORK}")
    try:
        run()
        print(f"\nPASS ({checks} checks)")
    except AssertionError as e:
        print(f"\nFAIL: {e}")
        sys.exit(1)
    finally:
        for port in list(procs):
            stop(port)
        print("all nodes stopped")
