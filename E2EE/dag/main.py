import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from argparse import ArgumentParser
from flask import Flask, request, jsonify, Response
from dag import NoteDAG, parse_note
from p2p import KINDS, MAX_NODE_ID, NO_ADDR, PeerStore, Replicator, is_addr
from identity import load_or_create
from threading import Thread
from pathlib import Path
import random
import jsonpickle
from uuid import uuid4

from fingerprinting.fingerprint import Fingerprint


MAX_REQUEST_BYTES = 16 * 1024 * 1024

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = MAX_REQUEST_BYTES

parser = ArgumentParser()
parser.add_argument('-p', '--port', default=8000, type=int, required=True)
parser.add_argument('-m', '--post', action='store_true')
parser.add_argument('-b', '--boot-node', default=None, type=str,
                    help='host:port of a node to register with (and keep retrying)')
parser.add_argument('-i', '--node-id', default=str(uuid4()).split('-')[0], type=str)
parser.add_argument('-n', '--node-ip', default='localhost', type=str,
                    help='host other peers use to reach this node (LAN IP across machines)')
parser.add_argument('--public-addr', default=None, type=str,
                    help='host:port advertised as this node\'s address in /register, /peers '
                         'and gossip (default: node-ip:port)')
parser.add_argument('--http', action='store_true',
                    help='plain HTTP, both serving and node-to-node (local debugging only); '
                         'default is HTTPS')
parser.add_argument('--phone-ttl', default=120.0, type=float,
                    help='seconds without /register before a phone peer is forgotten')
parser.add_argument('--identity-dir', default=None, type=str,
                    help='directory with this node\'s TLS cert and key, created on first start '
                         'and reused afterwards (default: dag/.node_identity/<port>/)')
args = parser.parse_args()
if args.boot_node and not is_addr(args.boot_node):
    parser.error('--boot-node must be host:port')

SCHEME = 'http' if args.http else 'https'
SELF_ADDR = args.public_addr or f"{args.node_ip}:{args.port}"
if not is_addr(SELF_ADDR):
    parser.error('--public-addr (or --node-ip) must give a valid host:port')

# Identidad TLS estable: se crea una vez y se reutiliza (su pin es la identidad del nodo).
# Con --http no hay TLS, así que no hay identidad que anunciar.
IDENTITY = None
if not args.http:
    identity_dir = Path(args.identity_dir) if args.identity_dir else (
        Path(__file__).resolve().parent / '.node_identity' / str(args.port))
    try:
        IDENTITY = load_or_create(identity_dir)
    except ValueError as e:
        parser.error(str(e))
PIN_SHA256 = IDENTITY.pin_sha256 if IDENTITY else None

# Bulletin-board genesis: no balances, just an empty genesis block.
DAG = NoteDAG(3, 'uniform', rng=random.Random())
PEERS = PeerStore(SELF_ADDR, args.node_id, phone_ttl=args.phone_ttl)


def json_body() -> dict:
    """The request body if it is a JSON object, else {}."""
    payload = request.get_json(silent=True)
    return payload if isinstance(payload, dict) else {}


@app.route('/', methods=['GET'])
def index():
    return (
        f"Node_Id: {args.node_id}\n"
        f"Peerstore: {PEERS.addrs()}\n"
        f"MsgBlock: {DAG.snapshot()}"
    ), 200


# POST /addnote  body: {"to": "<64 hex>", "c": "<string>"}  -> {"hash": "<note hash>"}
@app.route('/addnote', methods=['POST'])
def addnote():
    payload = json_body()
    to = payload.get('to')
    c = payload.get('c')

    if not to or not c:
        return "Fields can't be empty", 400
    try:
        # Same limits as /putnotes: otherwise other peers would refuse the note.
        parse_note({"content": c, "pubkey": to, "parents": [], "nonce": 0, "timestamp": 0})
    except ValueError as e:
        return f"Invalid note: {e}", 400
    try:
        note = DAG.add_note(c, pubkey=to)
    except Exception as e:
        return f"Error adding new note: {e}", 500
    return jsonify({"hash": note.compute_hash()}), 200


# GET /getnotesjson            -> {"notes": {<hash>: {content,parents,nonce,timestamp,pubkey}}}
# GET /getnotesjson?to=<hex>   -> same shape, only notes whose pubkey == to
@app.route('/getnotesjson', methods=['GET'])
def getnotesjson():
    notes = DAG.snapshot(pubkey=request.args.get('to'))
    return Response(jsonpickle.encode({"notes": notes}, unpicklable=False),
                    mimetype='application/json'), 200


# GET /inventory -> {"hashes": [<hex>, ...]}
@app.route('/inventory', methods=['GET'])
def inventory():
    return jsonify({"hashes": DAG.inventory()}), 200


# POST /getnotesbyhash  body: {"hashes": [...]} -> {"notes": {hash: note_dict}} (found only)
@app.route('/getnotesbyhash', methods=['POST'])
def getnotesbyhash():
    hashes = json_body().get('hashes')
    if not isinstance(hashes, list):
        return jsonify({"error": "'hashes' must be a list"}), 400
    return jsonify({"notes": DAG.notes_by_hash(h for h in hashes if isinstance(h, str))}), 200


# POST /putnotes  body: {"notes": [note_dict, ...]} -> {"accepted": [hash], "rejected": n}
# Notes arrive already mined; they are stored as sent. "accepted" includes known ones.
@app.route('/putnotes', methods=['POST'])
def putnotes():
    notes = json_body().get('notes')
    if not isinstance(notes, list):
        return jsonify({"error": "'notes' must be a list"}), 400
    accepted, rejected = [], 0
    for d in notes:
        try:
            accepted.append(DAG.accept_note(parse_note(d)))
        except ValueError:
            rejected += 1
    return jsonify({"accepted": accepted, "rejected": rejected}), 200


# POST /register  body: {"addr": "host:port", "kind": "phone"|"node", "node_id": "..."}
#   -> {"self": "host:port", "peers": [{addr, kind, node_id}, ...]}  (caller excluded)
# "peers" lists nodes only. A phone doesn't listen and sends "addr": "none"; its
# registration is a heartbeat, keyed by node_id, that is not published to others.
@app.route('/register', methods=['POST'])
def register():
    payload = json_body()
    addr, kind, node_id = (payload.get(k) for k in ('addr', 'kind', 'node_id'))
    if kind not in KINDS:
        return jsonify({"error": "'kind' must be 'phone' or 'node'"}), 400
    if not (is_addr(addr) or (kind == "phone" and addr == NO_ADDR)):
        return jsonify({"error": "'addr' must be host:port ('none' allowed for phones)"}), 400
    if not isinstance(node_id, str) or not 0 < len(node_id) <= MAX_NODE_ID:
        return jsonify({"error": f"'node_id' must be a string of 1..{MAX_NODE_ID} chars"}), 400
    PEERS.register(addr, kind, node_id)
    peers = PEERS.advertised(exclude=(addr, kind, node_id))
    return jsonify({"self": SELF_ADDR, "peers": peers}), 200


# GET /identity -> {"addr": "host:port", "node_id": "...", "pin_sha256": "<b64>"|null}
# pin_sha256 = base64(SHA-256(SPKI DER)) of this node's TLS key (HPKP format).
@app.route('/identity', methods=['GET'])
def identity():
    return jsonify({"addr": SELF_ADDR, "node_id": args.node_id, "pin_sha256": PIN_SHA256}), 200


# GET /peers -> same shape as /register's response (nodes only)
@app.route('/peers', methods=['GET'])
def peers():
    return jsonify({"self": SELF_ADDR, "peers": PEERS.advertised()}), 200


# localhost:8000/getnotes
@app.route('/getnotes', methods=['GET'])
def getnotes():
    with DAG.lock:
        return str(jsonpickle.encode(DAG.notes)), 200

# localhost:8000/getchilds
@app.route('/getchilds', methods=['GET'])
def getchilds():
    with DAG.lock:
        return str(jsonpickle.encode(DAG.child_count)), 200

# localhost:8000/addpeer?peer=localhost:8001   (adds a node peer)
@app.route('/addpeer', methods=['GET'])
def addpeer():
    peer = request.args.get('peer')
    if not peer:
        return "Peer field can't be empty", 500
    if not is_addr(peer):
        return "Peer must be host:port", 400
    PEERS.learn_node(peer, configured=True)
    return f"Added peer: {peer}", 200

# localhost:8000/getpeerstore
@app.route('/getpeerstore', methods=['GET'])
def getpeerstore():
    return str({SELF_ADDR, *PEERS.addrs()}), 200


if __name__ == '__main__':
    sys.stdout.reconfigure(line_buffering=True)  # logs visible when redirected
    print('Input config', args)
    replicator = Replicator(DAG, PEERS, Fingerprint(), scheme=SCHEME,
                            boot_node=args.boot_node)
    Thread(target=replicator.run, daemon=True).start()
    if IDENTITY:
        print(f"Node identity: cert {IDENTITY.cert_path}")
        print(f"Node pin_sha256: {PIN_SHA256}")
    print(f"Serving on {SCHEME}://0.0.0.0:{args.port} as {SELF_ADDR}")
    app.run(
        host='0.0.0.0',
        port=args.port,
        ssl_context=None if args.http else (str(IDENTITY.cert_path), str(IDENTITY.key_path)),
    )
