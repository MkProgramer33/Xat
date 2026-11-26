import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from argparse import ArgumentParser
from flask import Flask, request
from dag import NoteDAG
from threading import Thread
from note import Note
import time
import random
import jsonpickle
from uuid import uuid4

from fingerprinting.fingerprint import Fingerprint


app = Flask(__name__)

parser = ArgumentParser()
parser.add_argument('-p', '--port', default=8000, type=int, required=True)
parser.add_argument('-m', '--post', action='store_true')
parser.add_argument('-b', '--boot-node', default=None, type=str)
parser.add_argument('-i', '--node-id', default=str(uuid4()).split('-')[0], type=str)
parser.add_argument('-n', '--node-ip', default='localhost', type=str)
args = parser.parse_args()

# Bulletin-board genesis: no balances, just an empty genesis block.
DAG = NoteDAG(3, 'uniform', f"{args.node_ip}:{args.port}", args.node_id, rng=random.Random(7))
print('Input config', args)


def gossip_loop():
    while True:
        DAG.gossip_peerstore()
        time.sleep(10)

def request_mempool_loop():
    while True:
        DAG.request_mempool()
        time.sleep(3)


Thread(target=gossip_loop, daemon=True).start()
Thread(target=request_mempool_loop, daemon=True).start()

Thread(
    target=app.run,
    kwargs={'host': '0.0.0.0', 'port': args.port, 'ssl_context': Fingerprint.ssl_context()}
).start()


@app.route('/', methods=['GET'])
def index():
    return (
        f"Node_Id: {DAG.node_id}\n"
        f"Peerstore: {DAG.peerstore}\n"
        f"MsgBlock: {DAG.notes}"
    ), 200


# POST localhost:5000/addtx  body: {"sender": "...", "to": "...", "msg": "<ciphertext>"}
@app.route('/addnote', methods=['POST'])
def addtx():
    payload = request.get_json(silent=True) or {}
    to = payload.get('to')
    c = payload.get('c')

    if not to or not c:
        return "Fields can't be empty", 400
    try:
        DAG.add_note(c, pubkey=to)
    except Exception as e:
        return f"Error adding new note: {e}", 500
    return f"Added note to the pool: {c}", 200


# localhost:5000/addpeer?peer=localhost:5001
@app.route('/addpeer', methods=['GET'])
def addpeer():
    peer = request.args.get('peer')
    if not peer:
        return "Peer field can't be empty", 500
    DAG.add_peer(peer)
    return f"Added peer: {peer}", 200


# localhost:5000/getnotes
@app.route('/getnotes', methods=['GET'])
def getblockchain():
    return str(jsonpickle.encode(DAG.notes)), 200

# localhost:5000/getchildnotes
@app.route('/getchilds', methods=['GET'])
def getblockchain():
    return str(jsonpickle.encode(DAG.child_count)), 200

# localhost:5000/getpeerstore
@app.route('/getpeerstore', methods=['GET'])
def getpeerstore():
    return str(DAG.peerstore), 200




