"""
p2p.py — Peers y replicación del nodo Python.

Modelo: los nodos Python son pares públicos siempre encendidos; los iPhones (tras NAT,
solo conexiones salientes) sincronizan con ellos, guardan su copia del DAG y minan sus
notas. No se conectan entre sí. Cualquier nodo sirve de entrada: todos anuncian todos
los nodos que conocen. De ahí dos reglas:

  * Un peer `phone` NO sirve HTTP: el nodo nunca lo llama. Vive mientras renueve su
    registro (heartbeat) y se olvida pasado `phone_ttl` sin noticias. Se identifica por
    su `node_id`, no por su dirección: la app no escucha y anuncia `"none"`. Como nadie
    puede conectar con un móvil, los móviles no se publican: /register, /peers y los
    endpoints de debug solo listan nodos.
  * Un peer `node` se contacta en cada vuelta del bucle de réplica y se olvida tras
    `max_failures` fallos seguidos. Cada nodo anuncia el pin de su clave (`pin_sha256`),
    que el replicador aprende de su `/identity` y contrasta con el certificado TLS.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from dag import NoteDAG, is_hash, parse_note
from identity import is_pin, split_addr, tls_pin

KINDS = ("phone", "node")
MAX_NODE_ID = 128
NO_ADDR = "none"  # dirección de un móvil: no escucha
FETCH_BATCH = 50  # notas por petición /getnotesbyhash
_ADDR = re.compile(r"(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+(?:%[A-Za-z0-9._-]+)?\]):([0-9]{1,5})")


def is_addr(value) -> bool:
    """True si `value` es "host:port" (IPv6 entre corchetes), sin ruta ni esquema."""
    if not isinstance(value, str) or len(value) > 262:
        return False
    m = _ADDR.fullmatch(value)
    return bool(m) and 0 < int(m.group(1)) <= 65535


@dataclass
class Peer:
    addr: str
    kind: str
    node_id: str
    last_seen: float
    failures: int = 0
    pin_sha256: Optional[str] = None  # solo nodos; None hasta verificarlo
    identity_checked: Optional[float] = None  # monotonic; cuándo se verificó por última vez

    def to_dict(self) -> dict:
        d = {"addr": self.addr, "kind": self.kind, "node_id": self.node_id}
        if self.kind == "node":
            d["pin_sha256"] = self.pin_sha256
        return d


def _key(addr: str, kind: str, node_id: str) -> str:
    """Clave en la tabla: los nodos por dirección, los móviles por `node_id`.

    El espacio no puede aparecer en una dirección, así que las claves no chocan.
    """
    return f"phone {node_id}" if kind == "phone" else addr


class PeerStore:
    """Tabla de peers, segura entre hilos. Nunca contiene al propio nodo."""

    def __init__(self, self_addr: str, self_id: str, phone_ttl: float = 120.0,
                 max_failures: int = 5, dead_ttl: float = 300.0,
                 identity_ttl: float = 60.0):
        self.self_addr = self_addr
        self.self_id = self_id
        self.phone_ttl = phone_ttl
        self.max_failures = max_failures
        self.dead_ttl = dead_ttl
        self.identity_ttl = identity_ttl  # cada cuánto se vuelve a verificar el pin
        self._peers: Dict[str, Peer] = {}  # clave: ver `_key`
        # Nodos podados: addr -> instante. Mientras estén aquí se ignoran si vuelven de
        # oídas (otro nodo aún no los habrá podado) y no se anuncian. Así un nodo muerto
        # no resucita rebotando entre peerstores. Los borra cualquier señal de vida.
        self._dead: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _is_self(self, addr: str, node_id: str) -> bool:
        return addr == self.self_addr or node_id == self.self_id

    def _prune_phones(self) -> None:
        """Requiere el lock."""
        limit = time.monotonic() - self.phone_ttl
        for key in [k for k, p in self._peers.items()
                    if p.kind == "phone" and p.last_seen < limit]:
            peer = self._peers.pop(key)
            print(f"[p2p] pruned phone {peer.node_id!r} at {peer.addr} "
                  f"(no heartbeat for {self.phone_ttl:g} s)")

    def register(self, addr: str, kind: str, node_id: str) -> None:
        """Alta o heartbeat de un peer que nos ha llamado él mismo."""
        # Un móvil puede anunciar cualquier dirección (p. ej. la de este nodo si el NAT
        # coincide): solo su node_id lo identifica, y nunca desplaza a un nodo.
        if node_id == self.self_id or (kind == "node" and addr == self.self_addr):
            return
        key = _key(addr, kind, node_id)
        with self._lock:
            old = self._peers.get(key)
            if kind == "node":
                self._dead.pop(addr, None)
            if old is None:
                print(f"[p2p] new {kind} peer {addr}"
                      + (f" ({node_id!r})" if kind == "phone" else ""))
            if old and kind == "node":
                # Que él nos llegue no prueba que nosotros lleguemos a él: los fallos
                # solo los borra un contacto saliente con éxito.
                old.node_id, old.last_seen = node_id, time.monotonic()
            else:
                self._peers[key] = Peer(addr, kind, node_id, time.monotonic())

    def learn_node(self, addr: str, node_id: str = "", configured: bool = False) -> None:
        """Nodo conocido de oídas (gossip) o por configuración (/addpeer, -b).

        No pisa lo que ya hay. Uno `configured` se acepta aunque esté podado (para
        reintentarlo), pero sigue sin anunciarse hasta que dé señales de vida.
        """
        if self._is_self(addr, node_id):
            return
        with self._lock:
            died = self._dead.get(addr)
            if died is not None and time.monotonic() - died > self.dead_ttl:
                del self._dead[addr]
                died = None
            if addr not in self._peers and (configured or died is None):
                self._peers[addr] = Peer(addr, "node", node_id, time.monotonic())

    def success(self, addr: str) -> None:
        with self._lock:
            peer = self._peers.get(addr)
            if peer and peer.kind == "node":
                peer.failures = 0
                peer.last_seen = time.monotonic()
                self._dead.pop(addr, None)

    def failure(self, addr: str) -> None:
        with self._lock:
            peer = self._peers.get(addr)
            if not peer or peer.kind != "node":
                return
            peer.failures += 1
            if peer.failures >= self.max_failures:
                del self._peers[addr]
                if addr not in self._dead:  # avisar una vez, no en cada reintento
                    print(f"[p2p] pruned node {addr} after {peer.failures} failures")
                self._dead[addr] = time.monotonic()

    def node_addrs(self) -> List[str]:
        with self._lock:
            return [a for a, p in self._peers.items() if p.kind == "node"]

    def identity_due(self, addr: str) -> bool:
        """True si al nodo `addr` hay que (re)verificarle el pin en esta vuelta."""
        with self._lock:
            peer = self._peers.get(addr)
            if not peer or peer.kind != "node":
                return False
            if peer.pin_sha256 is None or peer.identity_checked is None:
                return True
            return time.monotonic() - peer.identity_checked >= self.identity_ttl

    def pin_of(self, addr: str) -> Optional[str]:
        with self._lock:
            peer = self._peers.get(addr)
            return peer.pin_sha256 if peer and peer.kind == "node" else None

    def set_pin(self, addr: str, pin: str) -> None:
        """Guarda un pin ya verificado contra el certificado TLS del nodo."""
        with self._lock:
            peer = self._peers.get(addr)
            if peer and peer.kind == "node":
                peer.pin_sha256 = pin
                peer.identity_checked = time.monotonic()

    def advertised(self, exclude: Optional[Tuple[str, str, str]] = None) -> List[dict]:
        """Lista para /peers y /register: todos los nodos conocidos (nunca móviles).

        `exclude` = (addr, kind, node_id) del que llama.
        """
        skip = _key(*exclude) if exclude else None
        with self._lock:
            self._prune_phones()
            return [p.to_dict() for k, p in self._peers.items()
                    if p.kind == "node" and k != skip and k not in self._dead]

    def addrs(self) -> List[str]:
        """Direcciones de los nodos conocidos, para los endpoints de debug."""
        with self._lock:
            self._prune_phones()
            return [p.addr for p in self._peers.values() if p.kind == "node"]


class Replicator:
    """Bucle node<->node: gossip por /register y anti-entropía por /inventory."""

    def __init__(self, dag: NoteDAG, peers: PeerStore, client, scheme: str = "https",
                 boot_node: Optional[str] = None, interval: float = 3.0,
                 timeout: float = 5.0):
        self.dag = dag
        self.peers = peers
        self.client = client  # Fingerprint: sesión curl_cffi, verify=False
        self.scheme = scheme
        self.boot_node = boot_node
        self.interval = interval
        self.timeout = timeout
        # Ya avisados, para no repetir la misma línea en cada vuelta.
        self._down = set()
        self._rejected = set()

    def run(self) -> None:
        while True:
            try:
                self.step()
            except Exception as e:  # el bucle no debe morir nunca
                print(f"[p2p] replication error: {e!r}")
            time.sleep(self.interval)

    def step(self) -> None:
        # El boot node se reintenta siempre, aunque se haya podado: si vuelve, la red
        # se reengancha sola.
        if self.boot_node:
            self.peers.learn_node(self.boot_node, configured=True)
        self.peers.advertised()  # poda de teléfonos aunque nadie consulte
        for addr in self.peers.node_addrs():
            try:
                if self.scheme == "https" and self.peers.identity_due(addr):
                    self._identify(addr)
                self._gossip(addr)
                self._pull(addr)
            except Exception as e:
                if addr not in self._down:
                    self._down.add(addr)
                    print(f"[p2p] node {addr} unreachable: {_short(e)}")
                self.peers.failure(addr)
            else:
                if addr in self._down:
                    self._down.discard(addr)
                    print(f"[p2p] node {addr} reachable again")
                self.peers.success(addr)

    def _request(self, addr: str, path: str, body: Optional[dict] = None) -> dict:
        url = f"{self.scheme}://{addr}{path}"
        if body is None:
            response = self.client.get(url, timeout=self.timeout)
        else:
            response = self.client.post(url, json=body, timeout=self.timeout)
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict):
            raise ValueError(f"unexpected response from {path}")
        return data

    def _identify(self, addr: str) -> None:
        """Aprende el pin del nodo y lo contrasta con el certificado que presenta.

        Un pin ya conocido no se sustituye: si el nodo cambia de clave, se rechaza (y el
        fallo cuenta para la poda) en vez de aceptar la clave nueva en silencio.
        """
        pin = self._request(addr, "/identity").get("pin_sha256")
        if not is_pin(pin):
            raise ValueError("/identity has no valid pin_sha256")
        host, port = split_addr(addr)
        if tls_pin(host, port, timeout=self.timeout) != pin:
            raise ValueError("pin_sha256 does not match the TLS certificate")
        known = self.peers.pin_of(addr)
        if known is not None and known != pin:
            print(f"[p2p] node {addr} presents a different key than the pinned one; "
                  f"keeping the old pin")
            raise ValueError("key changed (pin mismatch)")
        self.peers.set_pin(addr, pin)
        if known is None:
            print(f"[p2p] pinned node {addr} ({pin})")

    def _gossip(self, addr: str) -> None:
        """Nos presentamos al nodo y aprendemos los nodos que él conoce."""
        data = self._request(addr, "/register", {
            "addr": self.peers.self_addr, "kind": "node", "node_id": self.peers.self_id,
        })
        # Los teléfonos ajenos no se copian: su heartbeat va a un nodo concreto y
        # copiarlos impediría que caducasen.
        for p in data.get("peers", []):
            if (isinstance(p, dict) and p.get("kind") == "node"
                    and is_addr(p.get("addr")) and isinstance(p.get("node_id"), str)):
                self.peers.learn_node(p["addr"], p["node_id"][:MAX_NODE_ID])

    def _pull(self, addr: str) -> None:
        """Descarga, valida e inserta las notas que el peer tiene y nosotros no."""
        hashes = self._request(addr, "/inventory").get("hashes", [])
        wanted = self.dag.missing(h for h in hashes if is_hash(h))
        accepted = 0
        for i in range(0, len(wanted), FETCH_BATCH):
            batch = wanted[i:i + FETCH_BATCH]
            notes = self._request(addr, "/getnotesbyhash", {"hashes": batch}).get("notes", {})
            for h in batch:
                if h not in notes:
                    continue
                try:
                    note = parse_note(notes[h])
                    if note.compute_hash() != h:
                        raise ValueError("hash mismatch")
                    self.dag.accept_note(note)
                    accepted += 1
                except ValueError as e:
                    if h not in self._rejected:
                        self._rejected.add(h)
                        print(f"[p2p] rejected note {h[:12]} from {addr}: {e}")
        if accepted:
            print(f"[p2p] replicated {accepted} note(s) from {addr}")


def _short(e: Exception) -> str:
    """Primera línea del error, sin traceback."""
    lines = str(e).splitlines()
    return f"{type(e).__name__}: {lines[0][:120] if lines else ''}"
