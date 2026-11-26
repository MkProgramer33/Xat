"""
middleware.py — puente entre la UI del cliente y la API del DAG.

El cliente inicializa el protocolo una sola vez y deja ese estado en BOOT_KEYS.
El middleware usa ese estado para:
	1. cifrar mensajes con `/protocol`,
	2. usar las direcciones derivadas por el protocolo,
	3. descifrar mensajes entrantes con el mismo ratchet,
	4. publicar y leer notas del DAG usando la huella TLS fingerprintada.

La API de salida coincide con el endpoint `/addnote` del nodo DAG.
"""

from __future__ import annotations

import base64
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Lock
from typing import Callable, Optional


ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "dag") not in sys.path:
	sys.path.insert(0, str(ROOT / "dag"))

from note import Note
from fingerprinting.fingerprint import Fingerprint


BOOT_KEYS = None


@dataclass(frozen=True)
class PreparedNote:
	"""Representación de una nota cifrada lista para salir al DAG."""

	to: str
	payload_json: str
	header_b64: str
	ciphertext_b64: str


@dataclass(frozen=True)
class InboxMessage:
	"""Mensaje recuperado desde el DAG para una dirección destino concreta."""

	hash: str
	note: Note
	plaintext: str


class Middleware:
	"""Prepara mensajes de usuario para el tablón DAG y vigila la bandeja."""

	InboxHandler = Callable[[InboxMessage], None]

	def __init__(
	    self,
	    validator_url: str = "https://localhost:8000",
	    *,
	    fingerprint: Optional[Fingerprint] = None,
	    boot_keys: Optional[dict] = None,
	) -> None:
	    self.validator_url = validator_url.rstrip("/")
	    self.fingerprint = fingerprint or Fingerprint()
	    self.boot_keys = boot_keys or BOOT_KEYS
	    if not self.boot_keys:
	        raise ValueError("BOOT_KEYS must be initialized before Middleware")

	    self.ratchet = self.boot_keys["ratchet"]
	    self.send_address = self.boot_keys["send_address"]
	    self.recv_address = self.boot_keys["recv_address"]
	    self._lock = Lock()

	@staticmethod
	def pad_message(message: str) -> bytes:
	    """Aplica el padding Padmé al texto plano."""
	    return Fingerprint.pad(message.encode("utf-8"))

	@staticmethod
	def encode_message(padded: bytes) -> str:
	    """Codifica bytes para meterlos en JSON."""
	    return base64.b64encode(padded).decode("ascii")

	def _serialize_payload(self, header: bytes, ciphertext: bytes) -> tuple[str, str, str]:
	    header_b64 = self.encode_message(header)
	    ciphertext_b64 = self.encode_message(ciphertext)
	    payload_json = json.dumps(
	        {"ciphertext": ciphertext_b64, "header": header_b64},
	        ensure_ascii=False,
	        sort_keys=True,
	        separators=(",", ":"),
	    )
	    return payload_json, header_b64, ciphertext_b64

	def prepare(self, message: str) -> tuple[PreparedNote, bytes]:
	    """Cifra el mensaje y construye la carga útil del DAG.

	    Devuelve la nota cifrada y la próxima dirección de envío calculada por el
	    protocolo.
	    """
	    padded = self.pad_message(message)
	    with self._lock:
	        send_address = self.send_address
	        header, ciphertext, next_send_address = self.ratchet.encrypt(
	            padded,
	            send_address,
	        )
	    payload_json, header_b64, ciphertext_b64 = self._serialize_payload(header, ciphertext)
	    prepared = PreparedNote(
	        to=send_address.hex(),
	        payload_json=payload_json,
	        header_b64=header_b64,
	        ciphertext_b64=ciphertext_b64,
	    )
	    return prepared, next_send_address

	def post(self, message: str, timeout: float = 5.0):
	    """Cifra la nota, la publica en el DAG y avanza la dirección de envío."""
	    prepared, next_send_address = self.prepare(message)
	    response = self.fingerprint.post(
	        f"{self.validator_url}/addnote",
	        json={"to": prepared.to, "c": prepared.payload_json},
	        timeout=timeout,
	    )
	    response.raise_for_status()
	    with self._lock:
	        self.send_address = next_send_address
	    return prepared, response

	def fetch_notes(self, timeout: float = 5.0) -> dict[str, dict]:
	    """Recupera el DAG serializado y devuelve el mapa hash -> nota."""
	    response = self.fingerprint.get(
	        f"{self.validator_url}/getnotesjson",
	        timeout=timeout,
	    )
	    response.raise_for_status()
	    payload = json.loads(response.text)
	    notes = payload.get("notes", {})
	    if not isinstance(notes, dict):
	        raise ValueError("Formato de DAG inesperado: 'notes' no es un diccionario")
	    return notes

	def _decrypt_note(self, note_data: dict) -> Optional[str]:
	    """Recupera el texto original a partir del payload cifrado del DAG."""
	    try:
	        payload = json.loads(note_data["content"])
	        header = base64.b64decode(payload["header"])
	        ciphertext = base64.b64decode(payload["ciphertext"])
	    except Exception:
	        return None

	    try:
	        with self._lock:
	            plaintext, next_recv_address = self.ratchet.decrypt(
	                header,
	                ciphertext,
	                self.recv_address,
	            )
	            self.recv_address = next_recv_address
	        return Fingerprint.unpad(plaintext).decode("utf-8")
	    except Exception:
	        return None

	def inbox_for(self, *, seen_hashes: Optional[set[str]] = None,
	             timeout: float = 5.0) -> list[InboxMessage]:
	    """Devuelve los mensajes nuevos dirigidos a la dirección de recepción actual."""
	    # `or set()` would silently replace an empty caller-supplied set and
	    # lose the "seen" bookkeeping, so test for None explicitly.
	    if seen_hashes is None:
	        seen_hashes = set()
	    inbox: list[InboxMessage] = []
	    with self._lock:
	        current_recv_address = self.recv_address.hex()
	    for stored_hash, note_data in self.fetch_notes(timeout=timeout).items():
	        if stored_hash in seen_hashes:
	            continue
	        if not isinstance(note_data, dict):
	            continue
	        if note_data.get("pubkey") != current_recv_address:
	            continue
	        # Mark seen whether or not it decrypts: a junk/forged note must not be
	        # retried on every poll. _decrypt_note is transactional, so a failure
	        # leaves the ratchet state untouched.
	        seen_hashes.add(stored_hash)
	        plaintext = self._decrypt_note(note_data)
	        if plaintext is None:
	            continue
	        inbox.append(
	            InboxMessage(
	                hash=stored_hash,
	                note=Note.from_dict(note_data),
	                plaintext=plaintext,
	            )
	        )
	    return inbox

	def watch_inbox(
	    self,
	    *,
	    handler: Optional[InboxHandler] = None,
	    poll_interval: float = 2.0,
	    stop_event: Optional[Event] = None,
	    timeout: float = 5.0,
	) -> None:
	    """Vigila el DAG en bucle y dispara `handler` para mensajes nuevos."""
	    seen_hashes: set[str] = set()
	    while True:
	        if stop_event is not None and stop_event.is_set():
	            return
	        for message in self.inbox_for(seen_hashes=seen_hashes, timeout=timeout):
	            if handler is not None:
	                handler(message)
	            else:
	                print(f"[inbox:{self.recv_address.hex()[:16]}] {message.hash[:16]}… -> {message.plaintext}")
	        time.sleep(poll_interval)
