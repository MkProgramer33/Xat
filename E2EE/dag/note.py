"""
note.py — Modelo de datos de una Nota y hashing DETERMINISTA.

Una Nota es un nodo del DAG (grafo dirigido acíclico) del Public Bulletin Board.
Su identidad ES su hash: dos notas con el mismo contenido canónico tienen el mismo
hash, y cualquier cambio en cualquier campo produce un hash distinto.

PIEZA CLAVE: la serialización canónica.
El hash se calcula sobre una serialización JSON DETERMINISTA de los campos. Para que
el "mismo contenido" produzca SIEMPRE el "mismo hash" (requisito imprescindible del
encadenamiento por hash), la serialización debe ser reproducible bit a bit:
  - sort_keys=True        -> el orden de las claves del dict no influye.
  - separators fijos      -> sin espacios incidentales que cambien los bytes.
  - parents ORDENADOS      -> el orden en que se eligieron los padres no influye.
  - encode("utf-8")       -> bytes deterministas para sha256.
Si esto no fuera determinista, recalcular el hash de la misma nota podría dar valores
distintos y romper toda la verificación de integridad.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Note:
    """Un nodo del DAG.

    Campos que entran en el hash (ver `canonical_bytes`):
      content   : el texto público de la nota.
      parents   : hashes (hex) de las notas padre. Normalmente 2 (k=2).
      nonce     : entero variado durante el minado (Proof of Work).
      timestamp : epoch (segundos), informativo pero forma parte de la identidad.
      pubkey    : placeholder de una clave efímera. NO hay firma real en el PoC;
                  aquí encajaría una firma sobre el hash (ver comentario abajo).
    """

    content: str
    parents: List[str] = field(default_factory=list)
    nonce: int = 0
    timestamp: int = field(default_factory=lambda: int(time.time()))
    pubkey: Optional[str] = None

    def canonical_bytes(self) -> bytes:
        """Serialización CANÓNICA y DETERMINISTA usada como entrada del sha256.

        Los `parents` se ordenan aquí para que el orden de selección de padres no
        afecte a la identidad de la nota. El resto de campos van en un dict con
        sort_keys, separadores compactos y codificación utf-8 fija.
        """
        payload = {
            "content": self.content,
            "parents": sorted(self.parents),  # orden irrelevante -> ordenamos
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "pubkey": self.pubkey,
        }
        # sort_keys + separators fijos => bytes reproducibles.
        return json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")

    def compute_hash(self) -> str:
        """sha256 hex de la serialización canónica. Esta es la IDENTIDAD de la nota.

        Nota sobre firmas (fuera de alcance del PoC): en un sistema real, el autor
        firmaría este hash con la clave privada asociada a `pubkey`, y los demás
        verificarían la firma antes de aceptar la nota. Aquí solo dejamos el campo.
        """
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    # --- Persistencia (to/from dict para volcado JSON del DAG) ---

    def to_dict(self) -> dict:
        return {
            "content": self.content,
            "parents": list(self.parents),
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "pubkey": self.pubkey,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Note":
        return cls(
            content=d["content"],
            parents=list(d.get("parents", [])),
            nonce=int(d.get("nonce", 0)),
            timestamp=int(d["timestamp"]),
            pubkey=d.get("pubkey"),
        )
