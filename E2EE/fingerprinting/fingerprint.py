"""
Fingerprinting countermeasures para el bulletin-board E2EE chat.

Tres capas, todas detrás de la clase `Fingerprint`:

1. **Padding (Padmé)** — `pad`/`unpad`. Redondea el plaintext a un bucket de
   Padmé (Nikitin et al., PURBs 2019) antes de cifrar con AEAD. Overhead
   peor caso 11.1 %, leak ~log log n bits sobre la longitud real.

2. **JA3 mimicry** — `post`/`get` usan `curl_cffi` para suplantar el TLS
   Client Hello de Chrome 120 (cipher suites, extensiones, ALPN, orden de
   cabeceras HTTP). Sin esto, un observador pasivo ve que el flujo lo
   genera `python-requests` y deduce que es el cliente del proyecto.

3. **TLS server-side** — `ssl_context()` devuelve "adhoc" para `Flask.run`,
   que genera un cert self-signed por arranque. Esto solo cierra al
   observador pasivo: un MITM activo puede presentar otro self-signed.

Limitaciones conocidas (documentadas, no resueltas en esta iteración):
  - El servidor (werkzeug + ssl stdlib) deja una huella JARM que dice
    "Python". Falsearlo requiere cambiar de WSGI server.
  - `verify=False` en cliente — sin distribución out-of-band del cert
    no se puede pinear.
  - Header.dh (32 B fijos al inicio del ciphertext) no se pad-ea y sigue
    permitiendo agrupar txs por época DH.
"""

from __future__ import annotations

from typing import Optional

try:
    from curl_cffi import requests as _curl_requests
except ImportError as e:
    raise ImportError(
        "curl_cffi no está instalado. Ejecuta `uv add curl_cffi`."
    ) from e


# ---------------------------------------------------------------------------
# Padmé (Nikitin et al., PURBs 2019, Algoritmo 1)
# ---------------------------------------------------------------------------

_LENGTH_PREFIX = 4          # bytes big-endian con la longitud real
_MIN_PADDED_SIZE = 64       # nadie por debajo de esto, hide trivial messages


def _padme_size(length: int) -> int:
    """Bucket Padmé al que se redondea un mensaje de `length` bytes.

    E = floor(log2(L))                    # posición del MSB
    S = floor(log2(E)) + 1                # bits para representar E
    lastBits = E - S                      # bits a poner a cero
    """
    if length < 2:
        return length
    E = length.bit_length() - 1
    S = E.bit_length()                    # = floor(log2(E)) + 1
    last_bits = E - S
    if last_bits <= 0:
        return length
    mask = (1 << last_bits) - 1
    return (length + mask) & ~mask


def _pad(data: bytes) -> bytes:
    """Length-prefix + relleno con ceros hasta el bucket Padmé."""
    prefixed = len(data).to_bytes(_LENGTH_PREFIX, "big") + data
    target = max(_padme_size(len(prefixed)), _MIN_PADDED_SIZE)
    return prefixed + b"\x00" * (target - len(prefixed))


def _unpad(padded: bytes) -> bytes:
    """Lee el length prefix y recorta el zero-fill."""
    if len(padded) < _LENGTH_PREFIX:
        raise ValueError("padded blob too short for length prefix")
    length = int.from_bytes(padded[:_LENGTH_PREFIX], "big")
    end = _LENGTH_PREFIX + length
    if end > len(padded):
        raise ValueError(
            f"declared length {length} exceeds padded blob ({len(padded)} B)"
        )
    return padded[_LENGTH_PREFIX:end]


# ---------------------------------------------------------------------------
# Fachada
# ---------------------------------------------------------------------------

class Fingerprint:
    """Fachada de las tres capas anti-fingerprinting.

    Uso típico cliente:
        fp = Fingerprint()
        fp.post("https://validator/addtx", json={"to": ..., "msg": ...})
        Fingerprint.pad(plaintext) / Fingerprint.unpad(padded)

    Uso típico validador:
        app.run(host=..., port=..., ssl_context=Fingerprint.ssl_context())
    """

    DEFAULT_IMPERSONATE = "chrome120"

    def __init__(
        self,
        impersonate: str = DEFAULT_IMPERSONATE,
        verify: bool = False,
    ):
        # Sesión persistente: reusa conexiones TLS y mantiene la huella JA3
        # consistente entre requests.
        self._session = _curl_requests.Session(impersonate=impersonate)
        self._verify = verify

    # ------ Padding ----------------------------------------------------

    @staticmethod
    def pad(data: bytes) -> bytes:
        """Aplica Padmé. Se llama ANTES de cifrar con AEAD."""
        return _pad(data)

    @staticmethod
    def unpad(padded: bytes) -> bytes:
        """Revierte `pad`. Se llama DESPUÉS de descifrar."""
        return _unpad(padded)

    # ------ HTTP con JA3 suplantado ------------------------------------

    def post(
        self,
        url: str,
        *,
        json: Optional[dict] = None,
        timeout: float = 5.0,
    ):
        return self._session.post(
            url, json=json, timeout=timeout, verify=self._verify
        )

    def get(self, url: str, *, timeout: float = 5.0):
        return self._session.get(url, timeout=timeout, verify=self._verify)

    # ------ TLS server-side --------------------------------------------

    @staticmethod
    def ssl_context() -> str:
        """Self-signed efímero (Werkzeug genera el cert al arrancar).

        Limitación: la huella JARM del servidor sigue siendo "Python ssl
        stdlib" — no la falseamos en esta iteración.
        """
        return "adhoc"
