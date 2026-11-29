"""
identity.py — Identidad TLS estable de un nodo y su pin de clave pública.

Cada nodo genera UNA vez un certificado autofirmado (EC P-256) y su clave privada, los
guarda en disco y los reutiliza en cada arranque. La clave pública es lo que identifica al
nodo: su **pin** es el SHA-256 de la SubjectPublicKeyInfo DER, codificado en base64 (el mismo
formato que HPKP `pin-sha256`). Puede comprobarse con openssl:

    openssl x509 -in cert.pem -pubkey -noout \\
      | openssl pkey -pubin -outform der \\
      | openssl dgst -sha256 -binary | base64

El pin sobrevive a la renovación del certificado (misma clave) y no depende de nombres ni
de la dirección del nodo.

Límite honesto: el pin solo se aprende en el primer contacto (TOFU). Un MitM presente en ese
primer contacto puede plantar su clave; los móviles lo mitigan guardando el pin que ven.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import os
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CERT_FILE = "cert.pem"
KEY_FILE = "key.pem"
COMMON_NAME = "xat-node"
VALIDITY = datetime.timedelta(days=3650)


@dataclass(frozen=True)
class Identity:
    cert_path: Path
    key_path: Path
    pin_sha256: str  # base64 of SHA-256 over the SPKI DER


def spki_pin(cert: x509.Certificate) -> str:
    """Pin HPKP-style de un certificado: base64(SHA-256(SPKI DER))."""
    der = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def spki_pin_from_der(cert_der: bytes) -> str:
    return spki_pin(x509.load_der_x509_certificate(cert_der))


def _generate(cert_path: Path, key_path: Path) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, COMMON_NAME)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + VALIDITY)
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    # La clave privada nunca es legible por otros usuarios.
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def load_or_create(directory: Path) -> Identity:
    """Carga la identidad de `directory`, o la crea si no existe.

    Si solo existe una de las dos piezas, o no se puede leer, lanza ValueError en vez de
    regenerar: una clave nueva cambiaría el pin y dejaría fuera a los peers que ya lo
    conocen. Para empezar de cero hay que borrar el directorio a mano.
    """
    directory.mkdir(parents=True, exist_ok=True)
    cert_path, key_path = directory / CERT_FILE, directory / KEY_FILE
    present = [p.exists() for p in (cert_path, key_path)]
    if not any(present):
        _generate(cert_path, key_path)
    elif not all(present):
        raise ValueError(f"incomplete node identity in {directory} (delete it to start over)")
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    except (OSError, ValueError) as e:
        raise ValueError(f"cannot read node identity in {directory}: {e}") from e
    if cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) != key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo):
        raise ValueError(f"certificate and key in {directory} do not match")
    return Identity(cert_path, key_path, spki_pin(cert))


def tls_pin(host: str, port: int, timeout: float = 5.0) -> str:
    """Pin del certificado que presenta un servidor TLS, sin verificarlo.

    Se usa para contrastar el `pin_sha256` que anuncia un nodo en /identity: si no coinciden,
    el nodo que responde no es el dueño de esa clave.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der: Optional[bytes] = tls.getpeercert(binary_form=True)
    if not der:
        raise ValueError("peer presented no certificate")
    return spki_pin_from_der(der)


def split_addr(addr: str) -> tuple[str, int]:
    """'host:port' o '[ipv6]:port' -> (host, port)."""
    host, _, port = addr.rpartition(":")
    return host.strip("[]"), int(port)


def is_pin(value) -> bool:
    """True si `value` es un pin SHA-256 en base64 (44 caracteres, 32 bytes)."""
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except ValueError:
        return False
