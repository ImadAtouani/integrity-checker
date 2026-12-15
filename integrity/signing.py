"""Signature HMAC-SHA256 de la référence.

Sans signature, un attaquant qui modifie des fichiers peut aussi recalculer la référence :
la vérification ne verrait plus rien. Avec une clé secrète, gardée hors du dossier surveillé,
il ne peut pas produire une référence valide : toute retouche est détectée.

On signe le JSON sous une forme canonique (clés triées, sans espaces), pour que la signature
ne dépende pas de la mise en page du fichier.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path

SIGNATURE_ALGORITHM = "hmac-sha256"
KEY_BYTES = 32  # 256 bits, la taille de bloc utile de SHA-256


class SignatureError(Exception):
    """Clé absente ou invalide, ou référence dont la signature ne correspond pas."""


def default_key_path() -> Path:
    """Clé rangée dans le dossier personnel, hors de tout dossier surveillé."""
    return Path.home() / ".integrity" / "key"


def create_key(path: str | Path) -> bytes:
    """Crée une clé aléatoire, lisible par son seul propriétaire (0600 sous Linux et macOS).

    Refuse d'écraser une clé existante : cela rendrait invalides toutes les références déjà signées.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = secrets.token_bytes(KEY_BYTES)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise SignatureError(f"une clé existe déjà : {path}") from None
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(key.hex() + "\n")
    return key


def load_key(path: str | Path) -> bytes:
    try:
        text = Path(path).read_text(encoding="ascii").strip()
        key = bytes.fromhex(text)
    except FileNotFoundError:
        raise SignatureError(f"clé introuvable : {path}") from None
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise SignatureError(f"clé illisible : {path} ({exc})") from exc
    if len(key) < 16:
        raise SignatureError(f"clé trop courte : {path} (au moins 128 bits)")
    return key


def key_id(key: bytes) -> str:
    """Identifiant public de la clé : dit avec quelle clé une référence a été signée, sans la révéler."""
    return hashlib.sha256(b"integrity-key-id" + key).hexdigest()[:16]


def canonical(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(data: dict, key: bytes) -> dict:
    """Copie de `data` avec sa signature."""
    unsigned = {k: v for k, v in data.items() if k != "signature"}
    value = hmac.new(key, canonical(unsigned), hashlib.sha256).hexdigest()
    return {**unsigned, "signature": {"algorithm": SIGNATURE_ALGORITHM, "key_id": key_id(key),
                                      "value": value}}


def verify(data: dict, key: bytes) -> None:
    """Lève SignatureError si la référence n'est pas signée par cette clé, ou a été modifiée."""
    signature = data.get("signature")
    if not isinstance(signature, dict) or signature.get("algorithm") != SIGNATURE_ALGORITHM:
        raise SignatureError("référence non signée : impossible de savoir si elle a été modifiée")
    unsigned = {k: v for k, v in data.items() if k != "signature"}
    expected = hmac.new(key, canonical(unsigned), hashlib.sha256).hexdigest()
    # compare_digest : temps constant, la comparaison ne renseigne pas sur la bonne valeur
    if hmac.compare_digest(expected, str(signature.get("value", ""))):
        return
    if signature.get("key_id") != key_id(key):
        raise SignatureError("référence signée avec une autre clé")
    raise SignatureError("signature invalide : la référence a été modifiée après sa création")
