"""Empreinte de référence d'un dossier : SHA-256, taille, date et permissions de chaque fichier.

On parcourt le dossier sans jamais suivre les liens symboliques : un lien est enregistré
comme lien (avec sa cible), pas comme le fichier vers lequel il pointe. Sinon un lien
ajouté par un attaquant pourrait faire lire n'importe quel fichier du système, ou
faire tourner le parcours en rond. Les fichiers spéciaux (tubes nommés, sockets,
périphériques) sont ignorés : lire un tube nommé bloquerait le programme.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

FORMAT = "integrity-baseline"
FORMAT_VERSION = 1
ALGORITHM = "sha256"
CHUNK_SIZE = 1024 * 1024  # lecture par blocs : un fichier de plusieurs Go ne remplit pas la mémoire
# O_NOFOLLOW (Linux, macOS) : refuse d'ouvrir un lien qui aurait remplacé le fichier pendant le parcours
OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)


class BaselineError(Exception):
    """Fichier de référence illisible, d'un autre format ou incohérent."""


@dataclass(frozen=True)
class FileEntry:
    path: str          # chemin relatif au dossier surveillé, avec des « / »
    kind: str          # "file" ou "symlink"
    size: int
    mtime_ns: int
    mode: str          # permissions en octal, par exemple "644" (« 444 » = lecture seule sous Windows)
    sha256: str = ""   # contenu du fichier ; vide pour un lien
    target: str = ""   # cible d'un lien symbolique


@dataclass
class Baseline:
    root: str
    created_at: str
    files: dict[str, FileEntry] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)  # fichiers illisibles : chemin -> raison

    @property
    def total_size(self) -> int:
        return sum(entry.size for entry in self.files.values())

    def to_dict(self) -> dict:
        return {
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "tool": f"integrity {__version__}",
            "algorithm": ALGORITHM,
            "root": self.root,
            "created_at": self.created_at,
            "files": {path: _entry_dict(entry) for path, entry in sorted(self.files.items())},
            "errors": dict(sorted(self.errors.items())),
        }

    @classmethod
    def from_dict(cls, data: dict) -> Baseline:
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise BaselineError("ce fichier n'est pas une référence créée par integrity")
        if data.get("version") != FORMAT_VERSION or data.get("algorithm") != ALGORITHM:
            raise BaselineError(f"version de référence non prise en charge : {data.get('version')}")
        try:
            files = {}
            for path, info in data["files"].items():
                entry = FileEntry(path=path, **info)
                if entry.kind not in ("file", "symlink") or not isinstance(entry.size, int):
                    raise ValueError(path)
                files[path] = entry
            errors = {str(k): str(v) for k, v in data.get("errors", {}).items()}
            return cls(root=str(data["root"]), created_at=str(data["created_at"]), files=files,
                       errors=errors)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise BaselineError(f"référence incohérente ({exc})") from exc


def _entry_dict(entry: FileEntry) -> dict:
    data = asdict(entry)
    del data["path"]  # déjà la clé du dictionnaire
    return data


def hash_file(path: str | Path) -> tuple[str, os.stat_result]:
    """SHA-256 du contenu, et métadonnées lues sur le fichier ouvert.

    Taille, date et permissions viennent de fstat sur le même descripteur que le contenu :
    elles décrivent bien le fichier haché, même s'il est remplacé entre-temps.
    """
    fd = os.open(path, OPEN_FLAGS)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("ce n'est plus un fichier ordinaire")
        digest = hashlib.sha256()
        while chunk := f.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest(), info


def _is_junction(entry: os.DirEntry) -> bool:
    """Jonction Windows (lien de dossier) : traitée comme un lien, jamais parcourue."""
    is_junction = getattr(entry, "is_junction", None)  # Python 3.12 et plus
    return bool(is_junction and is_junction())


def _mode(info: os.stat_result) -> str:
    return format(stat.S_IMODE(info.st_mode), "o")


def scan(root: str | Path, skip: set[Path] | None = None,
         on_file: Callable[[str], None] | None = None) -> Baseline:
    """Parcourt `root` et calcule l'empreinte de chaque fichier.

    `skip` : chemins absolus à ignorer (le fichier de référence lui-même, s'il est rangé dans le dossier).
    `on_file(chemin)` est appelé après chaque fichier (affichage de la progression).
    """
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"dossier introuvable : {root}")
    root = root.resolve()
    skip = {p.resolve() for p in skip or ()}
    baseline = Baseline(root=str(root), created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def walk(directory: Path, prefix: str) -> None:
        try:
            entries = sorted(os.scandir(directory), key=lambda e: e.name)
        except OSError as exc:
            baseline.errors[prefix.rstrip("/") or "."] = exc.strerror or str(exc)
            return
        for entry in entries:
            rel = prefix + entry.name
            path = Path(entry.path)
            try:
                if entry.is_symlink() or _is_junction(entry):
                    info = entry.stat(follow_symlinks=False)
                    baseline.files[rel] = FileEntry(rel, "symlink", info.st_size, info.st_mtime_ns,
                                                    _mode(info), target=os.readlink(path))
                elif entry.is_dir(follow_symlinks=False):
                    walk(path, rel + "/")
                    continue
                elif entry.is_file(follow_symlinks=False):
                    if path in skip:
                        continue
                    digest, info = hash_file(path)
                    baseline.files[rel] = FileEntry(rel, "file", info.st_size, info.st_mtime_ns,
                                                    _mode(info), sha256=digest)
                else:
                    continue  # tube nommé, socket, périphérique : jamais lu
            except OSError as exc:
                baseline.errors[rel] = exc.strerror or str(exc)
            if on_file:
                on_file(rel)

    walk(root, "")
    return baseline


def save(baseline: Baseline, path: str | Path) -> None:
    """Écriture atomique : en cas de coupure, l'ancienne référence reste intacte."""
    path = Path(path)
    text = json.dumps(baseline.to_dict(), indent=2, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".integrity-", suffix=".tmp", dir=path.parent or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def load(path: str | Path) -> Baseline:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BaselineError(f"référence introuvable : {path}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"référence illisible : {exc}") from exc
    return Baseline.from_dict(data)
