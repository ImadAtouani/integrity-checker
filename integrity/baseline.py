"""Empreinte de référence d'un dossier : SHA-256, taille, date et permissions de chaque fichier.

On parcourt le dossier sans jamais suivre les liens symboliques : un lien est enregistré
comme lien (avec sa cible), pas comme le fichier vers lequel il pointe. Sinon un lien
ajouté par un attaquant pourrait faire lire n'importe quel fichier du système, ou
faire tourner le parcours en rond. Les fichiers spéciaux (tubes nommés, sockets,
périphériques) sont ignorés : lire un tube nommé bloquerait le programme.
"""

from __future__ import annotations

import fnmatch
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
from .signing import SignatureError, sign, verify

FORMAT = "integrity-baseline"
FORMAT_VERSION = 2  # 2 : référence signée par HMAC
ALGORITHM = "sha256"
CHUNK_SIZE = 1024 * 1024  # lecture par blocs : un fichier de plusieurs Go ne remplit pas la mémoire
# Linux, macOS : O_NOFOLLOW refuse d'ouvrir un lien glissé à la place du fichier pendant le parcours,
# O_NONBLOCK évite de rester bloqué si c'est un tube nommé (sans effet sur un fichier ordinaire).
OPEN_FLAGS = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
              | getattr(os, "O_NONBLOCK", 0))
DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
# Parcours par descripteurs de dossier (openat) : un dossier remplacé par un lien pendant le parcours
# ne peut pas faire sortir de l'arborescence surveillée. Sous Windows, parcours par chemins.
USE_DIR_FD = (os.open in os.supports_dir_fd and os.scandir in os.supports_fd
              and hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"))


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
    exclude: list[str] = field(default_factory=list)  # motifs exclus, signés avec la référence
    signature: str = ""  # valeur HMAC, remplie par save et load (pas une donnée signée)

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
            "exclude": list(self.exclude),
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
            exclude = data.get("exclude", [])
            if not isinstance(exclude, list) or not all(isinstance(p, str) for p in exclude):
                raise ValueError("exclude")
            return cls(root=str(data["root"]), created_at=str(data["created_at"]), files=files,
                       errors=errors, exclude=exclude)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise BaselineError(f"référence incohérente ({exc})") from exc


def _entry_dict(entry: FileEntry) -> dict:
    data = asdict(entry)
    del data["path"]  # déjà la clé du dictionnaire
    return data


def hash_file(path: str | Path, dir_fd: int | None = None) -> tuple[str, os.stat_result]:
    """SHA-256 du contenu, et métadonnées lues sur le fichier ouvert.

    Taille, date et permissions viennent de fstat sur le même descripteur que le contenu :
    elles décrivent bien le fichier haché, même s'il est remplacé entre-temps.
    `dir_fd` : descripteur du dossier qui contient `path` (nom relatif).
    """
    fd = os.open(path, OPEN_FLAGS, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise OSError("ce n'est plus un fichier ordinaire")
        digest = hashlib.sha256()
        while chunk := f.read(CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest(), info


def _is_link(entry: os.DirEntry) -> bool:
    """Lien symbolique, ou dossier « point d'analyse » sous Windows (jonction, montage...).

    DirEntry.is_junction n'existe qu'à partir de Python 3.12 : on lit directement l'attribut
    FILE_ATTRIBUTE_REPARSE_POINT, pour que les jonctions ne soient jamais parcourues.
    """
    if entry.is_symlink():
        return True
    attributes = getattr(entry.stat(follow_symlinks=False), "st_file_attributes", 0)
    return bool(attributes & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)) and \
        entry.is_dir(follow_symlinks=False)


def _absolute(path: str | Path) -> Path:
    """Chemin absolu sans suivre le dernier élément : si un fichier de l'outil (journal, référence)
    est remplacé par un lien, c'est le lien qui est ignoré, jamais le fichier vers lequel il pointe."""
    path = Path(path)
    return path.parent.resolve() / path.name


def is_excluded(path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """Motifs à la manière de .gitignore, sensibles à la casse sur tous les systèmes :

    - sans « / » (`*.log`, `cache`) : comparé à chaque élément du chemin, donc à n'importe quel niveau ;
    - avec un « / » au début ou au milieu (`/config.php`, `var/cache/*`) : comparé au chemin complet
      depuis la racine du dossier surveillé.
    Un dossier exclu l'est avec tout son contenu. Un « / » final (`cache/`) est accepté et ignoré.
    """
    for pattern in patterns:
        pattern = pattern.strip()
        anchored = pattern.startswith("/") or "/" in pattern.strip("/")
        pattern = pattern.strip("/")
        if not pattern:
            continue
        if anchored:
            if fnmatch.fnmatchcase(path, pattern):
                return True
        elif any(fnmatch.fnmatchcase(part, pattern) for part in path.split("/")):
            return True
    return False


def _mode(info: os.stat_result) -> str:
    return format(stat.S_IMODE(info.st_mode), "o")


def scan(root: str | Path, skip: set[Path] | None = None,
         on_file: Callable[[str], None] | None = None, exclude: list[str] | tuple[str, ...] = ()) -> Baseline:
    """Parcourt `root` et calcule l'empreinte de chaque fichier.

    `skip` : chemins absolus à ignorer (le fichier de référence lui-même, s'il est rangé dans le dossier).
    `exclude` : motifs exclus (voir is_excluded) ; les dossiers exclus ne sont même pas parcourus.
    `on_file(chemin)` est appelé après chaque fichier (affichage de la progression).
    """
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"dossier introuvable : {root}")
    root = root.resolve()
    skip = {_absolute(p) for p in skip or ()}
    baseline = Baseline(root=str(root), created_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                        exclude=list(exclude))

    visited: set[tuple[int, int]] = set()  # dossiers déjà parcourus : jamais de boucle

    def walk(directory: Path, prefix: str, dir_fd: int | None) -> None:
        """`dir_fd` : descripteur ouvert de `directory` (Linux, macOS), ou None (Windows)."""
        try:
            info = os.fstat(dir_fd) if dir_fd is not None else os.stat(directory)
            if info.st_ino and (info.st_dev, info.st_ino) in visited:
                return
            visited.add((info.st_dev, info.st_ino))
            entries = sorted(os.scandir(dir_fd if dir_fd is not None else directory), key=lambda e: e.name)
        except OSError as exc:
            baseline.errors[prefix.rstrip("/") or "."] = exc.strerror or str(exc)
            return
        for entry in entries:
            rel = prefix + entry.name
            if is_excluded(rel, exclude):
                continue
            path = directory / entry.name
            name = entry.name if dir_fd is not None else path  # nom relatif au descripteur, ou chemin
            try:
                if _is_link(entry):
                    info = entry.stat(follow_symlinks=False)
                    baseline.files[rel] = FileEntry(rel, "symlink", info.st_size, info.st_mtime_ns,
                                                    _mode(info), target=os.readlink(name, dir_fd=dir_fd))
                elif entry.is_dir(follow_symlinks=False):
                    if dir_fd is None:
                        walk(path, rel + "/", None)
                    else:
                        sub = os.open(entry.name, DIR_FLAGS, dir_fd=dir_fd)  # refuse un lien
                        try:
                            walk(path, rel + "/", sub)
                        finally:
                            os.close(sub)
                    continue
                elif entry.is_file(follow_symlinks=False):
                    if path in skip:
                        continue
                    digest, info = hash_file(name, dir_fd=dir_fd)
                    baseline.files[rel] = FileEntry(rel, "file", info.st_size, info.st_mtime_ns,
                                                    _mode(info), sha256=digest)
                else:
                    continue  # tube nommé, socket, périphérique : jamais lu
            except OSError as exc:
                baseline.errors[rel] = exc.strerror or str(exc)
            if on_file:
                on_file(rel)

    if USE_DIR_FD:
        root_fd = os.open(root, DIR_FLAGS)
        try:
            walk(root, "", root_fd)
        finally:
            os.close(root_fd)
    else:
        walk(root, "", None)
    return baseline


def save(baseline: Baseline, path: str | Path, key: bytes) -> None:
    """Signe la référence avec `key`, puis l'écrit de façon atomique :
    en cas de coupure, l'ancienne référence reste intacte."""
    path = Path(path)
    signed = sign(baseline.to_dict(), key)
    baseline.signature = signed["signature"]["value"]
    text = json.dumps(signed, indent=2, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(prefix=".integrity-", suffix=".tmp", dir=path.parent or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def load(path: str | Path, key: bytes) -> Baseline:
    """Lit la référence et vérifie sa signature avant de lui faire confiance."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise BaselineError(f"référence introuvable : {path}") from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineError(f"référence illisible : {exc}") from exc
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise BaselineError("ce fichier n'est pas une référence créée par integrity")
    if data.get("version") == 1:
        raise BaselineError("référence non signée (format 1) : recréez-la avec integrity init")
    try:
        verify(data, key)
    except SignatureError as exc:
        raise BaselineError(str(exc)) from exc
    baseline = Baseline.from_dict(data)
    baseline.signature = data["signature"]["value"]
    return baseline
