"""Comparaison de l'état actuel d'un dossier avec sa référence.

On compare le contenu (SHA-256), pas seulement la taille et la date : un attaquant peut
remettre l'ancienne date sur un fichier modifié (« timestomping »), il ne peut pas lui
redonner son empreinte. À l'inverse, un fichier seulement « touché » (date changée,
contenu identique) n'est pas signalé.
"""

from __future__ import annotations

from dataclasses import dataclass

from .baseline import Baseline, FileEntry

ADDED, DELETED, MODIFIED = "added", "deleted", "modified"
PERMISSIONS, MOVED, UNREADABLE = "permissions", "moved", "unreadable"
# Ordre d'affichage, du plus grave au moins grave
KINDS = (MODIFIED, DELETED, ADDED, MOVED, PERMISSIONS, UNREADABLE)
LABELS = {
    MODIFIED: "modifié",
    DELETED: "supprimé",
    ADDED: "ajouté",
    MOVED: "déplacé",
    PERMISSIONS: "permissions changées",
    UNREADABLE: "devenu illisible",
}


@dataclass(frozen=True)
class Change:
    kind: str
    path: str
    detail: str = ""
    old: FileEntry | None = None
    new: FileEntry | None = None


def octets(size: int) -> str:
    return f"{size} octet" if size < 2 else f"{size} octets"


def _describe(entry: FileEntry) -> str:
    return f"lien vers {entry.target}" if entry.kind == "symlink" else octets(entry.size)


def _content_change(old: FileEntry, new: FileEntry) -> str | None:
    """Description du changement de contenu, ou None si le contenu est identique."""
    if old.kind != new.kind:
        return f"{_describe(old)} → {_describe(new)}"
    if old.kind == "symlink":
        return None if old.target == new.target else f"cible : {old.target} → {new.target}"
    if old.sha256 == new.sha256:
        return None
    if old.size == new.size:
        return f"contenu différent, même taille ({octets(new.size)})"
    return f"{octets(old.size)} → {octets(new.size)}"


def _unreadable(path: str, errors: dict[str, str]) -> str | None:
    """Raison pour laquelle `path` n'a pas pu être lu : erreur sur lui ou sur un dossier parent."""
    if path in errors:
        return errors[path]
    parts = path.split("/")
    for i in range(len(parts) - 1, 0, -1):
        parent = "/".join(parts[:i])
        if parent in errors:
            return f"dossier {parent} illisible : {errors[parent]}"
    return None


def compare(reference: Baseline, current: Baseline) -> list[Change]:
    """Liste des différences, triée par gravité puis par chemin."""
    changes: list[Change] = []
    old_files, new_files = reference.files, current.files

    for path in old_files.keys() & new_files.keys():
        old, new = old_files[path], new_files[path]
        detail = _content_change(old, new)
        if detail:
            changes.append(Change(MODIFIED, path, detail, old, new))
        # Permissions comparées entre fichiers seulement : sous Linux, un lien a toujours 777
        if old.kind == new.kind == "file" and old.mode != new.mode:
            changes.append(Change(PERMISSIONS, path, f"{old.mode} → {new.mode}", old, new))

    gone = sorted(old_files.keys() - new_files.keys())
    deleted = []
    for path in gone:
        reason = _unreadable(path, current.errors)
        if reason is None:
            deleted.append(path)
        else:  # fichier, ou dossier parent, devenu illisible : ce n'est pas une suppression
            changes.append(Change(UNREADABLE, path, reason, old_files[path], None))
    # Erreur nouvelle sur un chemin inconnu de la référence : fichier ou dossier ajouté mais illisible.
    # Il doit être signalé, sinon un « chmod 000 » suffirait à cacher un ajout.
    for path, reason in sorted(current.errors.items()):
        if path not in old_files and path not in reference.errors \
                and not any(p.startswith(path + "/") for p in gone):
            changes.append(Change(UNREADABLE, path, f"nouveau : {reason}"))
    added = sorted(new_files.keys() - old_files.keys())

    # Déplacement : un fichier disparu dont le contenu exact réapparaît ailleurs.
    # Les fichiers vides sont exclus : ils ont tous la même empreinte.
    by_hash: dict[str, list[str]] = {}
    for path in added:
        entry = new_files[path]
        if entry.kind == "file" and entry.size:
            by_hash.setdefault(entry.sha256, []).append(path)
    moved_to: set[str] = set()
    for path in deleted:
        old = old_files[path]
        candidates = by_hash.get(old.sha256, []) if old.kind == "file" and old.size else []
        if candidates:
            target = candidates.pop(0)
            moved_to.add(target)
            changes.append(Change(MOVED, path, f"→ {target}", old, new_files[target]))
        else:
            changes.append(Change(DELETED, path, _describe(old), old, None))
    for path in added:
        if path not in moved_to:
            changes.append(Change(ADDED, path, _describe(new_files[path]), None, new_files[path]))

    return sorted(changes, key=lambda c: (KINDS.index(c.kind), c.path))


def summary(changes: list[Change]) -> dict[str, int]:
    counts: dict[str, int] = {kind: 0 for kind in KINDS}
    for change in changes:
        counts[change.kind] += 1
    return counts
