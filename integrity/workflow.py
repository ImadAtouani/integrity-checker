"""Création et ouverture d'une référence : les mêmes règles pour la ligne de commande et l'application."""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Callable
from pathlib import Path

from . import history
from .baseline import Baseline, BaselineError, load, save, scan
from .signing import create_key, load_key


def own_files(key_path: Path, *others: Path) -> set[Path]:
    """Fichiers de l'outil (clé, historique, référence) : jamais comptés comme changements,
    même s'ils sont rangés dans le dossier surveillé."""
    return {Path(key_path), history.history_path(key_path), *map(Path, others)}


def is_inside(path: str | Path, folder: str | Path) -> bool:
    return Path(folder).resolve() in Path(path).resolve().parents


def default_reference_path(folder: str | Path, key_path: str | Path) -> Path:
    """Référence rangée à côté de la clé, hors du dossier surveillé : un nom lisible et une empreinte
    du chemin complet (deux dossiers « site » différents n'ont pas la même référence)."""
    root = os.path.normcase(str(Path(folder).resolve()))
    name = re.sub(r"[^\w.-]", "_", Path(root).name)[:40] or "racine"
    digest = hashlib.sha256(root.encode("utf-8", "surrogatepass")).hexdigest()[:12]
    return Path(key_path).parent / "references" / f"{name}-{digest}.json"


def create_reference(folder: str | Path, output: str | Path, key_path: str | Path,
                     exclude: list[str] | tuple[str, ...] = (),
                     on_file: Callable[[str], None] | None = None) -> tuple[Baseline, bool]:
    """Calcule, signe et enregistre la référence. Renvoie (référence, clé créée à l'instant)."""
    output, key_path = Path(output), Path(key_path)
    created = not key_path.exists()
    key = create_key(key_path) if created else load_key(key_path)
    baseline = scan(folder, skip=own_files(key_path, output), exclude=exclude, on_file=on_file)
    output.parent.mkdir(parents=True, exist_ok=True)
    save(baseline, output, key)
    history.record(key_path, key, baseline.root, baseline.signature)
    return baseline, created


def open_reference(reference_path: str | Path, key_path: str | Path, folder: str | Path | None = None,
                   other_folder: bool = False) -> tuple[Baseline, Path]:
    """Charge la référence et vérifie qu'on peut lui faire confiance pour ce dossier.

    1. signature HMAC valide (sinon : référence retouchée, ou signée avec une autre clé) ;
    2. la dernière créée pour ce dossier, à la signature près (pas de retour en arrière) ;
    3. créée pour ce dossier : une référence valide d'un autre dossier ne doit pas servir ici,
       sauf demande explicite (other_folder, pour vérifier une copie ou une sauvegarde).
    """
    key = load_key(key_path)
    reference = load(reference_path, key)
    history.check(key_path, key, reference.root, reference.signature)
    target = Path(folder or reference.root).resolve()
    if os.path.normcase(target) != os.path.normcase(reference.root) and not other_folder:
        raise BaselineError(f"cette référence a été créée pour {reference.root}, pas pour {target} "
                            "(--other-folder pour comparer quand même, par exemple une copie)")
    return reference, target
