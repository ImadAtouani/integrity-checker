"""Protection contre le retour en arrière (« rollback ») d'une référence.

Une ancienne référence reste correctement signée. Sans protection, un attaquant pourrait la
remettre en place pour faire accepter un ancien état du dossier, par exemple un fichier
vulnérable supprimé depuis. On note donc, à côté de la clé (hors du dossier surveillé),
la signature de la dernière référence créée pour chaque dossier : toute autre référence de
ce dossier est refusée. On compare la signature exacte plutôt qu'une date : deux références
créées dans la même seconde ne peuvent pas être confondues.
"""

from __future__ import annotations

import hmac
import json
import os
import tempfile
from pathlib import Path

from .signing import key_id


class RollbackError(Exception):
    """Référence plus ancienne que la dernière créée pour ce dossier."""


def history_path(key_path: str | Path) -> Path:
    key_path = Path(key_path)
    return key_path.with_name(key_path.name + ".history.json")


def _entry(key: bytes, root: str) -> str:
    return f"{key_id(key)}:{os.path.normcase(root)}"


def _read(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        # Historique abîmé : on refuse plutôt que d'accepter n'importe quelle référence
        raise RollbackError(f"historique des références illisible : {path} ({exc})") from exc
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def record(key_path: str | Path, key: bytes, root: str, signature: str) -> None:
    """Note la signature de la référence qui vient d'être créée (écriture atomique)."""
    path = history_path(key_path)
    entries = _read(path)
    entries[_entry(key, root)] = signature
    fd, tmp = tempfile.mkstemp(prefix=".history-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(entries, f, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def check(key_path: str | Path, key: bytes, root: str, signature: str) -> None:
    """Refuse une référence qui n'est pas la dernière créée pour ce dossier avec cette clé.

    Une référence d'un dossier jamais noté (créée sur une autre machine, par exemple) est acceptée.
    """
    latest = _read(history_path(key_path)).get(_entry(key, root))
    if latest and not hmac.compare_digest(latest, signature):
        raise RollbackError("ce n'est pas la dernière référence créée pour ce dossier : une ancienne "
                            "référence a peut-être été remise en place")
