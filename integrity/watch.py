"""Surveillance continue : une vérification à intervalle régulier, une alerte par changement nouveau.

Chaque tour compare le dossier à la référence (chargée et vérifiée une seule fois au départ :
modifier le fichier de référence pendant la surveillance ne change rien). Un changement n'est
signalé qu'une fois, puis de nouveau seulement s'il évolue (fichier modifié une deuxième fois).
Un fichier revenu à son état de référence donne une alerte « rétabli ».
"""

from __future__ import annotations

import json
import os
import stat
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from .baseline import Baseline, scan
from .compare import LABELS, Change, compare

RESTORED = "restored"
ALERT_LABELS = {**LABELS, RESTORED: "rétabli"}
MIN_INTERVAL = 1.0


@dataclass(frozen=True)
class Alert:
    time: str     # heure locale, ISO 8601
    kind: str     # un type de changement (compare.KINDS) ou "restored"
    path: str
    detail: str = ""


class Watcher:
    def __init__(self, reference: Baseline, folder: str | Path | None = None,
                 skip: set[Path] | None = None) -> None:
        self.reference = reference
        self.folder = Path(folder or reference.root)
        self.skip = skip or set()
        self.known: dict[tuple[str, str], Change] = {}  # changements déjà signalés
        self.rounds = 0

    def poll(self) -> list[Alert]:
        """Une vérification complète ; renvoie seulement ce qui est nouveau depuis le tour précédent."""
        current = scan(self.folder, skip=self.skip, exclude=self.reference.exclude)
        changes = {(c.kind, c.path): c for c in compare(self.reference, current)}
        now = datetime.now().astimezone().isoformat(timespec="seconds")
        # Nouveau changement, ou changement qui a évolué : un fichier modifié une deuxième fois change
        # d'empreinte même si la description (taille) reste la même.
        alerts = [Alert(now, c.kind, c.path, c.detail) for key, c in changes.items()
                  if self.known.get(key) != c]
        alerts += [Alert(now, RESTORED, path, f"de nouveau conforme (était : {ALERT_LABELS[kind]})")
                   for (kind, path) in sorted(self.known.keys() - changes.keys(), key=lambda k: k[1])]
        self.known = changes
        self.rounds += 1
        return alerts

    @property
    def pending(self) -> list[Change]:
        """Écarts actuels avec la référence (pas seulement les nouveaux)."""
        return list(self.known.values())


def watch(watcher: Watcher, interval: float, on_alerts: Callable[[list[Alert]], None],
          stop: threading.Event, count: int | None = None) -> None:
    """Boucle de surveillance, jusqu'à `stop.set()` ou après `count` vérifications."""
    interval = max(interval, MIN_INTERVAL)
    while True:
        on_alerts(watcher.poll())
        if count is not None and watcher.rounds >= count:
            return
        if stop.wait(interval):  # attend l'intervalle, mais s'arrête tout de suite si on le demande
            return


def append_log(path: str | Path, alerts: list[Alert]) -> None:
    """Journal au format JSON Lines : une alerte par ligne, facile à relire ou à envoyer à un SIEM."""
    if not alerts:
        return
    # O_NOFOLLOW : si le journal a été remplacé par un lien, on refuse d'écrire au bout du lien
    flags = (os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_BINARY", 0))
    fd = os.open(path, flags, 0o600)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise OSError(f"le journal n'est pas un fichier ordinaire : {path}")
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        for alert in alerts:
            f.write(json.dumps(asdict(alert), ensure_ascii=False) + "\n")
