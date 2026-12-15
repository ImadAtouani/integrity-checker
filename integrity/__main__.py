"""Ligne de commande : python -m integrity init DOSSIER, puis check ou watch"""

from __future__ import annotations

import argparse
import os
import sys
import threading
import time
from pathlib import Path

from . import __version__, history
from .baseline import Baseline, BaselineError, load, save, scan
from .compare import LABELS, compare, summary
from .display import safe
from .signing import SignatureError, create_key, default_key_path, load_key
from .watch import ALERT_LABELS, Alert, Watcher, append_log, watch

SYMBOLS = {"modified": "~", "deleted": "-", "added": "+", "moved": ">", "permissions": "*",
           "unreadable": "!", "restored": "="}


def human_size(size: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if size < 1024 or unit == "Go":
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} Go"


def own_files(key_path: Path, *others: Path) -> set[Path]:
    """Fichiers de l'outil (clé, historique, référence, journal) : jamais comptés comme changements,
    même s'ils sont rangés dans le dossier surveillé."""
    return {key_path, history.history_path(key_path), *others}


def is_inside(path: Path, folder: str | Path) -> bool:
    return Path(folder).resolve() in path.resolve().parents


def cmd_init(args: argparse.Namespace) -> int:
    output, key_path = Path(args.output), Path(args.key)
    if key_path.exists():
        key = load_key(key_path)
    else:
        key = create_key(key_path)
        print(f"Clé secrète créée : {safe(str(key_path))}")
        print("  Gardez-la hors du dossier surveillé, et si possible hors de la machine.")
    if is_inside(key_path, args.folder):
        print("Attention : la clé est dans le dossier surveillé. Quelqu'un qui peut modifier ce dossier "
              "pourrait la lire et signer une fausse référence.", file=sys.stderr)
    start = time.perf_counter()
    baseline = scan(args.folder, skip=own_files(key_path, output), exclude=args.exclude)
    save(baseline, output, key)
    history.record(key_path, key, baseline.root, baseline.created_at)
    print(f"Référence signée créée : {safe(str(output))}")
    print(f"  {len(baseline.files)} fichier(s), {human_size(baseline.total_size)}, "
          f"en {time.perf_counter() - start:.2f} s")
    if baseline.exclude:
        print(f"  exclusions : {safe(', '.join(baseline.exclude))}")
    for path, reason in baseline.errors.items():
        print(f"  illisible : {safe(path)} ({safe(reason)})")
    return 0


def open_reference(args: argparse.Namespace) -> tuple[Baseline, Path]:
    """Charge la référence et vérifie qu'on peut lui faire confiance pour ce dossier.

    1. signature HMAC valide (sinon : référence retouchée, ou signée avec une autre clé) ;
    2. pas plus ancienne que la dernière créée pour ce dossier (pas de retour en arrière) ;
    3. créée pour ce dossier : une référence valide d'un autre dossier ne doit pas servir ici,
       sauf demande explicite (--other-folder, pour vérifier une copie ou une sauvegarde).
    """
    key_path = Path(args.key)
    key = load_key(key_path)
    reference = load(args.baseline, key)
    history.check(key_path, key, reference.root, reference.created_at)
    folder = Path(args.folder or reference.root).resolve()
    if os.path.normcase(folder) != os.path.normcase(reference.root) and not args.other_folder:
        raise BaselineError(f"cette référence a été créée pour {reference.root}, pas pour {folder} "
                            "(--other-folder pour comparer quand même, par exemple une copie)")
    return reference, folder


def cmd_check(args: argparse.Namespace) -> int:
    reference_path, key_path = Path(args.baseline), Path(args.key)
    reference, folder = open_reference(args)
    start = time.perf_counter()
    current = scan(folder, skip=own_files(key_path, reference_path), exclude=reference.exclude)
    changes = compare(reference, current)
    print(f"Dossier    : {safe(str(folder))}")
    print(f"Référence  : {safe(str(reference_path))} "
          f"(créée le {safe(reference.created_at)}, signature valide)")
    if reference.exclude:
        print(f"Exclusions : {safe(', '.join(reference.exclude))}")
    print(f"{len(current.files)} fichier(s) vérifié(s) en {time.perf_counter() - start:.2f} s")
    if not changes:
        print("Aucun changement : le dossier est identique à la référence.")
        return 0
    print()
    for change in changes:
        detail = f"  ({safe(change.detail)})" if change.detail else ""
        print(f"{SYMBOLS[change.kind]} {LABELS[change.kind]:<21} {safe(change.path)}{detail}")
    counts = ", ".join(f"{n} {LABELS[kind]}" for kind, n in summary(changes).items() if n)
    print(f"\n{len(changes)} changement(s) : {counts}")
    return 1


def print_alert(alert: Alert) -> None:
    detail = f"  ({safe(alert.detail)})" if alert.detail else ""
    print(f"[{alert.time[11:19]}] {SYMBOLS[alert.kind]} {ALERT_LABELS[alert.kind]:<21} "
          f"{safe(alert.path)}{detail}", flush=True)


def cmd_watch(args: argparse.Namespace) -> int:
    reference_path, key_path = Path(args.baseline), Path(args.key)
    # Vérifiée une seule fois : retoucher le fichier de référence pendant la surveillance est sans effet
    reference, folder = open_reference(args)
    if args.log and is_inside(Path(args.log), folder):
        # Dans le dossier, le journal serait exclu de la surveillance : on pourrait y effacer des alertes
        raise BaselineError("le journal des alertes doit être rangé hors du dossier surveillé")
    skip = own_files(key_path, reference_path)
    watcher = Watcher(reference, folder, skip=skip)
    print(f"Surveillance de {safe(str(watcher.folder.resolve()))} toutes les {args.interval:g} s "
          "(Ctrl+C pour arrêter)", flush=True)

    def on_alerts(alerts: list[Alert]) -> None:
        for alert in alerts:
            print_alert(alert)
        if args.log:
            append_log(args.log, alerts)
        if watcher.rounds == 1 and not alerts:
            print("Aucun écart avec la référence pour l'instant.", flush=True)

    try:
        watch(watcher, args.interval, on_alerts, threading.Event(), count=args.count)
    except KeyboardInterrupt:
        print("\nSurveillance arrêtée.")
    return 1 if watcher.pending else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="integrity",
                                     description="Vérificateur d'intégrité de fichiers (SHA-256).",
                                     epilog="Code de sortie de check : 0 = aucun changement, "
                                            "1 = changements détectés, 2 = erreur.")
    parser.add_argument("--version", action="version", version=f"integrity {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="calculer l'empreinte de référence d'un dossier")
    init.add_argument("folder", help="dossier à surveiller")
    init.add_argument("-o", "--output", default="baseline.json",
                      help="fichier de référence à écrire (défaut : baseline.json)")
    init.add_argument("-x", "--exclude", action="append", default=[], metavar="MOTIF",
                      help="motif à exclure, répétable : *.log, cache, /tmp/* (enregistré dans la référence)")
    init.add_argument("-k", "--key", default=str(default_key_path()),
                      help="clé secrète de signature, créée si elle n'existe pas (défaut : ~/.integrity/key)")
    init.set_defaults(run=cmd_init)
    check = commands.add_parser("check", help="comparer le dossier avec sa référence")
    check.add_argument("folder", nargs="?",
                       help="dossier à vérifier (défaut : celui enregistré dans la référence)")
    check.add_argument("-b", "--baseline", default="baseline.json",
                       help="fichier de référence (défaut : baseline.json)")
    check.add_argument("--other-folder", action="store_true",
                       help="accepter un dossier différent de celui de la référence (copie, sauvegarde)")
    check.add_argument("-k", "--key", default=str(default_key_path()),
                       help="clé secrète qui a signé la référence (défaut : ~/.integrity/key)")
    check.set_defaults(run=cmd_check)
    watcher = commands.add_parser("watch", help="surveiller le dossier en continu, avec des alertes")
    watcher.add_argument("folder", nargs="?",
                         help="dossier à surveiller (défaut : celui enregistré dans la référence)")
    watcher.add_argument("-b", "--baseline", default="baseline.json",
                         help="fichier de référence (défaut : baseline.json)")
    watcher.add_argument("--other-folder", action="store_true",
                       help="accepter un dossier différent de celui de la référence (copie, sauvegarde)")
    watcher.add_argument("-k", "--key", default=str(default_key_path()),
                         help="clé secrète qui a signé la référence (défaut : ~/.integrity/key)")
    watcher.add_argument("-i", "--interval", type=float, default=60.0,
                         help="secondes entre deux vérifications (défaut : 60, minimum : 1)")
    watcher.add_argument("--log", metavar="FICHIER", help="ajouter les alertes à ce journal (JSON Lines)")
    watcher.add_argument("--count", type=int, metavar="N", help="s'arrêter après N vérifications")
    watcher.set_defaults(run=cmd_watch)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # consoles Windows qui ne gèrent pas l'Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, BaselineError, SignatureError, history.RollbackError) as exc:
        print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
