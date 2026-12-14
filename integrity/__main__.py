"""Ligne de commande : python -m integrity init DOSSIER, puis python -m integrity check"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__
from .baseline import BaselineError, load, save, scan
from .compare import LABELS, compare, summary
from .display import safe

SYMBOLS = {"modified": "~", "deleted": "-", "added": "+", "moved": ">", "permissions": "*",
           "unreadable": "!"}


def human_size(size: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if size < 1024 or unit == "Go":
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} Go"


def cmd_init(args: argparse.Namespace) -> int:
    output = Path(args.output)
    start = time.perf_counter()
    baseline = scan(args.folder, skip={output})
    save(baseline, output)
    print(f"Référence créée : {safe(str(output))}")
    print(f"  {len(baseline.files)} fichier(s), {human_size(baseline.total_size)}, "
          f"en {time.perf_counter() - start:.2f} s")
    for path, reason in baseline.errors.items():
        print(f"  illisible : {safe(path)} ({safe(reason)})")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    reference_path = Path(args.baseline)
    reference = load(reference_path)
    folder = args.folder or reference.root  # par défaut : le dossier enregistré dans la référence
    start = time.perf_counter()
    current = scan(folder, skip={reference_path})
    changes = compare(reference, current)
    print(f"Dossier    : {safe(str(Path(folder).resolve()))}")
    print(f"Référence  : {safe(str(reference_path))} (créée le {safe(reference.created_at)})")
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
    init.set_defaults(run=cmd_init)
    check = commands.add_parser("check", help="comparer le dossier avec sa référence")
    check.add_argument("folder", nargs="?",
                       help="dossier à vérifier (défaut : celui enregistré dans la référence)")
    check.add_argument("-b", "--baseline", default="baseline.json",
                       help="fichier de référence (défaut : baseline.json)")
    check.set_defaults(run=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # consoles Windows qui ne gèrent pas l'Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, BaselineError) as exc:
        print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
