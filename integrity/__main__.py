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
from .signing import SignatureError, create_key, default_key_path, load_key

SYMBOLS = {"modified": "~", "deleted": "-", "added": "+", "moved": ">", "permissions": "*",
           "unreadable": "!"}


def human_size(size: float) -> str:
    for unit in ("o", "Ko", "Mo", "Go"):
        if size < 1024 or unit == "Go":
            return f"{size:.0f} {unit}" if unit == "o" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} Go"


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
    baseline = scan(args.folder, skip={output, key_path})
    save(baseline, output, key)
    print(f"Référence signée créée : {safe(str(output))}")
    print(f"  {len(baseline.files)} fichier(s), {human_size(baseline.total_size)}, "
          f"en {time.perf_counter() - start:.2f} s")
    for path, reason in baseline.errors.items():
        print(f"  illisible : {safe(path)} ({safe(reason)})")
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    reference_path, key_path = Path(args.baseline), Path(args.key)
    reference = load(reference_path, load_key(key_path))  # signature vérifiée avant tout
    folder = args.folder or reference.root  # par défaut : le dossier enregistré dans la référence
    start = time.perf_counter()
    current = scan(folder, skip={reference_path, key_path})
    changes = compare(reference, current)
    print(f"Dossier    : {safe(str(Path(folder).resolve()))}")
    print(f"Référence  : {safe(str(reference_path))} "
          f"(créée le {safe(reference.created_at)}, signature valide)")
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
    init.add_argument("-k", "--key", default=str(default_key_path()),
                      help="clé secrète de signature, créée si elle n'existe pas (défaut : ~/.integrity/key)")
    init.set_defaults(run=cmd_init)
    check = commands.add_parser("check", help="comparer le dossier avec sa référence")
    check.add_argument("folder", nargs="?",
                       help="dossier à vérifier (défaut : celui enregistré dans la référence)")
    check.add_argument("-b", "--baseline", default="baseline.json",
                       help="fichier de référence (défaut : baseline.json)")
    check.add_argument("-k", "--key", default=str(default_key_path()),
                       help="clé secrète qui a signé la référence (défaut : ~/.integrity/key)")
    check.set_defaults(run=cmd_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):  # consoles Windows qui ne gèrent pas l'Unicode
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, BaselineError, SignatureError) as exc:
        print(f"Erreur : {safe(str(exc))}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
