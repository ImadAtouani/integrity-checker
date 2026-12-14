"""Ligne de commande : python -m integrity init DOSSIER"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

from . import __version__
from .baseline import BaselineError, save, scan
from .display import safe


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


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="integrity",
                                     description="Vérificateur d'intégrité de fichiers (SHA-256).")
    parser.add_argument("--version", action="version", version=f"integrity {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    init = commands.add_parser("init", help="calculer l'empreinte de référence d'un dossier")
    init.add_argument("folder", help="dossier à surveiller")
    init.add_argument("-o", "--output", default="baseline.json",
                      help="fichier de référence à écrire (défaut : baseline.json)")
    init.set_defaults(run=cmd_init)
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
