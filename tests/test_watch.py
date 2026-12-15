import contextlib
import io
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path

from integrity import baseline as bl
from integrity.__main__ import main
from integrity.watch import Alert, Watcher, append_log, watch


class ExcludeTest(unittest.TestCase):
    def test_patterns(self):
        cases = [
            ("*.log", "logs/app.log", True),
            ("*.log", "app.log.txt", False),
            ("cache", "var/cache/a.bin", True),     # n'importe quel niveau
            ("cache/", "cache/a.bin", True),        # « / » final accepté
            ("/config.php", "config.php", True),    # ancré à la racine
            ("/config.php", "admin/config.php", False),
            ("var/tmp/*", "var/tmp/x/y", True),
            ("var/tmp/*", "tmp/x", False),
            ("*.LOG", "app.log", False),            # sensible à la casse partout
            ("", "a", False),
        ]
        for pattern, path, expected in cases:
            self.assertEqual(bl.is_excluded(path, [pattern]), expected, (pattern, path))

    def test_excluded_folder_is_not_even_walked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cache" / "deep").mkdir(parents=True)
            (root / "cache" / "deep" / "x").write_bytes(b"x")
            (root / "app.log").write_bytes(b"log")
            (root / "index.html").write_bytes(b"ok")
            seen = []
            result = bl.scan(root, exclude=["cache", "*.log"], on_file=seen.append)
            self.assertEqual(list(result.files), ["index.html"])
            self.assertEqual(seen, ["index.html"])
            self.assertEqual(result.exclude, ["cache", "*.log"])


class WatcherTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "site"
        self.root.mkdir()
        (self.root / "index.html").write_bytes(b"<h1>Bonjour</h1>")
        (self.root / "app.log").write_bytes(b"debut")
        self.watcher = Watcher(bl.scan(self.root, exclude=["*.log"]))

    def kinds(self):
        return [(a.kind, a.path) for a in self.watcher.poll()]

    def test_alert_once_then_on_evolution_then_restored(self):
        self.assertEqual(self.kinds(), [])
        (self.root / "index.html").write_bytes(b"<h1>Pirate</h1>!")   # même taille que l'original
        self.assertEqual(self.kinds(), [("modified", "index.html")])
        self.assertEqual(self.kinds(), [])                              # déjà signalé
        (self.root / "index.html").write_bytes(b"<h1>Pirate</h1>?")   # même taille, autre contenu
        self.assertEqual(self.kinds(), [("modified", "index.html")])
        (self.root / "index.html").write_bytes(b"<h1>Bonjour</h1>")   # remis comme avant
        alerts = self.watcher.poll()
        self.assertEqual([(a.kind, a.path) for a in alerts], [("restored", "index.html")])
        self.assertIn("modifié", alerts[0].detail)
        self.assertEqual(self.watcher.pending, [])

    def test_exclusions_from_the_baseline_are_applied(self):
        (self.root / "app.log").write_bytes(b"debut puis beaucoup de lignes")
        (self.root / "nouveau.log").write_bytes(b"x")
        self.assertEqual(self.kinds(), [])

    def test_loop_stops_on_event(self):
        stop = threading.Event()
        rounds = []
        thread = threading.Thread(target=watch, args=(self.watcher, 1, rounds.append, stop))
        thread.start()
        time.sleep(0.2)
        stop.set()
        thread.join(timeout=5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(rounds), 1)

    def test_loop_count(self):
        watch(self.watcher, 1, lambda alerts: None, threading.Event(), count=1)
        self.assertEqual(self.watcher.rounds, 1)

    def test_log_is_json_lines(self):
        (self.root / "porte.php").write_bytes(b"x")
        log = self.root.parent / "alertes.jsonl"
        append_log(log, self.watcher.poll())
        append_log(log, [])
        lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual([(a["kind"], a["path"]) for a in lines], [("added", "porte.php")])
        self.assertIn("time", lines[0])


class WatchCliTest(unittest.TestCase):
    def test_watch_command(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root = tmp / "conf"
            root.mkdir()
            (root / "sshd_config").write_bytes(b"PermitRootLogin no\n")
            (root / "debug.log").write_bytes(b"x")
            key, ref, log = tmp / "key", tmp / "ref.json", tmp / "alertes.jsonl"
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                main(["init", str(root), "-o", str(ref), "-k", str(key), "-x", "*.log"])
                (root / "sshd_config").write_bytes(b"PermitRootLogin yes\n")
                (root / "debug.log").write_bytes(b"xx")
                code = main(["watch", "-b", str(ref), "-k", str(key), "--count", "1", "--log", str(log)])
            self.assertEqual(code, 1)
            text = out.getvalue()
            self.assertIn("exclusions : *.log", text)
            self.assertIn("~ modifié", text)
            self.assertNotIn("debug.log", text.split("Surveillance")[1])
            self.assertEqual(len(log.read_text(encoding="utf-8").splitlines()), 1)
            # Un journal dans le dossier surveillé est refusé : on pourrait y effacer des alertes
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = main(["watch", "-b", str(ref), "-k", str(key), "--count", "1",
                             "--log", str(root / "alertes.jsonl")])
            self.assertEqual(code, 2)

    def test_log_refuses_a_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "victime"
            target.write_text("intact", encoding="utf-8")
            try:
                os.symlink(target, Path(tmp) / "alertes.jsonl")
            except (OSError, NotImplementedError):
                self.skipTest("création de liens symboliques non autorisée")
            if not hasattr(os, "O_NOFOLLOW"):
                self.skipTest("O_NOFOLLOW absent")
            with self.assertRaises(OSError):
                append_log(Path(tmp) / "alertes.jsonl", [Alert("t", "added", "x")])
            self.assertEqual(target.read_text(encoding="utf-8"), "intact")

    def test_tool_file_turned_into_a_link_hides_nothing(self):
        # La référence (fichier de l'outil, ignorée) remplacée par un lien vers un vrai fichier du
        # dossier : c'est le lien qui est ignoré, pas sa cible.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "index.php").write_bytes(b"x")
            try:
                os.symlink(root / "index.php", root / "ref.json")
            except (OSError, NotImplementedError):
                self.skipTest("création de liens symboliques non autorisée")
            result = bl.scan(root, skip={root / "ref.json"})
            self.assertIn("index.php", result.files)


if __name__ == "__main__":
    unittest.main()
