import contextlib
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from integrity import baseline as bl
from integrity.__main__ import main
from integrity.signing import load_key

KEY = bytes(range(32))  # clé de test, jamais celle du dossier personnel


def make_tree(root: Path) -> None:
    (root / "config").mkdir()
    (root / "config" / "app.ini").write_bytes(b"[app]\nmode=prod\n")
    (root / "index.html").write_bytes(b"<h1>Bonjour</h1>")
    (root / "vide.txt").write_bytes(b"")


class TreeTestCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "site"
        self.root.mkdir()
        make_tree(self.root)


class HashTest(TreeTestCase):
    def test_known_digest(self):
        path = self.root / "abc.txt"
        path.write_bytes(b"abc")
        digest, info = bl.hash_file(path)
        self.assertEqual(digest, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(info.st_size, 3)

    def test_file_bigger_than_a_chunk(self):
        data = os.urandom(bl.CHUNK_SIZE * 2 + 123)
        path = self.root / "gros.bin"
        path.write_bytes(data)
        self.assertEqual(bl.hash_file(path)[0], hashlib.sha256(data).hexdigest())


class ScanTest(TreeTestCase):
    def test_all_files_with_relative_paths(self):
        result = bl.scan(self.root)
        self.assertEqual(sorted(result.files), ["config/app.ini", "index.html", "vide.txt"])
        entry = result.files["index.html"]
        self.assertEqual((entry.kind, entry.size), ("file", 16))
        self.assertEqual(entry.sha256, hashlib.sha256(b"<h1>Bonjour</h1>").hexdigest())
        self.assertEqual(result.files["vide.txt"].sha256, hashlib.sha256(b"").hexdigest())
        self.assertEqual(result.errors, {})
        self.assertEqual(result.total_size, 16 + 16)

    def test_permissions_are_recorded(self):
        path = self.root / "index.html"
        os.chmod(path, 0o444)
        self.addCleanup(os.chmod, path, 0o644)
        self.assertEqual(bl.scan(self.root).files["index.html"].mode, "444")

    def test_skip_the_baseline_itself(self):
        output = self.root / "baseline.json"
        output.write_text("{}", encoding="utf-8")
        self.assertNotIn("baseline.json", bl.scan(self.root, skip={output}).files)

    def test_progress_callback(self):
        seen = []
        bl.scan(self.root, on_file=seen.append)
        self.assertEqual(sorted(seen), ["config/app.ini", "index.html", "vide.txt"])

    def test_missing_folder(self):
        with self.assertRaises(NotADirectoryError):
            bl.scan(self.root / "absent")

    def test_symlinks_are_not_followed(self):
        secret = self.root.parent / "secret.txt"
        secret.write_text("hors du dossier surveillé", encoding="utf-8")
        try:
            os.symlink(secret, self.root / "lien")
            os.symlink(self.root, self.root / "boucle", target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("création de liens symboliques non autorisée")
        result = bl.scan(self.root)
        self.assertEqual(result.files["lien"].kind, "symlink")
        self.assertEqual(result.files["lien"].sha256, "")
        # Cible enregistrée telle que le système la donne (sous Windows, avec le préfixe \\?\)
        self.assertEqual(result.files["lien"].target, os.readlink(self.root / "lien"))
        self.assertTrue(os.path.samefile(result.files["lien"].target, secret))
        self.assertEqual(result.files["boucle"].kind, "symlink")  # pas de parcours sans fin
        self.assertFalse(any(path.startswith("boucle/") for path in result.files))

    @unittest.skipIf(sys.platform == "win32", "chmod 000 sans effet sous Windows")
    def test_unreadable_file_is_reported(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root peut tout lire")
        path = self.root / "prive.key"
        path.write_text("clé", encoding="utf-8")
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        result = bl.scan(self.root)
        self.assertIn("prive.key", result.errors)
        self.assertNotIn("prive.key", result.files)

    @unittest.skipUnless(sys.platform == "win32", "jonctions propres à Windows")
    def test_windows_junction_is_not_followed(self):
        outside = self.root.parent / "dehors"
        outside.mkdir()
        (outside / "secret.txt").write_bytes(b"hors du dossier")
        subprocess.run(["cmd", "/c", "mklink", "/J", str(self.root / "jonction"), str(outside)],
                       check=True, capture_output=True)
        result = bl.scan(self.root)
        self.assertEqual(result.files["jonction"].kind, "symlink")
        self.assertNotIn("jonction/secret.txt", result.files)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "pas de tube nommé sur ce système")
    def test_pipe_swapped_in_does_not_block(self):
        # Un fichier remplacé par un tube nommé entre le listage et la lecture : erreur immédiate
        os.mkfifo(self.root / "tube")
        with self.assertRaises(OSError):
            bl.hash_file(self.root / "tube")

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "O_NOFOLLOW absent")
    def test_symlink_swapped_in_is_not_opened(self):
        os.symlink(self.root / "index.html", self.root / "lien")
        with self.assertRaises(OSError):
            bl.hash_file(self.root / "lien")

    @unittest.skipUnless(bl.USE_DIR_FD, "parcours par descripteurs : Linux et macOS")
    def test_walk_uses_directory_descriptors(self):
        # Le parcours ne repasse jamais par le chemin complet : si un dossier est remplacé par un lien
        # après son ouverture, la suite du parcours reste dans le dossier d'origine.
        opened = []
        real_open = os.open

        def spy(path, flags, *args, **kwargs):
            opened.append((str(path), kwargs.get("dir_fd")))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch("integrity.baseline.os.open", spy):
            bl.scan(self.root)
        relative = [path for path, dir_fd in opened[1:]]
        self.assertEqual(sorted(relative), ["app.ini", "config", "index.html", "vide.txt"])
        self.assertTrue(all(dir_fd is not None for _, dir_fd in opened[1:]))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "pas de tube nommé sur ce système")
    def test_named_pipe_is_never_read(self):
        os.mkfifo(self.root / "tube")
        self.assertNotIn("tube", bl.scan(self.root).files)  # le lire bloquerait le programme


class SaveLoadTest(TreeTestCase):
    def test_roundtrip(self):
        original = bl.scan(self.root)
        path = self.root.parent / "ref.json"
        bl.save(original, path, KEY)
        loaded = bl.load(path, KEY)
        self.assertEqual(loaded.files, original.files)
        self.assertEqual(loaded.root, original.root)
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual((data["format"], data["algorithm"]), ("integrity-baseline", "sha256"))

    def test_rejects_other_files(self):
        path = self.root.parent / "autre.json"
        for content in ("pas du json", "[]", '{"format": "autre"}',
                        '{"format": "integrity-baseline", "version": 99, "algorithm": "sha256"}',
                        '{"format": "integrity-baseline", "version": 1, "algorithm": "sha256", '
                        '"root": "/", "created_at": "x", "files": {"a": {"kind": "dossier"}}}'):
            path.write_text(content, encoding="utf-8")
            with self.assertRaises(bl.BaselineError, msg=content):
                bl.load(path, KEY)

    def test_missing_baseline(self):
        with self.assertRaises(bl.BaselineError):
            bl.load(self.root / "absente.json", KEY)

    def test_no_temporary_file_left(self):
        bl.save(bl.scan(self.root), self.root.parent / "ref.json", KEY)
        self.assertEqual([p.name for p in self.root.parent.iterdir() if p.name.startswith(".integrity-")], [])


class CliTest(TreeTestCase):
    def run_cli(self, *args):
        self.key = self.root.parent / "cle"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*args, "-k", str(self.key)])
        return code, out.getvalue(), err.getvalue()

    def test_init_inside_the_folder(self):
        output = self.root / "baseline.json"
        code, out, _ = self.run_cli("init", str(self.root), "-o", str(output))
        self.assertEqual(code, 0)
        self.assertIn("3 fichier(s)", out)
        self.assertNotIn("baseline.json", bl.load(output, load_key(self.key)).files)

    def test_init_missing_folder(self):
        code, _, err = self.run_cli("init", str(self.root / "absent"), "-o", str(self.root / "b.json"))
        self.assertEqual(code, 2)
        self.assertIn("introuvable", err)


if __name__ == "__main__":
    unittest.main()
