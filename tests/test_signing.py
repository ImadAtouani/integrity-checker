import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from integrity import baseline as bl
from integrity import signing
from integrity.__main__ import main


class SigningTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.root = self.dir / "site"
        self.root.mkdir()
        (self.root / "index.html").write_bytes(b"<h1>Bonjour</h1>")
        self.key = signing.create_key(self.dir / "cles" / "key")
        self.ref = self.dir / "ref.json"
        bl.save(bl.scan(self.root), self.ref, self.key)

    def edit(self, change):
        data = json.loads(self.ref.read_text(encoding="utf-8"))
        change(data)
        self.ref.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def assert_rejected(self, message, key=None):
        with self.assertRaises(bl.BaselineError) as caught:
            bl.load(self.ref, key or self.key)
        self.assertIn(message, str(caught.exception))

    def test_valid_signature(self):
        loaded = bl.load(self.ref, self.key)
        self.assertEqual(list(loaded.files), ["index.html"])

    def test_layout_does_not_matter(self):
        # Même contenu, autre mise en page : la signature reste valide (JSON canonique)
        self.edit(lambda data: None)
        bl.load(self.ref, self.key)

    def test_tampered_hash_is_detected(self):
        # L'attaquant a modifié index.html et recopie sa nouvelle empreinte dans la référence
        def tamper(data):
            data["files"]["index.html"]["sha256"] = "0" * 64
        self.edit(tamper)
        self.assert_rejected("modifiée")

    def test_removed_entry_is_detected(self):
        self.edit(lambda data: data["files"].pop("index.html"))
        self.assert_rejected("modifiée")

    def test_other_key(self):
        self.assert_rejected("autre clé", key=os.urandom(32))

    def test_resigned_by_attacker(self):
        # Une référence recalculée et signée avec une autre clé ne passe pas
        (self.root / "porte.php").write_bytes(b"ajout")
        bl.save(bl.scan(self.root), self.ref, os.urandom(32))
        self.assert_rejected("autre clé")

    def test_unsigned_or_old_format(self):
        self.edit(lambda data: data.pop("signature"))
        self.assert_rejected("non signée")
        self.edit(lambda data: data.update(version=1))
        self.assert_rejected("format 1")

    def test_key_file(self):
        path = self.dir / "cles" / "key"
        self.assertEqual(signing.load_key(path), self.key)
        self.assertEqual(len(self.key), 32)
        with self.assertRaises(signing.SignatureError):
            signing.create_key(path)  # jamais écrasée
        if sys.platform != "win32":
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_bad_keys(self):
        for content in ("", "pas de l'hexa", "abcd"):
            path = self.dir / "mauvaise"
            path.write_text(content, encoding="ascii")
            with self.assertRaises(signing.SignatureError):
                signing.load_key(path)
        with self.assertRaises(signing.SignatureError):
            signing.load_key(self.dir / "absente")

    def test_key_id_does_not_reveal_the_key(self):
        self.assertNotIn(signing.key_id(self.key), self.key.hex())


class SigningCliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.root = self.dir / "conf"
        self.root.mkdir()
        (self.root / "sshd_config").write_bytes(b"PermitRootLogin no\n")
        self.key = self.dir / "key"
        self.ref = self.dir / "ref.json"

    def run_cli(self, *args, key=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*args, "-k", str(key or self.key)])
        return code, out.getvalue(), err.getvalue()

    def test_init_creates_the_key_once(self):
        _, out, _ = self.run_cli("init", str(self.root), "-o", str(self.ref))
        self.assertIn("Clé secrète créée", out)
        key = self.key.read_bytes()
        _, out, _ = self.run_cli("init", str(self.root), "-o", str(self.ref))
        self.assertNotIn("Clé secrète créée", out)
        self.assertEqual(self.key.read_bytes(), key)

    def test_check_refuses_a_tampered_baseline(self):
        self.run_cli("init", str(self.root), "-o", str(self.ref))
        (self.root / "sshd_config").write_bytes(b"PermitRootLogin yes\n")
        attacker_key = self.dir / "cle-pirate"
        self.run_cli("init", str(self.root), "-o", str(self.ref), key=attacker_key)  # référence refaite
        code, _, err = self.run_cli("check", "-b", str(self.ref))
        self.assertEqual(code, 2)
        self.assertIn("autre clé", err)

    def test_check_without_key(self):
        self.run_cli("init", str(self.root), "-o", str(self.ref))
        code, _, err = self.run_cli("check", "-b", str(self.ref), key=self.dir / "absente")
        self.assertEqual(code, 2)
        self.assertIn("clé introuvable", err)

    def test_warns_when_key_is_inside_the_folder(self):
        inside = self.root / "key"
        code, _, err = self.run_cli("init", str(self.root), "-o", str(self.ref), key=inside)
        self.assertEqual(code, 0)
        self.assertIn("dans le dossier surveillé", err)
        self.assertEqual(self.run_cli("check", "-b", str(self.ref), key=inside)[0], 0)  # clé exclue


if __name__ == "__main__":
    unittest.main()
