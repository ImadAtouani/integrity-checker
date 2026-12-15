import contextlib
import io
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from integrity import history
from integrity.__main__ import main


class ReferenceTrustTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.site = self.dir / "site"
        self.other = self.dir / "autre"
        for folder in (self.site, self.other):
            folder.mkdir()
            (folder / "index.php").write_bytes(b"version 1")
        self.key = self.dir / "cles" / "key"

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([*args, "-k", str(self.key)])
        return code, out.getvalue(), err.getvalue()

    def test_reference_of_another_folder_is_refused(self):
        ref = self.dir / "ref-autre.json"
        self.run_cli("init", str(self.other), "-o", str(ref))
        for command in ("check", "watch"):
            extra = ["--count", "1"] if command == "watch" else []
            code, _, err = self.run_cli(command, str(self.site), "-b", str(ref), *extra)
            self.assertEqual(code, 2, command)
            self.assertIn("a été créée pour", err)
        # Demande explicite : vérifier une copie avec la référence de l'original
        code, out, _ = self.run_cli("check", str(self.site), "-b", str(ref), "--other-folder")
        self.assertEqual(code, 0)

    def test_old_reference_is_refused(self):
        ref, old = self.dir / "ref.json", self.dir / "ancienne.json"
        self.run_cli("init", str(self.site), "-o", str(ref))
        shutil.copy(ref, old)                               # l'attaquant garde la référence de la v1
        time.sleep(1.1)                                     # les dates sont à la seconde
        (self.site / "index.php").write_bytes(b"version 2, faille corrigee")
        self.run_cli("init", str(self.site), "-o", str(ref))  # mise à jour légitime
        (self.site / "index.php").write_bytes(b"version 1")   # l'attaquant remet la v1 vulnérable...
        shutil.copy(old, ref)                                # ... et l'ancienne référence, bien signée
        code, _, err = self.run_cli("check", "-b", str(ref))
        self.assertEqual(code, 2)
        self.assertIn("plus ancienne", err)

    def test_unknown_reference_is_accepted(self):
        # Référence créée ailleurs (autre historique) : acceptée, il n'y a rien à comparer
        ref = self.dir / "ref.json"
        self.run_cli("init", str(self.site), "-o", str(ref))
        history.history_path(self.key).unlink()
        self.assertEqual(self.run_cli("check", "-b", str(ref))[0], 0)

    def test_damaged_history_fails_closed(self):
        ref = self.dir / "ref.json"
        self.run_cli("init", str(self.site), "-o", str(ref))
        history.history_path(self.key).write_text("{abîmé", encoding="utf-8")
        code, _, err = self.run_cli("check", "-b", str(ref))
        self.assertEqual(code, 2)
        self.assertIn("historique", err)


if __name__ == "__main__":
    unittest.main()
