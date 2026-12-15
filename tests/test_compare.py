import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

from integrity import baseline as bl
from integrity.__main__ import main
from integrity.compare import compare, summary


class CompareTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "site"
        (self.root / "admin").mkdir(parents=True)
        (self.root / "index.php").write_bytes(b"<?php echo 'Bonjour'; ?>")
        (self.root / "admin" / "login.php").write_bytes(b"<?php check_password(); ?>")
        (self.root / "logo.png").write_bytes(b"\x89PNG fausse image")
        (self.root / "a.txt").write_bytes(b"")
        self.reference = bl.scan(self.root)

    def changes(self):
        return [(c.kind, c.path, c.detail) for c in compare(self.reference, bl.scan(self.root))]

    def test_nothing_changed(self):
        self.assertEqual(self.changes(), [])

    def test_modified_same_size(self):
        (self.root / "admin" / "login.php").write_bytes(b"<?php return true;     ?>X")
        self.assertEqual(self.changes(),
                         [("modified", "admin/login.php", "contenu différent, même taille (26 octets)")])

    def test_modified_with_old_date_restored(self):
        # « Timestomping » : l'attaquant remet l'ancienne date, l'empreinte le trahit quand même
        path = self.root / "index.php"
        before = path.stat()
        path.write_bytes(b"<?php echo 'Site pirate'; ?>")
        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual([c[:2] for c in self.changes()], [("modified", "index.php")])

    def test_touch_only_is_not_reported(self):
        os.utime(self.root / "index.php", (1, 1))
        self.assertEqual(self.changes(), [])

    def test_added_and_deleted(self):
        (self.root / "admin" / "porte.php").write_bytes(b"<?php echo 'Porte derobee'; ?>")
        (self.root / "logo.png").unlink()
        self.assertEqual(self.changes(), [("deleted", "logo.png", "17 octets"),
                                          ("added", "admin/porte.php", "30 octets")])

    def test_moved(self):
        (self.root / "logo.png").rename(self.root / "admin" / "logo.png")
        self.assertEqual(self.changes(), [("moved", "logo.png", "→ admin/logo.png")])

    def test_empty_files_are_never_moved(self):
        (self.root / "a.txt").unlink()
        (self.root / "b.txt").write_bytes(b"")
        self.assertEqual([c[:2] for c in self.changes()], [("deleted", "a.txt"), ("added", "b.txt")])

    def test_permissions(self):
        path = self.root / "index.php"
        old_mode = self.reference.files["index.php"].mode
        os.chmod(path, 0o444)
        self.addCleanup(os.chmod, path, 0o644)
        self.assertEqual(self.changes(), [("permissions", "index.php", f"{old_mode} → 444")])

    def test_order_most_serious_first(self):
        (self.root / "zzz.php").write_bytes(b"nouveau")
        (self.root / "index.php").write_bytes(b"modifie")
        (self.root / "logo.png").unlink()
        self.assertEqual([c[0] for c in self.changes()], ["modified", "deleted", "added"])
        counts = summary(compare(self.reference, bl.scan(self.root)))
        self.assertEqual((counts["modified"], counts["deleted"], counts["added"]), (1, 1, 1))

    def test_symlink_retargeted_or_replacing_a_file(self):
        try:
            os.symlink("index.php", self.root / "lien")
        except (OSError, NotImplementedError):
            self.skipTest("création de liens symboliques non autorisée")
        self.reference = bl.scan(self.root)
        (self.root / "lien").unlink()
        os.symlink("/etc/passwd", self.root / "lien")
        (self.root / "logo.png").unlink()
        os.symlink("index.php", self.root / "logo.png")
        self.assertEqual(self.changes(), [
            ("modified", "lien", "cible : index.php → /etc/passwd"),
            ("modified", "logo.png", "17 octets → lien vers index.php"),
        ])

    @unittest.skipIf(sys.platform == "win32", "chmod 000 sans effet sous Windows")
    def test_unreadable_is_not_deleted(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root peut tout lire")
        path = self.root / "index.php"
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o644)
        self.assertEqual([c[:2] for c in self.changes()], [("unreadable", "index.php")])

    @unittest.skipIf(sys.platform == "win32", "chmod 000 sans effet sous Windows")
    def test_new_unreadable_file_or_folder_is_reported(self):
        # Un ajout rendu illisible ne doit pas passer inaperçu
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root peut tout lire")
        hidden = self.root / "cache.php"
        hidden.write_bytes(b"x")
        os.chmod(hidden, 0)
        self.addCleanup(os.chmod, hidden, 0o644)
        os.chmod(self.root / "admin", 0)
        self.addCleanup(os.chmod, self.root / "admin", 0o755)
        changes = self.changes()
        self.assertIn(("unreadable", "cache.php"), [c[:2] for c in changes])
        self.assertIn(("unreadable", "admin/login.php"), [c[:2] for c in changes])
        self.assertNotIn("deleted", [c[0] for c in changes])
        self.assertNotIn(("unreadable", "admin"), [c[:2] for c in changes])  # déjà couvert par login.php

    def test_unreadable_detection_without_chmod(self):
        current = bl.scan(self.root)
        current.errors["nouveau.php"] = "Permission denied"
        del current.files["admin/login.php"]
        current.errors["admin"] = "Permission denied"
        changes = [(c.kind, c.path) for c in compare(self.reference, current)]
        self.assertEqual(changes, [("unreadable", "admin/login.php"), ("unreadable", "nouveau.php")])


class CheckCommandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name) / "conf"
        self.root.mkdir()
        (self.root / "sshd_config").write_bytes(b"PermitRootLogin no\n")
        self.ref = Path(tmp.name) / "ref.json"

    def run_cli(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            code = main([*args, "-k", str(self.ref.parent / "cle")])  # jamais la clé du dossier personnel
        return code, out.getvalue()

    def test_exit_codes(self):
        self.run_cli("init", str(self.root), "-o", str(self.ref))
        code, out = self.run_cli("check", str(self.root), "-b", str(self.ref))
        self.assertEqual(code, 0)
        self.assertIn("Aucun changement", out)

        (self.root / "sshd_config").write_bytes(b"PermitRootLogin yes\n")
        code, out = self.run_cli("check", str(self.root), "-b", str(self.ref))
        self.assertEqual(code, 1)
        self.assertIn("~ modifié", out)
        self.assertIn("sshd_config", out)
        self.assertIn("1 changement(s) : 1 modifié", out)

    def test_folder_defaults_to_the_one_in_the_baseline(self):
        self.run_cli("init", str(self.root), "-o", str(self.ref))
        (self.root / "nouveau").write_bytes(b"x")
        code, out = self.run_cli("check", "-b", str(self.ref))
        self.assertEqual(code, 1)
        self.assertIn("+ ajouté", out)

    def test_baseline_inside_the_folder_is_ignored(self):
        inside = self.root / "baseline.json"
        self.run_cli("init", str(self.root), "-o", str(inside))
        self.assertEqual(self.run_cli("check", str(self.root), "-b", str(inside))[0], 0)

    def test_hostile_file_names_are_neutralised(self):
        self.run_cli("init", str(self.root), "-o", str(self.ref))
        try:
            (self.root / "x\x1b[2Jy").write_bytes(b"x")
        except OSError:
            self.skipTest("caractère de contrôle interdit dans un nom de fichier ici")
        _, out = self.run_cli("check", str(self.root), "-b", str(self.ref))
        self.assertNotIn("\x1b", out)
        self.assertIn("x\\x1b[2Jy", out)

    def test_bad_baseline(self):
        self.ref.write_text("{}", encoding="utf-8")
        self.assertEqual(self.run_cli("check", str(self.root), "-b", str(self.ref))[0], 2)


if __name__ == "__main__":
    unittest.main()
