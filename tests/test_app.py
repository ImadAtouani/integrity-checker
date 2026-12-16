import gc
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

try:
    import tkinter as tk

    tk.Tk().destroy()
    HAS_DISPLAY = True
except (ImportError, tk.TclError):
    HAS_DISPLAY = False

if HAS_DISPLAY:
    from integrity import app


@unittest.skipUnless(HAS_DISPLAY, "Tkinter ou écran absent")
class AppTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.site = self.dir / "site"
        self.site.mkdir()
        (self.site / "index.php").write_bytes(b"<?php echo 'Accueil'; ?>")
        (self.site / "debug.log").write_bytes(b"x")
        # Exécuté en dernier : les objets Tk de ce test sont libérés ici, dans le thread principal.
        # Sinon le ramasse-miettes pourrait les libérer plus tard depuis le thread de surveillance
        # d'un autre test, ce que Tcl refuse (« async handler deleted by the wrong thread », macOS).
        self.addCleanup(gc.collect)
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.app = app.App(self.root, key_path=self.dir / "cles" / "key")  # jamais la vraie clé

    def wait(self, condition=None, seconds=20):
        condition = condition or (lambda: not self.app.busy)
        deadline = time.monotonic() + seconds
        while not condition():
            self.assertLess(time.monotonic(), deadline, "délai dépassé")
            self.root.update()
            time.sleep(0.01)
        self.root.update()

    def rows(self):
        return [self.app.tree.item(row, "values") for row in self.app.tree.get_children()]

    def create(self, exclude=""):
        self.app.set_folder(self.site)
        self.app.exclude.set(exclude)
        self.app.create_button.invoke()
        self.wait()

    def test_nothing_to_do_without_folder(self):
        self.assertEqual(self.app.create_button["state"], "disabled")
        self.assertEqual(self.app.check_button["state"], "disabled")
        self.assertEqual(self.app.watch_button["state"], "disabled")

    def test_create_then_check_clean(self):
        self.app.set_folder(self.site)
        self.assertEqual(self.app.check_button["state"], "disabled")  # pas encore de référence
        self.create(exclude="*.log")
        self.assertEqual(self.app.verdict["text"], "Référence signée créée")
        self.assertIn("Clé secrète créée", self.app.status["text"])
        self.assertTrue(self.app.reference_path.exists())
        self.assertNotIn(self.site, self.app.reference_path.parents)  # rangée hors du dossier
        (self.site / "debug.log").write_bytes(b"beaucoup plus de lignes")  # exclu
        self.app.check_button.invoke()
        self.wait()
        self.assertTrue(self.app.verdict["text"].startswith("Aucun changement"))
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.app.exclude.get(), "*.log")

    def test_check_lists_changes(self):
        self.create()
        (self.site / "index.php").write_bytes(b"<?php echo 'Modifie'; ?>")
        (self.site / "upload.php").write_bytes(b"nouveau")
        self.app.check_button.invoke()
        self.wait()
        self.assertEqual(self.app.verdict["text"], "2 changement(s) détecté(s)")
        self.assertEqual([(r[1], r[2]) for r in self.rows()],
                         [("Modifié", "index.php"), ("Ajouté", "upload.php")])

    def test_tampered_reference_is_refused(self):
        self.create()
        data = json.loads(self.app.reference_path.read_text(encoding="utf-8"))
        data["files"]["index.php"]["sha256"] = "0" * 64
        self.app.reference_path.write_text(json.dumps(data), encoding="utf-8")
        self.app.check_button.invoke()
        self.wait()
        self.assertEqual(self.app.verdict["text"], "Référence refusée")
        self.assertIn("modifiée", self.app.status["text"])
        self.assertEqual(self.app.verdict["fg"], app.RED)

    def test_replacing_needs_confirmation(self):
        self.create()
        before = self.app.reference_path.read_bytes()
        with mock.patch("integrity.app.messagebox.askyesno", return_value=False) as ask:
            self.app.create_button.invoke()
        ask.assert_called_once()
        self.assertFalse(self.app.busy)
        self.assertEqual(self.app.reference_path.read_bytes(), before)

    def test_watch_alerts_then_stops(self):
        self.create()
        with mock.patch.dict(app.INTERVALS, {"toutes les 30 s": 1}):
            self.app.watch_button.invoke()
            self.wait(lambda: "aucun écart" in self.app.verdict["text"])
            self.assertEqual(self.app.check_button["state"], "disabled")  # pendant la surveillance
            (self.site / "porte.php").write_bytes(b"ajout")
            self.wait(lambda: self.rows())
            self.assertEqual(self.rows()[0][1:3], ("Ajouté", "porte.php"))
            self.assertIn("1 écart", self.app.verdict["text"])
            os.remove(self.site / "porte.php")
            self.wait(lambda: len(self.rows()) == 2)
            self.assertEqual(self.rows()[0][1:3], ("Rétabli", "porte.php"))  # le plus récent en haut
            self.app.watch_button.invoke()  # « Arrêter »
            self.wait(lambda: not self.app.watching)
        self.assertEqual(self.app.verdict["text"], "Surveillance arrêtée")
        self.assertEqual(self.app.watch_button["text"], "Surveiller")

    def test_late_events_are_ignored(self):
        self.create()
        self.app.events.put((self.app.job_id + 99, "error", "ancienne action"))
        self.app.check_button.invoke()
        self.wait()
        self.assertTrue(self.app.verdict["text"].startswith("Aucun changement"))

    def test_hostile_file_names_are_neutralised(self):
        self.create()
        try:
            (self.site / "x‮gnp.php").write_bytes(b"x")
        except OSError:
            self.skipTest("nom de fichier refusé")
        self.app.check_button.invoke()
        self.wait()
        self.assertNotIn("‮", self.rows()[0][2])

    def test_fits_on_a_small_screen(self):
        for scale in (0.75, 1.0):  # 0,75 : macOS, qui annonce 72 dpi
            self.app.scale = scale
            with mock.patch.object(self.root, "winfo_screenheight", return_value=768):
                self.assertEqual(self.app.rows(), 8)


if __name__ == "__main__":
    unittest.main()
