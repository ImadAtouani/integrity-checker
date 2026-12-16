"""Application de bureau (Tkinter) : python -m integrity.app

On choisit un dossier, on crée sa référence signée quand il est sain, puis on vérifie ou on
surveille. La référence est rangée à côté de la clé (~/.integrity), hors du dossier surveillé.
Les calculs tournent dans un thread : la fenêtre reste utilisable pendant le parcours.
"""

from __future__ import annotations

import queue
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__
from .baseline import BaselineError, scan
from .compare import compare
from .display import safe
from .history import RollbackError
from .signing import SignatureError, default_key_path
from .watch import ALERT_LABELS, Alert, Watcher, watch
from .workflow import create_reference, default_reference_path, open_reference, own_files

BACKGROUND, CARD, FIELD = "#0f172a", "#1e293b", "#334155"
TEXT, MUTED, ACCENT = "#f1f5f9", "#a3b1c6", "#0d9488"
RED, ORANGE, GREEN = "#f87171", "#fb923c", "#34d399"
FONT = "Segoe UI" if sys.platform == "win32" else "TkDefaultFont"
ICON = Path(__file__).parent / "assets" / "icon.png"

WIDTH = 820
ROWS = 12             # lignes du tableau (8 sur un écran de 768 pixels de haut)
POLL_MS = 100
INTERVALS = {"toutes les 10 s": 10, "toutes les 30 s": 30, "toutes les minutes": 60, "toutes les 5 min": 300}
KIND_COLORS = {"modified": RED, "deleted": RED, "added": ORANGE, "moved": ORANGE, "permissions": ORANGE,
               "unreadable": ORANGE, "restored": GREEN}
COLUMNS = (("time", "Heure", 80), ("kind", "Changement", 170), ("path", "Fichier", 300),
           ("detail", "Détail", 250))
TRUST_ERRORS = (BaselineError, SignatureError, RollbackError)


def sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def local_date(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone().strftime("%d/%m/%Y à %H:%M")
    except ValueError:
        return iso


class App:
    def __init__(self, root: tk.Tk, key_path: str | Path | None = None) -> None:
        self.root = root
        self.scale = root.winfo_fpixels("1i") / 96
        self.key_path = Path(key_path or default_key_path())
        self.events: queue.Queue[tuple] = queue.Queue()
        self.job_id = 0          # change à chaque action : un résultat en retard est ignoré
        self.stop = threading.Event()
        self.busy = False
        self.watching = False
        self.unseen_alerts = 0

        self.folder = tk.StringVar(root)
        self.exclude = tk.StringVar(root)
        self.interval = tk.StringVar(root, value="toutes les 30 s")

        root.title(f"Integrity Checker {__version__}")
        root.configure(bg=BACKGROUND, padx=self.px(24), pady=self.px(20))
        try:
            self.icon = tk.PhotoImage(file=ICON)  # garder une référence, sinon l'image disparaît
            root.iconphoto(True, self.icon)
        except tk.TclError:
            pass
        self._build()
        root.bind("<FocusIn>", lambda _event: self.clear_title())
        self.refresh()

    def px(self, size: float) -> int:
        return round(size * self.scale)

    def rows(self) -> int:
        # macOS annonce 72 dpi (échelle 0,75) mais les polices ne rétrécissent pas : seuil jamais réduit
        return ROWS if self.root.winfo_screenheight() >= 900 * max(self.scale, 1) else 8

    @property
    def reference_path(self) -> Path:
        return default_reference_path(self.folder.get(), self.key_path)

    # --- Construction de la fenêtre ---------------------------------------------------

    def _label(self, parent: tk.Misc, text: str = "", size: int = 10, color: str = TEXT, bold: bool = False,
               **options) -> tk.Label:
        return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w", justify="left",
                        font=(FONT, size, "bold" if bold else "normal"), **options)

    def _button(self, parent: tk.Misc, text: str, command, color: str = FIELD, **options) -> tk.Button:
        return tk.Button(parent, text=text, command=command, bg=color, fg=TEXT, activebackground=FIELD,
                         activeforeground=TEXT, disabledforeground=MUTED, relief="flat", bd=0,
                         font=(FONT, 10, "bold"), cursor="hand2", padx=self.px(14), pady=self.px(7),
                         **options)

    def _entry(self, parent: tk.Misc, variable: tk.StringVar, **options) -> tk.Entry:
        return tk.Entry(parent, textvariable=variable, font=(FONT, 11), bg=FIELD, fg=TEXT,
                        insertbackground=TEXT, disabledbackground=CARD, disabledforeground=MUTED,
                        readonlybackground=FIELD, relief="flat", bd=self.px(7), **options)

    def _build(self) -> None:
        self._label(self.root, "Integrity Checker", size=20, bold=True).pack(fill="x")
        self._label(self.root, "Détecte tout fichier ajouté, modifié ou supprimé dans un dossier, "
                    "grâce à une référence signée.", color=MUTED).pack(fill="x")

        form = tk.Frame(self.root, bg=CARD, padx=self.px(16), pady=self.px(14))
        form.pack(fill="x", pady=(self.px(16), 0))
        form.columnconfigure(1, weight=1)
        self._label(form, "Dossier").grid(row=0, column=0, sticky="w", padx=(0, self.px(12)))
        self.folder_entry = self._entry(form, self.folder, state="readonly")
        self.folder_entry.grid(row=0, column=1, sticky="ew")
        self.choose = self._button(form, "Choisir...", self.choose_folder)
        self.choose.grid(row=0, column=2, padx=(self.px(8), 0))
        self._label(form, "Exclusions").grid(row=1, column=0, sticky="w", pady=(self.px(10), 0))
        self.exclude_entry = self._entry(form, self.exclude)
        self.exclude_entry.grid(row=1, column=1, columnspan=2, sticky="ew", pady=(self.px(10), 0))
        self._label(form, "Séparées par des virgules, par exemple : *.log, cache, /tmp/*  "
                    "(utilisées à la création de la référence)", size=9, color=MUTED
                    ).grid(row=2, column=1, columnspan=2, sticky="w", pady=(self.px(2), 0))
        self.reference_label = self._label(form, size=10, wraplength=self.px(WIDTH - 32))
        self.reference_label.grid(row=3, column=0, columnspan=3, sticky="ew", pady=(self.px(12), 0))

        actions = tk.Frame(self.root, bg=BACKGROUND)
        actions.pack(fill="x", pady=(self.px(14), 0))
        self.create_button = self._button(actions, "Créer la référence", self.create)
        self.create_button.pack(side="left")
        self.check_button = self._button(actions, "Vérifier", self.check)
        self.check_button.pack(side="left", padx=(self.px(8), 0))
        self.watch_button = self._button(actions, "Surveiller", self.toggle_watch, width=12)
        self.watch_button.pack(side="right")
        menu = tk.OptionMenu(actions, self.interval, *INTERVALS)
        menu.configure(bg=FIELD, fg=TEXT, activebackground=FIELD, activeforeground=TEXT, relief="flat", bd=0,
                       highlightthickness=0, font=(FONT, 10), cursor="hand2", padx=self.px(10),
                       pady=self.px(6))
        menu["menu"].configure(bg=CARD, fg=TEXT, activebackground=ACCENT, font=(FONT, 10))
        menu.pack(side="right", padx=(0, self.px(8)))
        self.interval_menu = menu

        self.verdict = self._label(self.root, size=14, bold=True)
        self.verdict.pack(fill="x", pady=(self.px(16), self.px(2)))
        self.status = self._label(self.root, color=MUTED)
        self.status.pack(fill="x")

        style = ttk.Style(self.root)
        style.theme_use("clam")  # le seul thème intégré qui accepte des couleurs personnalisées
        style.configure("Results.Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                        rowheight=self.px(25), borderwidth=0, font=(FONT, 10))
        style.configure("Results.Treeview.Heading", background=FIELD, foreground=TEXT, relief="flat",
                        font=(FONT, 9, "bold"), padding=(self.px(6), self.px(5)))
        style.layout("Results.Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        style.map("Results.Treeview", background=[("selected", FIELD)], foreground=[("selected", TEXT)])
        style.map("Results.Treeview.Heading", background=[("active", FIELD)])
        style.configure("Results.Vertical.TScrollbar", background=FIELD, troughcolor=CARD, borderwidth=0,
                        bordercolor=CARD, lightcolor=FIELD, darkcolor=FIELD, arrowcolor=MUTED)

        table = tk.Frame(self.root, bg=CARD)
        table.pack(fill="both", expand=True, pady=(self.px(10), 0))
        self.tree = ttk.Treeview(table, columns=[c[0] for c in COLUMNS], show="headings", height=self.rows(),
                                 style="Results.Treeview", selectmode="browse")
        for key, title, width in COLUMNS:
            self.tree.heading(key, text=title, anchor="w")
            self.tree.column(key, width=self.px(width), anchor="w", stretch=key in ("path", "detail"))
        for kind, color in KIND_COLORS.items():
            self.tree.tag_configure(kind, foreground=color)
        scroll = ttk.Scrollbar(table, orient="vertical", command=self.tree.yview,
                               style="Results.Vertical.TScrollbar")
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)

    # --- État de l'interface ----------------------------------------------------------

    def refresh(self) -> None:
        """Boutons et ligne « référence » selon le dossier choisi et l'action en cours."""
        has_folder = bool(self.folder.get())
        has_reference = has_folder and self.reference_path.exists()
        idle = not self.busy and not self.watching
        self.choose.configure(state="normal" if idle else "disabled")
        self.exclude_entry.configure(state="normal" if idle and has_folder else "disabled")
        self.create_button.configure(state="normal" if idle and has_folder else "disabled",
                                     bg=ACCENT if idle and has_folder and not has_reference else FIELD)
        self.check_button.configure(state="normal" if idle and has_reference else "disabled",
                                    bg=ACCENT if idle and has_reference else FIELD)
        can_watch = has_reference and not self.busy
        self.watch_button.configure(state="normal" if can_watch else "disabled",
                                    text="Arrêter" if self.watching else "Surveiller",
                                    bg=RED if self.watching else (ACCENT if can_watch else FIELD))
        self.interval_menu.configure(state="normal" if idle else "disabled")
        if not has_folder:
            self.reference_label.configure(text="Choisissez le dossier à protéger : un site web, une "
                                           "configuration, des programmes...", fg=MUTED)
            self.show_verdict("", "")

    def show_reference_info(self) -> None:
        """Ligne d'état de la référence, lue sans la vérifier (la vérification se fait à l'usage)."""
        if not self.reference_path.exists():
            self.reference_label.configure(text="Pas encore de référence pour ce dossier. Créez-la quand "
                                           "vous savez que son contenu est sain.", fg=MUTED)
            return
        self.reference_label.configure(text=f"Référence enregistrée : {safe(str(self.reference_path))}",
                                       fg=MUTED)

    def show_verdict(self, text: str, status: str, color: str = TEXT) -> None:
        self.verdict.configure(text=text, fg=color)
        self.status.configure(text=status)

    def clear_results(self) -> None:
        self.tree.delete(*self.tree.get_children())

    def add_row(self, time_text: str, kind: str, path: str, detail: str, top: bool = False) -> None:
        values = (time_text, sentence(ALERT_LABELS[kind]), safe(path), safe(detail))
        self.tree.insert("", 0 if top else "end", values=values, tags=(kind,))

    def clear_title(self) -> None:
        self.unseen_alerts = 0
        self.root.title(f"Integrity Checker {__version__}")

    # --- Actions ----------------------------------------------------------------------

    def choose_folder(self) -> None:
        folder = filedialog.askdirectory(parent=self.root, title="Dossier à protéger", mustexist=True)
        if folder:
            self.set_folder(folder)

    def set_folder(self, folder: str | Path) -> None:
        self.job_id += 1
        self.folder.set(str(Path(folder).resolve()))
        self.root.after_idle(self.folder_entry.xview_moveto, 1)  # chemin long : on montre sa fin
        self.clear_results()
        self.show_reference_info()
        self.show_verdict("", "")
        self.refresh()

    def exclusions(self) -> list[str]:
        return [p.strip() for p in self.exclude.get().split(",") if p.strip()]

    def start(self, target, *args) -> None:
        """Lance `target(file, numéro, *args)` dans un thread.

        Le thread ne reçoit que la file d'événements et des données simples, jamais la fenêtre :
        si un thread gardait la dernière référence à des objets Tkinter, ceux-ci seraient détruits
        hors du thread principal, ce que Tkinter ne supporte pas (plantage sous macOS).
        """
        self.job_id += 1
        self.busy = True
        self.refresh()
        threading.Thread(target=target, args=(self.events, self.job_id, *args), daemon=True).start()
        self.root.after(POLL_MS, self._poll, self.job_id)

    def create(self) -> None:
        if self.reference_path.exists() and not messagebox.askyesno(
                "Remplacer la référence ?",
                "L'état actuel du dossier deviendra la nouvelle référence : les changements faits depuis "
                "la précédente seront considérés comme normaux.\n\nVérifiez d'abord que le dossier est "
                "sain. Remplacer la référence ?", icon="warning", parent=self.root):
            return
        self.clear_results()
        self.show_verdict("Calcul des empreintes...", "", MUTED)
        self.start(run_create, self.folder.get(), self.reference_path, self.key_path, self.exclusions())

    def check(self) -> None:
        self.clear_results()
        self.show_verdict("Vérification...", "", MUTED)
        self.start(run_check, self.folder.get(), self.reference_path, self.key_path)

    def toggle_watch(self) -> None:
        if self.watching:
            self.stop.set()
            self.watch_button.configure(state="disabled", bg=FIELD)
            self.status.configure(text="Arrêt de la surveillance...")
            return
        self.clear_results()
        self.stop = threading.Event()
        self.watching = True
        self.show_verdict("Démarrage de la surveillance...", "", MUTED)
        self.start(run_watch, self.stop, self.folder.get(), self.reference_path, self.key_path,
                   INTERVALS[self.interval.get()])
        self.busy = False  # la surveillance n'occupe pas la fenêtre : seul « Arrêter » reste actif
        self.refresh()

    def _poll(self, job_id: int) -> None:
        if job_id != self.job_id:
            return
        while True:
            try:
                event_id, kind, *data = self.events.get_nowait()
            except queue.Empty:
                break
            if event_id != job_id:
                continue  # résultat d'une action précédente
            if self.handle(kind, data):
                return  # action terminée
        self.root.after(POLL_MS, self._poll, job_id)

    def handle(self, kind: str, data: list) -> bool:
        """Traite un événement du thread ; renvoie True quand l'action est terminée."""
        if kind == "progress":
            self.status.configure(text=data[0])
            return False
        if kind == "created":
            baseline, key_created, duration = data
            self.finish()
            note = f" Clé secrète créée : {safe(str(self.key_path))}." if key_created else ""
            self.show_verdict("Référence signée créée",
                              f"{len(baseline.files)} fichier(s) en {duration:.1f} s.{note}", GREEN)
            self.show_reference(baseline)
            return True
        if kind == "checked":
            reference, current, changes, duration = data
            self.finish()
            self.show_reference(reference)
            now = datetime.now().strftime("%H:%M:%S")
            for change in changes:
                self.add_row(now, change.kind, change.path, change.detail)
            status = f"{len(current.files)} fichier(s) vérifié(s) en {duration:.1f} s."
            if changes:
                self.show_verdict(f"{len(changes)} changement(s) détecté(s)", status, RED)
            else:
                self.show_verdict("Aucun changement : le dossier est identique à la référence", status, GREEN)
            return True
        if kind == "watching":
            reference, interval = data
            self.show_reference(reference)
            self.show_verdict("Surveillance en cours", f"Vérification {self.interval.get()}.", GREEN)
            return False
        if kind == "alerts":
            alerts, pending = data
            self.show_alerts(alerts, pending)
            return False
        if kind == "stopped":
            self.watching = False
            self.finish()
            self.show_verdict("Surveillance arrêtée", self.status["text"], MUTED)
            return True
        if kind == "refused":
            self.watching = False
            self.finish()
            self.reference_label.configure(text="Référence refusée : impossible de lui faire confiance.",
                                           fg=RED)
            self.show_verdict("Référence refusée", sentence(safe(data[0])) + ".", RED)
            return True
        self.watching = False  # "error"
        self.finish()
        self.show_verdict("Erreur", safe(data[0]), RED)
        return True

    def show_alerts(self, alerts: list[Alert], pending: int) -> None:
        for alert in alerts:
            self.add_row(alert.time[11:19], alert.kind, alert.path, alert.detail, top=True)
        now = datetime.now().strftime("%H:%M:%S")
        if pending:
            self.show_verdict(f"Surveillance en cours : {pending} écart(s) avec la référence",
                              f"Dernière vérification à {now}, {self.interval.get()}.", RED)
        else:
            self.show_verdict("Surveillance en cours : aucun écart",
                              f"Dernière vérification à {now}, {self.interval.get()}.", GREEN)
        new = [a for a in alerts if a.kind != "restored"]
        if new and self.root.focus_get() is None:  # fenêtre en arrière-plan : on attire l'attention
            self.unseen_alerts += len(new)
            self.root.title(f"({self.unseen_alerts}) Integrity Checker - alerte")
            self.root.bell()

    def show_reference(self, reference) -> None:
        """Ligne d'état d'une référence vérifiée ; ses exclusions (celles qui s'appliquent) vont au champ."""
        self.reference_label.configure(text=self.reference_text(reference), fg=MUTED)
        self.exclude.set(", ".join(reference.exclude))

    def reference_text(self, reference) -> str:
        parts = [f"Référence signée du {local_date(reference.created_at)}",
                 f"{len(reference.files)} fichier(s)"]
        if reference.exclude:
            parts.append(f"exclusions : {safe(', '.join(reference.exclude))}")
        return "   ·   ".join(parts)

    def finish(self) -> None:
        self.busy = False
        self.refresh()


# --- Threads ------------------------------------------------------------------------------
# Tkinter n'est pas prévu pour plusieurs threads : les résultats passent par la file `events`,
# lue par la fenêtre dans le thread principal. Chaque événement porte le numéro de l'action.

def run_create(events: queue.Queue, job_id: int, folder: str, reference_path: Path, key_path: Path,
               exclude: list[str]) -> None:
    count = 0

    def on_file(_path: str) -> None:
        nonlocal count
        count += 1
        if count % 200 == 0:
            events.put((job_id, "progress", f"{count} fichiers lus..."))

    try:
        start = time.perf_counter()
        baseline, key_created = create_reference(folder, reference_path, key_path, exclude, on_file)
        events.put((job_id, "created", baseline, key_created, time.perf_counter() - start))
    except Exception as exc:  # toute erreur doit revenir à l'écran
        events.put((job_id, "error", f"Création impossible : {exc}"))


def run_check(events: queue.Queue, job_id: int, folder: str, reference_path: Path, key_path: Path) -> None:
    try:
        reference, target = open_reference(reference_path, key_path, folder)
    except TRUST_ERRORS as exc:
        events.put((job_id, "refused", str(exc)))
        return
    except Exception as exc:
        events.put((job_id, "error", f"Vérification impossible : {exc}"))
        return
    try:
        start = time.perf_counter()
        current = scan(target, skip=own_files(key_path, reference_path), exclude=reference.exclude)
        events.put((job_id, "checked", reference, current, compare(reference, current),
                    time.perf_counter() - start))
    except Exception as exc:
        events.put((job_id, "error", f"Vérification impossible : {exc}"))


def run_watch(events: queue.Queue, job_id: int, stop: threading.Event, folder: str, reference_path: Path,
              key_path: Path, interval: float) -> None:
    try:
        # Vérifiée une seule fois : retoucher la référence pendant la surveillance est sans effet
        reference, target = open_reference(reference_path, key_path, folder)
    except TRUST_ERRORS as exc:
        events.put((job_id, "refused", str(exc)))
        return
    except Exception as exc:
        events.put((job_id, "error", f"Surveillance impossible : {exc}"))
        return
    watcher = Watcher(reference, target, skip=own_files(key_path, reference_path))
    events.put((job_id, "watching", reference, interval))

    def on_alerts(alerts: list[Alert]) -> None:
        events.put((job_id, "alerts", alerts, len(watcher.pending)))

    try:
        watch(watcher, interval, on_alerts, stop)
        events.put((job_id, "stopped",))
    except Exception as exc:
        events.put((job_id, "error", f"Surveillance arrêtée : {exc}"))


def main() -> None:
    if sys.platform == "win32":  # sans cela, la fenêtre est floue sur un écran à plus de 100 %
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    App(root)
    root.update_idletasks()
    width, height = root.winfo_reqwidth(), root.winfo_reqheight()
    root.minsize(width, height)
    # Centrée dans la zone utile (sans la barre des tâches), barre de titre comprise
    area_width, area_height = root.wm_maxsize()
    root.geometry(f"+{max(0, (area_width - width) // 2)}+{max(0, (area_height - height) // 2 - 20)}")
    root.mainloop()


if __name__ == "__main__":
    main()
