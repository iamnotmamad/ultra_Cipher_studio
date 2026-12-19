"""Main window: document workspace backed by the shared CipherService."""

from __future__ import annotations

import time
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QThread, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QComboBox, QDialog, QFileDialog, QHBoxLayout, QInputDialog, QLabel,
    QListWidget, QListWidgetItem, QMainWindow, QMenu, QMessageBox,
    QPlainTextEdit, QProgressBar, QPushButton, QSplitter, QVBoxLayout, QWidget,
)

from .. import __version__, security
from ..errors import ProjectError, UltraCipherError
from ..keys import entropy_bits, strength_label
from ..project import Document, Project
from ..service import CipherService
from ..storage import RecentProjects, RecoveryStore, SettingsStore
from .theme import icon

AUTOSAVE_MS = 30_000


class _Worker(QObject):
    """Runs one crypto job off the UI thread; signals are thread-safe."""

    progress = Signal(float)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, job):
        super().__init__()
        self._job = job

    @Slot()
    def run(self):
        try:
            self.done.emit(self._job(lambda f: self.progress.emit(float(f))))
        except Exception as exc:  # surfaced in the UI thread via `failed`
            self.failed.emit(str(exc))


class _KeyDialog(QDialog):
    """Generate / load / save the 1000-char master key."""

    def __init__(self, window: "MainWindow"):
        super().__init__(window)
        self.window = window
        self.setWindowTitle("Master Key Manager")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        title = QLabel("Master Key Manager", objectName="title")
        layout.addWidget(title)
        self.status = QLabel(objectName="muted")
        self.editor = QPlainTextEdit()
        self.editor.setPlaceholderText("Paste a master key here, or generate / load one…")
        self.editor.setMaximumHeight(90)
        self.charset = QComboBox()
        self.charset.addItems(["ascii", "latin", "all"])
        row = QHBoxLayout()
        for text, slot in [("Generate", self._generate), ("Load File…", self._load),
                           ("Save File…", self._save), ("Use Editor Key", self._use)]:
            btn = QPushButton(text)
            btn.clicked.connect(slot)
            row.addWidget(btn)
        layout.addWidget(self.status)
        layout.addWidget(self.editor)
        h = QHBoxLayout()
        h.addWidget(QLabel("Charset:"))
        h.addWidget(self.charset)
        h.addStretch()
        layout.addLayout(h)
        layout.addLayout(row)
        self._refresh()

    def _refresh(self):
        key = self.window.master_key or self.editor.toPlainText().strip()
        if key:
            info = self.window.service.key_info(key)
            self.status.setText(f"Loaded · {info['length']} chars · {info['entropy_bits']} bits · {info['strength']}")
            if self.window.master_key:
                self.editor.setPlainText(self.window.master_key)
        else:
            self.status.setText("No key loaded — encrypt/decrypt is unavailable.")

    def _generate(self):
        key = self.window.service.generate_key(self.charset.currentText())
        self.editor.setPlainText(key)
        self.window.set_master_key(key)
        self._refresh()
        self.window.log("Generated new master key (CSPRNG).")

    def _load(self):
        path, _ = QFileDialog.getOpenFileName(self, "Load Master Key", "", "Key Files (*.key);;All Files (*)")
        if path:
            self.editor.setPlainText(Path(path).read_text(encoding="utf-8").strip())
            self._use()

    def _save(self):
        key = self.editor.toPlainText().strip() or self.window.master_key or ""
        if not key:
            QMessageBox.warning(self, "No Key", "Generate or paste a key first.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save Master Key", "", "Key Files (*.key)")
        if path:
            Path(path).write_text(key, encoding="utf-8")
            try:
                Path(path).chmod(0o600)
            except OSError:
                pass
            self.window.log(f"Master key saved to {Path(path).name} (0600).")

    def _use(self):
        key = self.editor.toPlainText().strip()
        if not key:
            QMessageBox.warning(self, "No Key", "Editor is empty.")
            return
        self.window.set_master_key(key)
        self._refresh()


class MainWindow(QMainWindow):
    def __init__(self, service: CipherService | None = None):
        super().__init__()
        self.service = service or CipherService()
        self.settings_store = SettingsStore()
        self.settings = self.settings_store.load()
        self.recent = RecentProjects()
        self.recovery = RecoveryStore()
        self.project = Project(name="Untitled")
        self._busy = False

        self.setWindowTitle(f"Ultra Cipher Pro v{__version__}")
        self.resize(1440, 900)
        self.setMinimumSize(1100, 680)

        self._build_ui()
        self._build_actions()
        self._autosave = QTimer(self)
        self._autosave.timeout.connect(self._save_recovery)
        self._autosave.start(AUTOSAVE_MS)

        self._fresh_project(new_document=True)
        self._offer_recovery()
        self.log("Ready. AES-256-GCM text & file encryption.")
        QTimer.singleShot(400, self._initial_security_check)

    # -- construction ---------------------------------------------------------
    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(10)
        splitter = QSplitter()
        root.addWidget(splitter)

        # Left: project explorer
        left = QWidget(objectName="card")
        lv = QVBoxLayout(left)
        head = QHBoxLayout()
        head.addWidget(QLabel("PROJECT"))
        add = QPushButton(icon("plus"), "New Doc")
        add.clicked.connect(lambda: self._add_document())
        head.addWidget(add)
        lv.addLayout(head)
        self.doc_list = QListWidget()
        self.doc_list.currentRowChanged.connect(self._on_doc_changed)
        self.doc_list.setContextMenuPolicy(Qt.CustomContextMenu)
        self.doc_list.customContextMenuRequested.connect(self._doc_context_menu)
        lv.addWidget(self.doc_list, stretch=1)
        for name, slot in [("Import File…", self._import_file), ("Batch Process…", self._batch_dialog),
                           ("Security Check", self._security_dialog)]:
            b = QPushButton(name)
            b.clicked.connect(slot)
            lv.addWidget(b)
        splitter.addWidget(left)
        splitter.setSizes([240, 700, 300])

        # Center: workspace
        center = QWidget()
        cv = QVBoxLayout(center)
        cv.addWidget(QLabel("INPUT"))
        self.input_edit = QPlainTextEdit()
        self.input_edit.setPlaceholderText("Plaintext (encrypt) or ciphertext (decrypt)…")
        self.input_edit.textChanged.connect(self._update_stats)
        cv.addWidget(self.input_edit, stretch=1)
        row = QHBoxLayout()
        self.btn_encrypt = QPushButton(icon("lock"), "Encrypt  (Ctrl+E)")
        self.btn_encrypt.setObjectName("encrypt")
        self.btn_encrypt.clicked.connect(lambda: self._text_op("encrypt"))
        self.btn_decrypt = QPushButton(icon("unlock"), "Decrypt  (Ctrl+D)")
        self.btn_decrypt.setObjectName("decrypt")
        self.btn_decrypt.clicked.connect(lambda: self._text_op("decrypt"))
        row.addWidget(self.btn_encrypt)
        row.addWidget(self.btn_decrypt)
        row.addStretch()
        for text, slot in [("Copy Output", lambda: self._copy(self.output_edit)),
                           ("Save Output…", self._save_output)]:
            b = QPushButton(text)
            b.clicked.connect(slot)
            row.addWidget(b)
        cv.addLayout(row)
        cv.addWidget(QLabel("OUTPUT"))
        self.output_edit = QPlainTextEdit()
        self.output_edit.setReadOnly(True)
        self.output_edit.setPlaceholderText("Result appears here…")
        cv.addWidget(self.output_edit, stretch=1)
        splitter.addWidget(center)

        # Right: key status, info, log
        right = QWidget(objectName="card")
        rv = QVBoxLayout(right)
        rv.addWidget(QLabel("MASTER KEY"))
        self.key_status = QLabel("⚠ Not loaded")
        rv.addWidget(self.key_status)
        self.key_info = QLabel("", objectName="muted")
        self.key_info.setWordWrap(True)
        rv.addWidget(self.key_info)
        kb = QPushButton(icon("key"), "Manage Key…")
        kb.clicked.connect(self._key_dialog)
        rv.addWidget(kb)
        rv.addWidget(QLabel("DOCUMENT"))
        self.doc_info = QLabel("—", objectName="muted")
        self.doc_info.setWordWrap(True)
        rv.addWidget(self.doc_info)
        rv.addWidget(QLabel("ACTIVITY LOG"))
        self.log_edit = QPlainTextEdit()
        self.log_edit.setReadOnly(True)
        rv.addWidget(self.log_edit, stretch=1)
        splitter.addWidget(right)

        # Status bar
        self.status_label = QLabel("Ready")
        self.statusBar().addWidget(self.status_label, 1)
        self.progress = QProgressBar()
        self.progress.setFixedWidth(220)
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.statusBar().addPermanentWidget(self.progress)

    def _build_actions(self):
        file_menu = self.menuBar().addMenu("File")
        for text, slot, sc, ic in [
            ("New Project", self._new_project, "Ctrl+N", "plus"),
            ("Open Project…", lambda: self._open_project(), "Ctrl+O", "folder"),
            ("Save Project", self._save_project, "Ctrl+S", "save"),
            ("Save Project As…", self._save_project_as, "Ctrl+Shift+S", "save"),
            ("Import File…", self._import_file, None, "file"),
            ("Recent:", None, None, None),
        ]:
            if slot is None:
                self.recent_menu = file_menu.addMenu("Recent Projects")
                self._refresh_recent_menu()
                continue
            a = QAction(icon(ic), text, self)
            a.triggered.connect(slot)
            if sc:
                a.setShortcut(QKeySequence(sc))
            file_menu.addAction(a)
        file_menu.addSeparator()
        a = QAction("Clear Recovery Cache", self); a.triggered.connect(self._clear_recovery); file_menu.addAction(a)
        a = QAction("Exit", self); a.triggered.connect(self.close); a.setShortcut(QKeySequence("Ctrl+Q")); file_menu.addAction(a)

        edit_menu = self.menuBar().addMenu("Edit")
        for text, sc, slot in [("Undo", "Ctrl+Z", lambda: self.input_edit.undo()),
                               ("Redo", "Ctrl+Y", lambda: self.input_edit.redo()),
                               ("Find / Replace…", "Ctrl+H", self._find_replace)]:
            a = QAction(text, self); a.triggered.connect(slot); a.setShortcut(QKeySequence(sc)); edit_menu.addAction(a)

        doc_menu = self.menuBar().addMenu("Document")
        for text, slot in [("Rename", self._rename_doc), ("Duplicate", self._duplicate_doc),
                           ("Toggle Lock", self._toggle_lock), ("Close", self._close_doc)]:
            a = QAction(text, self); a.triggered.connect(slot); doc_menu.addAction(a)

        tools = self.menuBar().addMenu("Tools")
        for text, slot, ic in [("Encrypt File…", lambda: self._file_op("encrypt"), "lock"),
                               ("Decrypt File…", lambda: self._file_op("decrypt"), "unlock"),
                               ("Batch Process…", self._batch_dialog, "refresh"),
                               ("Key Manager…", self._key_dialog, "key"),
                               ("Security Check", self._security_dialog, "shield")]:
            a = QAction(icon(ic), text, self); a.triggered.connect(slot); tools.addAction(a)

        help_menu = self.menuBar().addMenu("Help")
        a = QAction("About", self); a.triggered.connect(self._about); help_menu.addAction(a)

        QShortcut(QKeySequence("Ctrl+E"), self, lambda: self._text_op("encrypt"))
        QShortcut(QKeySequence("Ctrl+D"), self, lambda: self._text_op("decrypt"))

        # Toolbar with the primary actions
        bar = self.addToolBar("Main")
        for text, slot, ic in [("New", self._new_project, "plus"), ("Open", lambda: self._open_project(), "folder"),
                               ("Save", self._save_project, "save"), ("Encrypt", lambda: self._text_op("encrypt"), "lock"),
                               ("Decrypt", lambda: self._text_op("decrypt"), "unlock"),
                               ("Key", self._key_dialog, "key"), ("Security", self._security_dialog, "shield")]:
            a = QAction(icon(ic), text, self)
            a.setToolTip(text)
            a.triggered.connect(slot)
            bar.addAction(a)

    # -- state helpers ----------------------------------------------------------
    @property
    def master_key(self) -> str | None:
        return self.project.master_key

    def set_master_key(self, key: str | None):
        self.project.master_key = key or None
        self._refresh_key_panel()
        self._save_recovery()

    def _current_doc(self) -> Document | None:
        row = self.doc_list.currentRow()
        return self.project.documents[row] if 0 <= row < len(self.project.documents) else None

    def _stash_editors(self):
        doc = self._current_doc()
        if doc:
            doc.input_text = self.input_edit.toPlainText()
            doc.output_text = self.output_edit.toPlainText()

    def _load_doc_into_editors(self, doc: Document | None):
        self.input_edit.blockSignals(True)
        self.output_edit.blockSignals(True)
        self.input_edit.setPlainText(doc.input_text if doc else "")
        self.output_edit.setPlainText(doc.output_text if doc else "")
        self.input_edit.setReadOnly(bool(doc and doc.locked))
        self.input_edit.blockSignals(False)
        self.output_edit.blockSignals(False)
        self._update_stats()
        self._refresh_doc_panel()

    def _on_doc_changed(self, row: int):
        self._load_doc_into_editors(self._current_doc())

    def _refresh_doc_list(self, select: int | None = None):
        self.doc_list.blockSignals(True)
        self.doc_list.clear()
        for doc in self.project.documents:
            label = f"🔒 {doc.name}" if doc.locked else f"📄 {doc.name}"
            self.doc_list.addItem(QListWidgetItem(label))
        if self.project.documents:
            self.doc_list.setCurrentRow(select if select is not None else min(self.doc_list.currentRow(), len(self.project.documents) - 1) if self.doc_list.currentRow() >= 0 else 0)
        self.doc_list.blockSignals(False)
        self._load_doc_into_editors(self._current_doc())

    def _refresh_key_panel(self):
        key = self.master_key
        if key:
            info = self.service.key_info(key)
            self.key_status.setText("✅ Key loaded")
            self.key_info.setText(f"{info['length']} chars · {info['entropy_bits']} bits · {info['strength']}"
                                  + ("" if info["legacy_compatible"] else " · (passphrase mode)"))
        else:
            self.key_status.setText("⚠ Not loaded")
            self.key_info.setText("Generate/load a key, or type any passphrase as the key.")
        self.btn_encrypt.setEnabled(bool(key))
        self.btn_decrypt.setEnabled(bool(key))

    def _refresh_doc_panel(self):
        doc = self._current_doc()
        if doc:
            self.doc_info.setText(f"{doc.name}\nLocked: {'yes' if doc.locked else 'no'}\n"
                                  f"Input: {len(doc.input_text)} chars · Output: {len(doc.output_text)} chars")
        else:
            self.doc_info.setText("No document selected")

    def _update_stats(self):
        self._refresh_doc_panel()
        try:
            self._stash_editors()
        except Exception:
            pass

    def _refresh_recent_menu(self):
        if hasattr(self, "recent_menu"):
            self.recent_menu.clear()
            paths = self.recent.list()
            if not paths:
                a = QAction("(No recent projects)", self); a.setEnabled(False); self.recent_menu.addAction(a)
            for p in paths:
                a = QAction(Path(p).name, self)
                a.triggered.connect(lambda _=False, path=p: self._open_project(path))
                self.recent_menu.addAction(a)

    def log(self, message: str):
        from datetime import datetime
        self.log_edit.appendPlainText(f"[{datetime.now():%H:%M:%S}] {message}")

    # -- documents ----------------------------------------------------------------
    def _fresh_project(self, new_document: bool = False):
        self.project = Project(name="New Project")
        self.project.documents = []
        self.doc_list.clear()
        if new_document:
            self._add_document("Welcome", "Welcome to Ultra Cipher Pro v2!\n\n1) Open Key Manager and generate a key "
                                          "(or paste any passphrase).\n2) Type/paste text, then Encrypt.\n"
                                          "3) Files: Tools → Encrypt File…")
        self.setWindowTitle(f"Ultra Cipher Pro v{__version__} — {self.project.name}")
        self._refresh_key_panel()

    def _add_document(self, name=None, content=""):
        self._stash_editors()
        base = name or f"Document {len(self.project.documents) + 1}"
        unique, n = base, 2
        names = {d.name for d in self.project.documents}
        while unique in names:  # 1.x crashed on duplicate tab names
            unique = f"{base} ({n})"; n += 1
        self.project.documents.append(Document(name=unique, input_text=content))
        self._refresh_doc_list(select=len(self.project.documents) - 1)
        self.log(f"Created document: {unique}")

    def _new_project(self):
        if self.project.documents and not QMessageBox.question(self, "New Project", "Discard the current workspace?"):
            return
        self._stash_editors()
        self._fresh_project(new_document=True)
        self._add_document()

    def _rename_doc(self):
        doc = self._current_doc()
        if not doc:
            return
        name, ok = QInputDialog.getText(self, "Rename Document", "New name:", text=doc.name)
        if ok and name.strip() and name.strip() != doc.name:
            if any(d.name == name.strip() for d in self.project.documents):
                QMessageBox.warning(self, "Duplicate", "A document with that name already exists.")
                return
            doc.name = name.strip()
            self._refresh_doc_list()

    def _duplicate_doc(self):
        doc = self._current_doc()
        if doc:
            self._stash_editors()
            self.project.documents.append(Document(name=doc.name + " (Copy)",
                                                   input_text=doc.input_text, output_text=doc.output_text,
                                                   locked=doc.locked))
            self._refresh_doc_list(select=len(self.project.documents) - 1)

    def _toggle_lock(self):
        doc = self._current_doc()
        if doc:
            self._stash_editors()
            doc.locked = not doc.locked
            self._refresh_doc_list()
            self.log(f"Document '{doc.name}' {'locked' if doc.locked else 'unlocked'}")

    def _close_doc(self):
        row = self.doc_list.currentRow()
        if row >= 0:
            removed = self.project.documents.pop(row)
            self._refresh_doc_list()
            self.log(f"Closed document: {removed.name}")

    def _doc_context_menu(self, pos):
        menu = QMenu(self)
        for text, slot in [("Rename", self._rename_doc), ("Duplicate", self._duplicate_doc),
                           ("Toggle Lock", self._toggle_lock), ("Close", self._close_doc)]:
            menu.addAction(text, slot)
        menu.exec(self.doc_list.viewport().mapToGlobal(pos))

    def _import_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Import File", "", "All Files (*)")
        if path:
            try:
                content = Path(path).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                QMessageBox.critical(self, "Import Error", str(exc))
                return
            self._add_document(Path(path).name, content)

    def _find_replace(self):
        doc = self._current_doc()
        if not doc:
            return
        find, ok1 = QInputDialog.getText(self, "Find", "Find:")
        if not ok1 or not find:
            return
        repl, ok2 = QInputDialog.getText(self, "Replace", "Replace with:")
        if not ok2:
            return
        self.input_edit.setPlainText(self.input_edit.toPlainText().replace(find, repl))

    # -- projects -------------------------------------------------------------------
    def _open_project(self, path: str | None = None):
        if not path:
            path, _ = QFileDialog.getOpenFileName(self, "Open Project", "", "Ultra Cipher Project (*.ucp)")
        if not path:
            return
        try:
            project = Project.load(path)
        except ProjectError as exc:
            if "password is required" not in str(exc):
                QMessageBox.critical(self, "Open Project", str(exc)); return
            pw, ok = QInputDialog.getText(self, "Project Password", "Enter project master password:",
                                          echo=QInputDialog.Password)
            if not ok or not pw:
                return
            try:
                project = Project.load(path, master_password=pw)
            except ProjectError as exc2:
                QMessageBox.critical(self, "Open Project", str(exc2)); return
        self._stash_editors()
        self.project = project
        self._refresh_doc_list()
        self._refresh_key_panel()
        self.setWindowTitle(f"Ultra Cipher Pro v{__version__} — {project.name}")
        self.recent.add(path)
        self._refresh_recent_menu()
        self.log(f"Opened project: {project.name} ({len(project.documents)} documents)")

    def _save_project_as(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save Project As", "", "Ultra Cipher Project (*.ucp)")
        if path:
            self._save_project_to(path)

    def _save_project(self):
        if self.project.path:
            self._save_project_to(self.project.path)
        else:
            self._save_project_as()

    def _save_project_to(self, path: str):
        self._stash_editors()
        password = None
        if self.master_key:
            password, ok = QInputDialog.getText(
                self, "Project Password", "Set a password to encrypt the master key in this project:",
                echo=QInputDialog.Password)
            if not ok or not password:
                QMessageBox.warning(self, "Password Required",
                                      "Saving was cancelled: v2.0 never stores a master key in plaintext.")
                return
        try:
            self.project.name = Path(path).stem
            self.project.save(path, master_password=password)
        except (ProjectError, OSError) as exc:
            QMessageBox.critical(self, "Save Error", str(exc)); return
        self.recent.add(path)
        self._refresh_recent_menu()
        self.recovery.clear()
        self.setWindowTitle(f"Ultra Cipher Pro v{__version__} — {self.project.name}")
        self.log(f"Project saved: {Path(path).name}")
        self.status_label.setText("Project saved")

    # -- recovery ----------------------------------------------------------------------
    def _save_recovery(self):
        if not self.project.documents:
            return
        self._stash_editors()
        payload = self.project.to_dict()
        payload["timestamp"] = time.time()
        try:
            self.recovery.save(payload)
        except OSError:
            pass

    def _offer_recovery(self):
        data = self.recovery.load()
        if not data or not data.get("documents"):
            return
        answer = QMessageBox.question(
            self, "Recovery Found",
            f"Unsaved project '{data.get('name', 'Untitled')}' from a previous session was found. Restore it?")
        if answer == QMessageBox.Yes:
            self.project = Project.from_dict(data)
            self._refresh_doc_list()
            self._refresh_key_panel()
            self.log("Project recovered from autosave (key not restored — load/generate it).")
        else:
            self.recovery.clear()

    def _clear_recovery(self):
        self.recovery.clear()
        self.log("Recovery cache cleared")

    # -- operations -----------------------------------------------------------------------
    def _run_job(self, job, on_done):
        if self._busy:
            QMessageBox.information(self, "Busy", "Another operation is in progress.")
            return
        self._busy = True
        self._set_busy(True)
        worker = _Worker(job)
        thread = QThread(self)
        worker.moveToThread(thread)
        thread.started.connect(worker.run)
        worker.progress.connect(lambda f: self.progress.setValue(int(f * 100)))
        worker.failed.connect(lambda msg: self._job_failed(msg))
        worker.done.connect(lambda result: self._job_done(result, on_done))
        worker.done.connect(thread.quit)
        worker.failed.connect(thread.quit)
        thread.finished.connect(thread.deleteLater)
        # Keep a strong Python reference: if `worker` were only a local, it
        # would be garbage-collected on return and its slot would never fire.
        self._worker_thread = thread
        self._active_worker = worker
        thread.finished.connect(lambda: setattr(self, "_active_worker", None))
        thread.start()

    def _set_busy(self, busy: bool):
        for w in (self.btn_encrypt, self.btn_decrypt):
            w.setEnabled(not busy and bool(self.master_key))

    def _job_done(self, result, on_done):
        self._busy = False
        self._set_busy(False)
        self.progress.setValue(0)
        on_done(result)

    def _job_failed(self, message: str):
        self._busy = False
        self._set_busy(False)
        self.progress.setValue(0)
        self.status_label.setText("Operation failed")
        QMessageBox.critical(self, "Error", message)
        self.log(f"Error: {message}")

    def _require_key(self) -> str | None:
        if not self.master_key:
            QMessageBox.warning(self, "No Key", "Load/generate a master key, or use any passphrase as the key.")
            return None
        return self.master_key

    def _text_op(self, mode: str):
        key = self._require_key()
        doc = self._current_doc()
        if key is None or not doc:
            return
        text = self.input_edit.toPlainText().strip()
        if not text:
            QMessageBox.information(self, "Empty", "Input is empty.")
            return
        fn = self.service.encrypt_text if mode == "encrypt" else self.service.decrypt_text
        self.status_label.setText(f"{mode.capitalize()}ing document…")
        self._run_job(
            lambda cb: fn(text, key),
            lambda result: self._text_done(result, doc, mode))

    def _text_done(self, result, doc, mode):
        self.output_edit.setPlainText(result)
        doc.input_text = self.input_edit.toPlainText()
        doc.output_text = result
        self._refresh_doc_panel()
        self.status_label.setText(f"{mode.capitalize()}ion complete")
        self.log(f"{mode.capitalize()}ed document: {doc.name}")

    def _file_op(self, mode: str):
        key = self._require_key()
        if key is None:
            return
        if mode == "encrypt":
            src, _ = QFileDialog.getOpenFileName(self, "Select File to Encrypt")
            if not src:
                return
            dst, _ = QFileDialog.getSaveFileName(self, "Save Encrypted As", src + ".enc",
                                                 "Encrypted Files (*.enc)")
            fn = lambda cb: str(self.service.encrypt_file(src, dst, key, progress_cb=cb))
        else:
            src, _ = QFileDialog.getOpenFileName(self, "Select Encrypted File", "",
                                                 "Encrypted Files (*.enc);;All Files (*)")
            if not src:
                return
            suggested = src[:-4] if src.lower().endswith(".enc") else src + ".dec"
            dst, _ = QFileDialog.getSaveFileName(self, "Save Decrypted As", suggested)
            fn = lambda cb: str(self.service.decrypt_file(src, dst, key, progress_cb=cb))
        if not dst:
            return
        self.status_label.setText(f"{mode.capitalize()}ing file…")
        self._run_job(fn, lambda result: (self.status_label.setText(f"File {mode}ed: {Path(result).name}"),
                                          self.log(f"{mode.capitalize()}ed file → {Path(result).name}")))

    def _batch_dialog(self):
        key = self._require_key()
        if key is None:
            return
        paths, _ = QFileDialog.getOpenFileNames(self, "Select Files for Batch")
        if not paths:
            return
        out_dir = QFileDialog.getExistingDirectory(self, "Output Directory")
        if not out_dir:
            return
        mode, ok = QInputDialog.getItem(self, "Batch Mode", "Mode:", ["encrypt", "decrypt"], editable=False)
        if not ok:
            return
        self._run_job(
            lambda cb: [str(p) for p in self.service.batch(paths, out_dir, key, mode=mode, progress_cb=cb)],
            lambda results: (self.log(f"Batch {mode}: {len(results)} files → {out_dir}"),
                             self.status_label.setText("Batch complete")))

    # -- misc --------------------------------------------------------------------------------
    def _copy(self, edit: QPlainTextEdit):
        text = edit.toPlainText()
        if text:
            from PySide6.QtWidgets import QApplication
            QApplication.clipboard().setText(text)
            self.log("Copied to clipboard")

    def _save_output(self):
        content = self.output_edit.toPlainText()
        if not content.strip():
            QMessageBox.information(self, "Empty", "Output is empty.")
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export Output", "", "Text Files (*.txt)")
        if path:
            Path(path).write_text(content, encoding="utf-8")
            self.log(f"Exported output to {Path(path).name}")

    def _key_dialog(self):
        _KeyDialog(self).exec()
        self._refresh_key_panel()

    def _initial_security_check(self):
        findings = security.run_security_check()
        for f in findings:
            self.log(f"Security [{f.severity}] {f.message}")

    def _security_dialog(self):
        findings = security.run_security_check()
        text = "\n".join(f"• [{f.severity}] {f.message}" for f in findings)
        QMessageBox.information(self, "Security Check", text)

    def _about(self):
        QMessageBox.about(self, "About Ultra Cipher Pro", f"""
<b>Ultra Cipher Pro v{__version__}</b><br/>
AES-256-GCM encryption studio — GUI · TUI · CLI · REST API<br/><br/>
Author: Mohammad Taha Bakhshi<br/>
Email: iamnotmamad@chmail.ir<br/><br/>
Security is a right, not a privilege.
""")

    def closeEvent(self, event):
        self._save_recovery()
        self.settings["geometry"] = [self.x(), self.y(), self.width(), self.height()]
        try:
            self.settings_store.save(self.settings)
        except OSError:
            pass
        super().closeEvent(event)


__all__ = ["MainWindow"]
