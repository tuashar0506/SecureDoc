"""A short, guided desktop workflow for the coursework demo."""

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from PySide6.QtCore import QThread, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QApplication,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from securedoc.services.workflows import (
    initialize_ca,
    issue_identity,
    protect_file,
    recover_file,
    verify_file,
)


@dataclass
class DemoFiles:
    folder: Path
    root_key: Path
    root_cert: Path
    crl: Path
    alice_key: Path
    alice_cert: Path
    bob_key: Path
    bob_cert: Path
    sample: Path
    pin: str
    package: Path
    recovered: Path


class Task(QThread):
    finished_result = Signal(bool, object)

    def __init__(self, operation: Callable[[], object], parent=None):
        super().__init__(parent)
        self.operation = operation

    def run(self) -> None:
        try:
            self.finished_result.emit(True, self.operation())
        except Exception as exc:
            self.finished_result.emit(False, str(exc))


class EasyWindow(QWidget):
    """One-button sample, then three plain-language file actions."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SecureDoc Nepal · Easy mode")
        self.resize(700, 650)
        self.setMinimumSize(560, 520)
        self.demo: DemoFiles | None = None
        self.task: Task | None = None
        self.advanced_window = None

        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)

        title = QLabel("SecureDoc Nepal")
        title.setStyleSheet("font-size: 25px; font-weight: 700;")
        layout.addWidget(title)

        intro = QLabel(
            "Start with one complete example. SecureDoc will create practice "
            "keys, protect a sample file, check its signature, and open it."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        setup_box = QGroupBox("1. Run the complete example")
        setup_layout = QVBoxLayout(setup_box)
        setup_hint = QLabel(
            "Choose a demo password with at least 12 characters. For this "
            "practice run, the same password protects the CA, Alice, and Bob keys."
        )
        setup_hint.setWordWrap(True)
        setup_layout.addWidget(setup_hint)

        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("Demo password · 12+ characters")
        self.password.setAccessibleName("Demo password")
        setup_layout.addWidget(self.password)

        self.run_button = QPushButton("Set up and run example")
        self.run_button.setMinimumHeight(42)
        self.run_button.clicked.connect(self.run_demo)
        setup_layout.addWidget(self.run_button)
        layout.addWidget(setup_box)

        files_box = QGroupBox("2. Try your own file")
        files_layout = QVBoxLayout(files_box)
        files_hint = QLabel(
            "The example uses Alice as the signer and Bob as the recipient. "
            "Only Bob's key can open a package addressed to Bob."
        )
        files_hint.setWordWrap(True)
        files_layout.addWidget(files_hint)

        self.protect_button = QPushButton("Choose a document · protect and check it")
        self.protect_button.clicked.connect(self.protect_own_file)
        files_layout.addWidget(self.protect_button)

        self.open_button = QPushButton("Open a protected .sdoc file")
        self.open_button.clicked.connect(self.open_own_file)
        files_layout.addWidget(self.open_button)

        self.verify_button = QPushButton("Check a signature only")
        self.verify_button.clicked.connect(self.verify_own_file)
        files_layout.addWidget(self.verify_button)
        layout.addWidget(files_box)

        self.status = QLabel(
            "Ready. The demo creates a new folder in your home directory "
            "and never replaces existing files."
        )
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.status.setMinimumHeight(112)
        self.status.setStyleSheet("padding: 10px; border: 1px solid palette(mid);")
        layout.addWidget(self.status, 1)

        footer = QHBoxLayout()
        note = QLabel("Educational demo only · not audited for real secrets")
        note.setWordWrap(True)
        footer.addWidget(note, 1)
        self.advanced_button = QPushButton("Advanced tools")
        self.advanced_button.clicked.connect(self.open_advanced)
        footer.addWidget(self.advanced_button)
        layout.addLayout(footer)

        self._set_demo_actions(False)

    def _set_demo_actions(self, enabled: bool) -> None:
        for button in (self.protect_button, self.open_button, self.verify_button):
            button.setEnabled(enabled)

    def _set_busy(self, busy: bool) -> None:
        self.run_button.setEnabled(not busy)
        self.advanced_button.setEnabled(not busy)
        self._set_demo_actions(not busy and self.demo is not None)

    def _start(self, message: str, operation: Callable[[], object]) -> None:
        if self.task is not None:
            return
        self.status.setText(message)
        self._set_busy(True)
        task = Task(operation, self)
        self.task = task
        task.finished_result.connect(self._finish)
        task.finished.connect(self._task_finished)
        task.finished.connect(task.deleteLater)
        task.start()

    def _finish(self, success: bool, value: object) -> None:
        if success and isinstance(value, DemoFiles):
            self.demo = value
            folder = value.folder
            self.status.setText(
                "Example complete. The signature check passed and Bob opened "
                "the file.\n"
                f"Files: {folder}\n"
                f"Encrypted package: {value.package.name}\n"
                f"Recovered copy: {value.recovered.name}\n"
                f"Demo root fingerprint: {value.pin}\n"
                "This local example trusts the root it just created. Real use "
                "requires checking a fingerprint through a separate trusted channel."
            )
        elif success:
            self.status.setText(str(value))
        else:
            self.status.setText(f"Could not complete: {value}")

    def _task_finished(self) -> None:
        self.task = None
        self._set_busy(False)

    def run_demo(self) -> None:
        password = self.password.text()
        self.password.clear()
        if len(password) < 12:
            QMessageBox.warning(
                self,
                "Password too short",
                "Enter a demo password with at least 12 characters.",
            )
            return

        self.demo = None
        self._set_demo_actions(False)
        self._start(
            "Creating demo keys and running the example. This can take a minute…",
            lambda: self._make_demo(password),
        )

    @staticmethod
    def _make_demo(password: str) -> DemoFiles:
        folder = Path(tempfile.mkdtemp(prefix="SecureDoc-Demo-", dir=Path.home()))
        files = DemoFiles(
            folder=folder,
            root_key=folder / "root.key",
            root_cert=folder / "root.pem",
            crl=folder / "root.crl",
            alice_key=folder / "alice.key",
            alice_cert=folder / "alice.pem",
            bob_key=folder / "bob.key",
            bob_cert=folder / "bob.pem",
            sample=folder / "sample.txt",
            pin="",
            package=folder / "sample.sdoc",
            recovered=folder / "sample-opened.txt",
        )
        try:
            files.pin = initialize_ca(
                files.root_key, files.root_cert, password, files.crl
            )
            for name, key, cert in (
                ("Alice", files.alice_key, files.alice_cert),
                ("Bob", files.bob_key, files.bob_cert),
            ):
                issue_identity(
                    files.root_key,
                    files.root_cert,
                    files.pin,
                    password,
                    key,
                    cert,
                    password,
                    name=name,
                    organization="SecureDoc Coursework Demo",
                )

            files.sample.write_text(
                "This is a sample document for the SecureDoc coursework demo.\n",
                encoding="utf-8",
            )
            protect_file(
                files.sample,
                files.package,
                files.alice_key,
                files.alice_cert,
                files.bob_cert,
                files.root_cert,
                files.pin,
                password,
                crl_path=files.crl,
            )
            verify_file(
                files.package,
                files.root_cert,
                files.pin,
                crl_path=files.crl,
            )
            recover_file(
                files.package,
                files.recovered,
                files.bob_key,
                files.bob_cert,
                files.root_cert,
                files.pin,
                password,
                crl_path=files.crl,
            )
        except Exception:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        return files

    def _ask_password(self, title: str) -> str | None:
        password, accepted = QInputDialog.getText(
            self,
            title,
            "Enter the demo key password:",
            QLineEdit.EchoMode.Password,
        )
        if not accepted:
            return None
        if len(password) < 12:
            QMessageBox.warning(
                self,
                "Password too short",
                "The demo password must have at least 12 characters.",
            )
            return None
        return password

    @staticmethod
    def _new_path(folder: Path, stem: str, suffix: str) -> Path:
        candidate = folder / f"{stem}{suffix}"
        number = 2
        while candidate.exists():
            candidate = folder / f"{stem}-{number}{suffix}"
            number += 1
        return candidate

    def protect_own_file(self) -> None:
        if self.demo is None:
            return
        selected, _ = QFileDialog.getOpenFileName(
            self, "Choose a document", str(Path.home()), "All files (*)"
        )
        if not selected:
            return
        password = self._ask_password("Protect a document")
        if password is None:
            return

        demo = self.demo
        source = Path(selected)
        output = self._new_path(demo.folder, source.stem, ".sdoc")

        def operation() -> str:
            protect_file(
                source,
                output,
                demo.alice_key,
                demo.alice_cert,
                demo.bob_cert,
                demo.root_cert,
                demo.pin,
                password,
                crl_path=demo.crl,
            )
            verify_file(
                output,
                demo.root_cert,
                demo.pin,
                crl_path=demo.crl,
            )
            demo.package = output
            return (
                f"Protected and checked successfully.\nPackage: {output}\n"
                "Alice signed it; Bob is the recipient."
            )

        self._start("Protecting the file and checking its signature…", operation)

    def open_own_file(self) -> None:
        if self.demo is None:
            return
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a protected package",
            str(self.demo.folder),
            "SecureDoc package (*.sdoc)",
        )
        if not selected:
            return
        password = self._ask_password("Open a protected file")
        if password is None:
            return

        demo = self.demo
        source = Path(selected)
        output = self._new_path(demo.folder, f"{source.stem}-opened", ".txt")

        def operation() -> str:
            original_name = recover_file(
                source,
                output,
                demo.bob_key,
                demo.bob_cert,
                demo.root_cert,
                demo.pin,
                password,
                crl_path=demo.crl,
            )
            return (
                f"Verified and opened successfully.\nSaved copy: {output}\n"
                f"Original name: {original_name}"
            )

        self._start("Checking the package and opening it…", operation)

    def verify_own_file(self) -> None:
        if self.demo is None:
            return
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a package to check",
            str(self.demo.folder),
            "SecureDoc package (*.sdoc)",
        )
        if not selected:
            return

        demo = self.demo
        package = Path(selected)

        def operation() -> str:
            result = verify_file(
                package,
                demo.root_cert,
                demo.pin,
                crl_path=demo.crl,
            )
            return (
                "Signature and certificate checks passed. The file was not opened.\n"
                f"Signer: {result.signer_subject}\n"
                f"Package: {package}"
            )

        self._start("Checking the signature without opening the file…", operation)

    def open_advanced(self) -> None:
        from securedoc.gui.desktop import Desktop

        if self.advanced_window is None:
            self.advanced_window = Desktop()
        self.advanced_window.show()
        self.advanced_window.raise_()
        self.advanced_window.activateWindow()


def launch(*, smoke: bool = False) -> None:
    from securedoc.gui.desktop import prefer_wayland

    if QApplication.instance() is None:
        prefer_wayland()
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("SecureDoc Nepal")
    window = EasyWindow()
    window.show()
    if smoke:
        QTimer.singleShot(500, app.quit)
    app.exec()
