"""Polished, guided desktop workspace for the SecureDoc coursework demo."""

import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from string import Template
from typing import Callable

from PySide6.QtCore import Qt, QThread, QTime, QTimer, QUrl, Signal
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QComboBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from securedoc.crypto.certificates import certificate_fingerprint
from securedoc.crypto.documents import MAX_DOCUMENT_BYTES
from securedoc.services.workflows import (
    initialize_ca,
    issue_identity,
    protect_file,
    read_certificate,
    recover_file,
    verify_file,
)


COLORS = {
    "Dark": {
        "bg": "#0B1020",
        "sidebar": "#080D18",
        "surface": "#111A2B",
        "card": "#162238",
        "hero": "#14284A",
        "border": "#26364F",
        "text": "#E8EEF8",
        "muted": "#98A7BD",
        "accent": "#4F8CFF",
        "hover": "#3978EA",
        "accent_soft": "#1B3153",
        "green": "#47C993",
        "green_soft": "#16352E",
        "danger": "#FF7180",
    },
    "Light": {
        "bg": "#F3F6FC",
        "sidebar": "#FFFFFF",
        "surface": "#FFFFFF",
        "card": "#F7F9FD",
        "hero": "#E8F0FF",
        "border": "#DCE4F0",
        "text": "#17243A",
        "muted": "#64748B",
        "accent": "#2767D8",
        "hover": "#1F56B6",
        "accent_soft": "#DFEAFE",
        "green": "#16835C",
        "green_soft": "#E1F4EC",
        "danger": "#C93446",
    },
}

STYLESHEET = """
QWidget {
    background-color: $bg;
    color: $text;
    font-family: "Inter", "Noto Sans", sans-serif;
    font-size: 14px;
}
QFrame#sidebar {
    background-color: $sidebar;
    border-right: 1px solid $border;
}
QLabel#brand {
    font-size: 20px;
    font-weight: 700;
}
QLabel#eyebrow {
    color: $muted;
    font-size: 10px;
    font-weight: 700;
}
QLabel#pageTitle {
    font-size: 24px;
    font-weight: 700;
}
QLabel#pageSubtitle, QLabel#muted, QLabel#hint {
    color: $muted;
}
QLabel#heroTitle {
    font-size: 25px;
    font-weight: 700;
}
QLabel#cardTitle {
    font-size: 16px;
    font-weight: 700;
}
QLabel#smallTitle {
    font-size: 13px;
    font-weight: 700;
}
QLabel#brandMark {
    background-color: $accent;
    color: white;
    border-radius: 12px;
    font-size: 16px;
    font-weight: 800;
}
QLabel#statusPill {
    background-color: $green_soft;
    color: $green;
    border-radius: 10px;
    padding: 6px 10px;
    font-size: 11px;
    font-weight: 700;
}
QFrame#hero {
    background: qlineargradient(x1:0, y1:0, x2:1, y2:1,
        stop:0 $hero, stop:1 $accent_soft);
    border: 1px solid $border;
    border-radius: 18px;
}
QFrame#card, QFrame#miniCard {
    background-color: $surface;
    border: 1px solid $border;
    border-radius: 14px;
}
QFrame#miniCard {
    background-color: $card;
}
QFrame#sidebarFooter, QFrame#workspacePanel, QFrame#bottomBar {
    background-color: $surface;
    border: 1px solid $border;
    border-radius: 12px;
}
QPushButton {
    background-color: $card;
    border: 1px solid $border;
    border-radius: 9px;
    padding: 10px 14px;
    text-align: left;
}
QPushButton:hover {
    border-color: $accent;
    background-color: $accent_soft;
}
QPushButton:disabled {
    color: $muted;
    background-color: $surface;
    border-color: $border;
}
QPushButton#primary {
    background-color: $accent;
    border: none;
    color: white;
    font-weight: 700;
    text-align: center;
}
QPushButton#primary:hover {
    background-color: $hover;
}
QPushButton#secondary {
    background-color: transparent;
}
QPushButton#navButton {
    background-color: transparent;
    border: none;
    color: $muted;
    padding: 11px 12px;
    text-align: left;
    font-weight: 600;
}
QPushButton#navButton:hover {
    background-color: $card;
    color: $text;
}
QPushButton#navButton:checked {
    background-color: $accent_soft;
    color: $accent;
}
QLineEdit, QComboBox, QListWidget {
    background-color: $bg;
    border: 1px solid $border;
    border-radius: 9px;
    padding: 9px 11px;
    selection-background-color: $accent;
}
QLineEdit:focus, QComboBox:focus, QListWidget:focus {
    border-color: $accent;
}
QProgressBar {
    background-color: $card;
    border: none;
    border-radius: 3px;
    height: 6px;
}
QProgressBar::chunk {
    background-color: $accent;
    border-radius: 3px;
}
QScrollArea {
    border: none;
    background: transparent;
}
QScrollArea QWidget {
    background: transparent;
}
"""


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
    pin: str
    sample: Path
    package: Path
    recovered: Path


@dataclass
class JobResult:
    title: str
    message: str
    demo: DemoFiles | None = None
    selected_package: str | None = None


class Task(QThread):
    progress = Signal(str)
    finished_result = Signal(bool, object)

    def __init__(
        self,
        operation: Callable[[Callable[[str], None]], object],
        parent=None,
    ):
        super().__init__(parent)
        self.operation = operation

    def run(self) -> None:
        try:
            self.finished_result.emit(True, self.operation(self.progress.emit))
        except Exception as exc:
            self.finished_result.emit(False, str(exc))


def app_icon(name: str, color: str, size: int = 20):
    """Use one of the fixed SVGs bundled with the application."""
    from securedoc.gui.desktop import icon

    return icon(name, color, size)


class DropFileEdit(QLineEdit):
    """A read-only path field that accepts local files dragged from a file manager."""

    def __init__(self, extensions: tuple[str, ...] = ()):
        super().__init__()
        self.extensions = tuple(item.lower() for item in extensions)
        self.setAcceptDrops(True)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event) -> None:
        for url in event.mimeData().urls():
            path = url.toLocalFile()
            if not path or not Path(path).is_file():
                continue
            if self.extensions and Path(path).suffix.lower() not in self.extensions:
                continue
            self.setText(path)
            event.acceptProposedAction()
            return
        event.ignore()


class EasyWindow(QWidget):
    """Dashboard, simple file actions, session history, and detailed tools."""

    PAGES = (
        ("Dashboard", "Your document workspace", "shield-check"),
        ("Protect a file", "Encrypt it and check its signature", "file-lock"),
        ("Open and verify", "Check a package or recover its document", "lock-keyhole"),
        ("Certificates", "View the local public certificates", "key-round"),
        ("Session activity", "See what you did in this session", "key-round"),
    )

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle("SecureDoc Nepal")
        self.resize(1180, 820)
        self.setMinimumSize(850, 650)
        self.demo: DemoFiles | None = None
        self.task: Task | None = None
        self.advanced_window = None
        self.nav_buttons: list[QPushButton] = []
        self.selected_document = ""
        self.selected_package = ""
        self.certificate_fingerprints: dict[str, str] = {}

        self._build()
        self.apply_theme("Dark")
        self._show_page(0)
        self._set_actions_enabled(False)
        self._update_workspace()

    def _build(self) -> None:
        shell = QHBoxLayout(self)
        shell.setContentsMargins(0, 0, 0, 0)
        shell.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(232)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(18, 22, 18, 18)
        side.setSpacing(9)

        brand_row = QHBoxLayout()
        mark = QLabel("SD")
        mark.setObjectName("brandMark")
        mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        mark.setFixedSize(42, 42)
        brand_row.addWidget(mark)
        brand_text = QVBoxLayout()
        brand = QLabel("SecureDoc")
        brand.setObjectName("brand")
        brand_text.addWidget(brand)
        country = QLabel("NEPAL · COURSEWORK")
        country.setObjectName("eyebrow")
        brand_text.addWidget(country)
        brand_row.addLayout(brand_text)
        brand_row.addStretch()
        side.addLayout(brand_row)
        side.addSpacing(22)

        for index, (label, _, image) in enumerate(self.PAGES):
            button = QPushButton(label)
            button.setObjectName("navButton")
            button.setCheckable(True)
            button.setMinimumHeight(44)
            button.setIcon(app_icon(image, COLORS["Dark"]["muted"], 19))
            button.clicked.connect(lambda _=False, page=index: self._show_page(page))
            side.addWidget(button)
            self.nav_buttons.append(button)

        side.addStretch()
        side_note = QFrame()
        side_note.setObjectName("sidebarFooter")
        note_layout = QVBoxLayout(side_note)
        note_layout.setContentsMargins(14, 13, 14, 13)
        note_title = QLabel("LOCAL DEMO")
        note_title.setObjectName("eyebrow")
        note_layout.addWidget(note_title)
        note_text = QLabel("Your files stay on this device.")
        note_text.setObjectName("muted")
        note_text.setWordWrap(True)
        note_layout.addWidget(note_text)
        side.addWidget(side_note)

        advanced = QPushButton("Open advanced tools")
        advanced.setObjectName("secondary")
        advanced.clicked.connect(self.open_advanced)
        side.addWidget(advanced)
        self.advanced_button = advanced
        shell.addWidget(sidebar)

        main = QWidget()
        main_layout = QVBoxLayout(main)
        main_layout.setContentsMargins(28, 23, 28, 18)
        main_layout.setSpacing(16)

        header = QHBoxLayout()
        header_text = QVBoxLayout()
        self.page_title = QLabel()
        self.page_title.setObjectName("pageTitle")
        header_text.addWidget(self.page_title)
        self.page_subtitle = QLabel()
        self.page_subtitle.setObjectName("pageSubtitle")
        header_text.addWidget(self.page_subtitle)
        header.addLayout(header_text, 1)

        self.demo_badge = QLabel("DEMO NOT SET UP")
        self.demo_badge.setObjectName("statusPill")
        header.addWidget(self.demo_badge, alignment=Qt.AlignmentFlag.AlignVCenter)

        self.theme = QComboBox()
        self.theme.addItems(["Dark", "Light"])
        self.theme.setAccessibleName("Color theme")
        self.theme.setFixedWidth(95)
        self.theme.currentTextChanged.connect(self.apply_theme)
        header.addWidget(self.theme)
        main_layout.addLayout(header)

        self.pages = QStackedWidget()
        for builder in (
            self._dashboard_page,
            self._protect_page,
            self._open_page,
            self._certificate_page,
            self._activity_page,
        ):
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            page = builder()
            scroll.setWidget(page)
            self.pages.addWidget(scroll)
        main_layout.addWidget(self.pages, 1)

        bottom = QFrame()
        bottom.setObjectName("bottomBar")
        bottom_layout = QHBoxLayout(bottom)
        bottom_layout.setContentsMargins(14, 7, 14, 7)
        self.status_line = QLabel("Ready when you are.")
        self.status_line.setObjectName("muted")
        bottom_layout.addWidget(self.status_line, 1)
        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("progress")
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setFixedWidth(150)
        self.progress_bar.hide()
        bottom_layout.addWidget(self.progress_bar)
        main_layout.addWidget(bottom)
        shell.addWidget(main, 1)

    def _new_card(self, title: str, hint: str = "") -> tuple[QFrame, QVBoxLayout]:
        frame = QFrame()
        frame.setObjectName("card")
        layout = QVBoxLayout(frame)
        layout.setContentsMargins(20, 18, 20, 20)
        layout.setSpacing(11)
        heading = QLabel(title)
        heading.setObjectName("cardTitle")
        layout.addWidget(heading)
        if hint:
            description = QLabel(hint)
            description.setObjectName("muted")
            description.setWordWrap(True)
            layout.addWidget(description)
        return frame, layout

    def _dashboard_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 12, 18)
        layout.setSpacing(16)

        hero = QFrame()
        hero.setObjectName("hero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(24, 23, 24, 23)
        hero_layout.setSpacing(20)

        hero_copy = QVBoxLayout()
        eyebrow = QLabel("PRIVATE DOCUMENTS · PROVABLE INTEGRITY")
        eyebrow.setObjectName("eyebrow")
        hero_copy.addWidget(eyebrow)
        hero_title = QLabel("Protect. Sign. Verify.")
        hero_title.setObjectName("heroTitle")
        hero_copy.addWidget(hero_title)
        hero_desc = QLabel(
            "Encrypt a file for one recipient, then check that its signature "
            "is valid and the file has not changed."
        )
        hero_desc.setObjectName("muted")
        hero_desc.setWordWrap(True)
        hero_copy.addWidget(hero_desc)

        password_label = QLabel("Demo password · at least 12 characters")
        password_label.setObjectName("smallTitle")
        hero_copy.addWidget(password_label)
        self.password_field = QLineEdit()
        self.password_field.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_field.setPlaceholderText("Enter a private practice password")
        self.password_field.setAccessibleName("Demo password")
        self.password_field.setClearButtonEnabled(True)
        hero_copy.addWidget(self.password_field)

        self.run_button = QPushButton("Run the complete sample")
        self.run_button.setObjectName("primary")
        self.run_button.setMinimumHeight(46)
        self.run_button.clicked.connect(self.run_demo)
        hero_copy.addWidget(self.run_button, alignment=Qt.AlignmentFlag.AlignLeft)
        hero_layout.addLayout(hero_copy, 1)

        hero_icon = QLabel()
        hero_icon.setFixedSize(78, 78)
        hero_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        hero_layout.addWidget(hero_icon, alignment=Qt.AlignmentFlag.AlignVCenter)
        self.hero_icon = hero_icon
        layout.addWidget(hero)

        feature_row = QHBoxLayout()
        feature_row.setSpacing(12)
        for title, detail, symbol in (
            ("Private", "Only the chosen recipient can open it.", "AES-256"),
            ("Tamper checked", "A signature helps detect changes.", "RSA-PSS"),
            ("Local first", "Desktop work stays on this device.", "ON DEVICE"),
        ):
            card = QFrame()
            card.setObjectName("miniCard")
            card_layout = QVBoxLayout(card)
            card_layout.setContentsMargins(15, 14, 15, 15)
            tag = QLabel(symbol)
            tag.setObjectName("eyebrow")
            card_layout.addWidget(tag)
            name = QLabel(title)
            name.setObjectName("smallTitle")
            card_layout.addWidget(name)
            text = QLabel(detail)
            text.setObjectName("muted")
            text.setWordWrap(True)
            card_layout.addWidget(text)
            feature_row.addWidget(card, 1)
        layout.addLayout(feature_row)

        workspace, workspace_layout = self._new_card(
            "Practice workspace",
            "The app creates a fresh folder for each sample run. "
            "It will not replace old files.",
        )
        self.workspace_path = QLabel("Run the sample to create your workspace.")
        self.workspace_path.setObjectName("muted")
        self.workspace_path.setWordWrap(True)
        self.workspace_path.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        workspace_layout.addWidget(self.workspace_path)
        self.workspace_summary = QLabel(
            "Run the sample to see its package, recovered copy, and fingerprint."
        )
        self.workspace_summary.setObjectName("muted")
        self.workspace_summary.setWordWrap(True)
        self.workspace_summary.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        workspace_layout.addWidget(self.workspace_summary)

        workspace_actions = QHBoxLayout()
        self.open_folder_button = QPushButton("Open folder")
        self.open_folder_button.setObjectName("secondary")
        self.open_folder_button.clicked.connect(self.open_workspace)
        workspace_actions.addWidget(self.open_folder_button)

        self.copy_pin_button = QPushButton("Copy demo fingerprint")
        self.copy_pin_button.setObjectName("secondary")
        self.copy_pin_button.clicked.connect(self.copy_fingerprint)
        workspace_actions.addWidget(self.copy_pin_button)
        workspace_actions.addStretch()
        workspace_layout.addLayout(workspace_actions)
        layout.addWidget(workspace)

        flow, flow_layout = self._new_card(
            "How the example works",
            "Alice signs and protects the file. Bob checks it and opens it "
            "with his key.",
        )
        steps = QHBoxLayout()
        steps.setSpacing(10)
        for number, title, desc in (
            ("01", "Create identities", "Make local practice certificates."),
            ("02", "Protect the file", "Sign it and encrypt it for Bob."),
            ("03", "Open and check", "Verify the signature, then decrypt."),
        ):
            item = QFrame()
            item.setObjectName("miniCard")
            item_layout = QVBoxLayout(item)
            item_layout.setContentsMargins(13, 12, 13, 13)
            label = QLabel(number)
            label.setObjectName("eyebrow")
            item_layout.addWidget(label)
            heading = QLabel(title)
            heading.setObjectName("smallTitle")
            item_layout.addWidget(heading)
            description = QLabel(desc)
            description.setObjectName("muted")
            description.setWordWrap(True)
            item_layout.addWidget(description)
            steps.addWidget(item, 1)
        flow_layout.addLayout(steps)
        layout.addWidget(flow)
        layout.addStretch()
        return page

    def _protect_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 12, 18)
        layout.setSpacing(16)

        card, card_layout = self._new_card(
            "Choose a document",
            "SecureDoc reads your original file and creates a separate "
            "encrypted .sdoc package.",
        )
        row = QHBoxLayout()
        self.document_path = DropFileEdit()
        self.document_path.setReadOnly(True)
        self.document_path.setPlaceholderText("Browse or drop a file here")
        self.document_path.setAccessibleName("Document to protect")
        self.document_path.textChanged.connect(self._document_changed)
        row.addWidget(self.document_path, 1)
        browse = QPushButton("Browse")
        browse.clicked.connect(self.pick_document)
        row.addWidget(browse)
        card_layout.addLayout(row)
        self.document_info = QLabel(
            "Drop a file here or browse. Maximum supported size: 16 MiB."
        )
        self.document_info.setObjectName("muted")
        self.document_info.setWordWrap(True)
        card_layout.addWidget(self.document_info)

        identity = QFrame()
        identity.setObjectName("miniCard")
        identity_layout = QHBoxLayout(identity)
        identity_layout.setContentsMargins(14, 10, 14, 10)
        identity_layout.addWidget(
            self._identity_label("ALICE SIGNS", "Your file gets a signature.")
        )
        identity_layout.addStretch()
        identity_layout.addWidget(
            self._identity_label("BOB RECEIVES", "Only Bob's key opens it.")
        )
        card_layout.addWidget(identity)

        self.protect_result = QLabel(
            "After protection, the app checks the package signature automatically."
        )
        self.protect_result.setObjectName("muted")
        self.protect_result.setWordWrap(True)
        card_layout.addWidget(self.protect_result)

        self.protect_action = QPushButton("Protect and verify")
        self.protect_action.setObjectName("primary")
        self.protect_action.setMinimumHeight(44)
        self.protect_action.clicked.connect(self.protect_own_file)
        card_layout.addWidget(self.protect_action)
        layout.addWidget(card)

        info, info_layout = self._new_card(
            "What you get",
            "A signed and encrypted package saved in your SecureDoc practice folder. "
            "The original document is left in its current location.",
        )
        layout.addWidget(info)
        layout.addStretch()
        return page

    def _open_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 12, 18)
        layout.setSpacing(16)

        card, card_layout = self._new_card(
            "Select a SecureDoc package",
            "Choose an .sdoc file created for Bob by this demo root.",
        )
        row = QHBoxLayout()
        self.package_path = DropFileEdit(extensions=(".sdoc",))
        self.package_path.setReadOnly(True)
        self.package_path.setPlaceholderText("Browse or drop a .sdoc package here")
        self.package_path.setAccessibleName("SecureDoc package")
        self.package_path.textChanged.connect(self._package_changed)
        row.addWidget(self.package_path, 1)
        browse = QPushButton("Browse")
        browse.clicked.connect(self.pick_package)
        row.addWidget(browse)
        card_layout.addLayout(row)

        expected_label = QLabel("Expected signer SHA-256 fingerprint (optional)")
        expected_label.setObjectName("smallTitle")
        card_layout.addWidget(expected_label)
        self.expected_signer = QLineEdit()
        self.expected_signer.setPlaceholderText(
            "Paste a trusted signer fingerprint to require an exact match"
        )
        self.expected_signer.setAccessibleName("Expected signer fingerprint")
        card_layout.addWidget(self.expected_signer)
        expected_hint = QLabel(
            "This extra check applies to signature-only verification."
        )
        expected_hint.setObjectName("muted")
        card_layout.addWidget(expected_hint)

        actions = QHBoxLayout()
        self.open_action = QPushButton("Verify and open")
        self.open_action.setObjectName("primary")
        self.open_action.setMinimumHeight(44)
        self.open_action.clicked.connect(self.open_own_file)
        actions.addWidget(self.open_action)
        self.verify_action = QPushButton("Check signature only")
        self.verify_action.setObjectName("secondary")
        self.verify_action.setMinimumHeight(44)
        self.verify_action.clicked.connect(self.verify_own_file)
        actions.addWidget(self.verify_action)
        card_layout.addLayout(actions)

        self.open_result = QLabel(
            "Opening checks the signature and decrypts the file. "
            "Signature-only checking does not decrypt it."
        )
        self.open_result.setObjectName("muted")
        self.open_result.setWordWrap(True)
        card_layout.addWidget(self.open_result)
        layout.addWidget(card)

        note, _ = self._new_card(
            "If a check fails",
            "The file stays unopened. A wrong password, wrong recipient key, "
            "untrusted certificate, revoked identity, or changed package is rejected.",
        )
        layout.addWidget(note)
        layout.addStretch()
        return page

    def _certificate_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 12, 18)
        layout.setSpacing(16)

        intro, _ = self._new_card(
            "Practice certificates",
            "These public certificates label the demo root, Alice, and Bob. "
            "They do not prove a real person's identity. "
            "Private keys are never shown here.",
        )
        layout.addWidget(intro)

        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.certificate_details: dict[str, QLabel] = {}
        self.certificate_copy_buttons: dict[str, QPushButton] = {}
        for role, title in (
            ("root", "Local root authority"),
            ("alice", "Alice · signer"),
            ("bob", "Bob · recipient"),
        ):
            card, card_layout = self._new_card(title)
            details = QLabel("Run the complete sample to create this certificate.")
            details.setObjectName("muted")
            details.setWordWrap(True)
            details.setTextInteractionFlags(
                Qt.TextInteractionFlag.TextSelectableByMouse
            )
            card_layout.addWidget(details)
            copy_button = QPushButton("Copy public fingerprint")
            copy_button.setObjectName("secondary")
            copy_button.setEnabled(False)
            copy_button.clicked.connect(
                lambda _=False, item=role: self.copy_certificate_fingerprint(item)
            )
            card_layout.addWidget(copy_button)
            self.certificate_details[role] = details
            self.certificate_copy_buttons[role] = copy_button
            cards.addWidget(card, 1)
        layout.addLayout(cards)
        layout.addStretch()
        return page

    def _activity_page(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(4, 4, 12, 18)
        layout.setSpacing(16)

        card, card_layout = self._new_card(
            "Recent actions",
            "This list stays in memory for this app session. It does not "
            "save document names or passwords.",
        )
        self.activity_list = QListWidget()
        self.activity_list.setMinimumHeight(320)
        card_layout.addWidget(self.activity_list)
        clear = QPushButton("Clear session history")
        clear.setObjectName("secondary")
        clear.clicked.connect(self.clear_activity)
        card_layout.addWidget(clear, alignment=Qt.AlignmentFlag.AlignRight)
        layout.addWidget(card)
        layout.addStretch()
        return page

    def _document_changed(self, path: str) -> None:
        self.selected_document = path
        if not path:
            self.document_info.setText(
                "Drop a file here or browse. Maximum supported size: 16 MiB."
            )
            return
        source = Path(path)
        try:
            size = source.stat().st_size
        except OSError:
            self.document_info.setText("The selected file cannot be read.")
            return
        readable = self._format_size(size)
        if size > MAX_DOCUMENT_BYTES:
            self.document_info.setText(
                f"{source.name} · {readable} · larger than the 16 MiB limit"
            )
            return
        self.document_info.setText(f"{source.name} · {readable} · ready to protect")

    def _package_changed(self, path: str) -> None:
        self.selected_package = path

    @staticmethod
    def _format_size(size: int) -> str:
        if size < 1024 * 1024:
            return f"{size / 1024:.1f} KiB"
        return f"{size / (1024 * 1024):.2f} MiB"

    @staticmethod
    def _identity_label(title: str, subtitle: str) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(0, 0, 0, 0)
        heading = QLabel(title)
        heading.setObjectName("eyebrow")
        layout.addWidget(heading)
        detail = QLabel(subtitle)
        detail.setObjectName("muted")
        layout.addWidget(detail)
        return widget

    def _show_page(self, index: int) -> None:
        self.pages.setCurrentIndex(index)
        title, subtitle, _ = self.PAGES[index]
        self.page_title.setText(title)
        self.page_subtitle.setText(subtitle)
        for number, button in enumerate(self.nav_buttons):
            button.setChecked(number == index)
        self.apply_theme(self.theme.currentText())

    def apply_theme(self, choice: str = "") -> None:
        if not choice:
            choice = self.theme.currentText() if hasattr(self, "theme") else "Dark"
        colors = COLORS.get(choice, COLORS["Dark"])
        self.setStyleSheet(Template(STYLESHEET).substitute(**colors))
        for index, button in enumerate(self.nav_buttons):
            color = colors["accent"] if button.isChecked() else colors["muted"]
            button.setIcon(app_icon(self.PAGES[index][2], color, 19))
        self.hero_icon.setPixmap(
            app_icon("shield-check", colors["accent"], 58).pixmap(58, 58)
        )

    def _set_actions_enabled(self, enabled: bool) -> None:
        for widget in (
            self.protect_action,
            self.open_action,
            self.verify_action,
            self.open_folder_button,
            self.copy_pin_button,
        ):
            widget.setEnabled(enabled)
        for role, button in self.certificate_copy_buttons.items():
            button.setEnabled(enabled and role in self.certificate_fingerprints)

    def _update_workspace(self) -> None:
        ready = self.demo is not None
        self.demo_badge.setText("DEMO READY" if ready else "DEMO NOT SET UP")
        if ready:
            self.workspace_path.setText(str(self.demo.folder))
            self.workspace_summary.setText(
                f"Encrypted package: {self.demo.package.name}\n"
                f"Opened copy: {self.demo.recovered.name}\n"
                f"Demo root fingerprint: {self.demo.pin}\n"
                "This local demo trusts the root it just created."
            )
        else:
            self.workspace_path.setText("Run the sample to create your workspace.")
            self.workspace_summary.setText(
                "Run the sample to see its package, recovered copy, and fingerprint."
            )
        self._update_certificates()
        self._set_actions_enabled(ready and self.task is None)

    def _update_certificates(self) -> None:
        self.certificate_fingerprints.clear()
        if self.demo is None:
            for details in self.certificate_details.values():
                details.setText("Run the complete sample to create this certificate.")
            return

        certificates = {
            "root": self.demo.root_cert,
            "alice": self.demo.alice_cert,
            "bob": self.demo.bob_cert,
        }
        for role, path in certificates.items():
            try:
                certificate = read_certificate(path)
                fingerprint = certificate_fingerprint(certificate)
                self.certificate_fingerprints[role] = fingerprint
                expiry = certificate.not_valid_after_utc.strftime("%Y-%m-%d %H:%M UTC")
                self.certificate_details[role].setText(
                    f"Subject: {certificate.subject.rfc4514_string()}\n"
                    f"Valid until: {expiry}\n"
                    f"SHA-256 fingerprint:\n{fingerprint}\n"
                    "Public certificate only. Private key hidden."
                )
            except Exception:
                self.certificate_details[role].setText(
                    "Could not read this public certificate."
                )

    def copy_certificate_fingerprint(self, role: str) -> None:
        fingerprint = self.certificate_fingerprints.get(role)
        if not fingerprint:
            return
        QApplication.clipboard().setText(fingerprint)
        self._set_status(f"{role.title()} fingerprint copied. It is public.")

    def _set_status(self, message: str, *, error: bool = False) -> None:
        self.status_line.setText(message)
        colors = COLORS.get(self.theme.currentText(), COLORS["Dark"])
        status_color = colors["danger"] if error else colors["muted"]
        self.status_line.setStyleSheet(f"color: {status_color};")

    def _record(self, message: str) -> None:
        time_text = QTime.currentTime().toString("HH:mm:ss")
        self.activity_list.insertItem(0, f"{time_text}  ·  {message}")

    def _start(
        self,
        message: str,
        operation: Callable[[Callable[[str], None]], object],
    ) -> None:
        if self.task is not None:
            return
        self._set_status(message)
        self.progress_bar.show()
        self._set_actions_enabled(False)
        self.run_button.setEnabled(False)
        self.advanced_button.setEnabled(False)

        task = Task(operation, self)
        self.task = task
        task.progress.connect(self._set_status)
        task.finished_result.connect(self._finish)
        task.finished.connect(self._task_finished)
        task.finished.connect(task.deleteLater)
        task.start()

    def _finish(self, success: bool, value: object) -> None:
        if success and isinstance(value, JobResult):
            if value.demo is not None:
                self.demo = value.demo
                self.selected_package = str(value.demo.package)
                self.package_path.setText(self.selected_package)
                self._update_workspace()
                self._record("Complete example created and checked")
            else:
                self._record(value.title)
            if value.selected_package is not None:
                self.selected_package = value.selected_package
                self.package_path.setText(self.selected_package)
                if self.demo is not None:
                    self.demo.package = Path(value.selected_package)
            self._set_status(value.title)
            if hasattr(self, "protect_result") and value.title == "Document protected":
                self.protect_result.setText(value.message)
            if hasattr(self, "open_result") and value.title in (
                "Document opened",
                "Signature checked",
            ):
                self.open_result.setText(value.message)
        else:
            message = str(value)
            self._set_status(f"Stopped: {message}", error=True)
            self._record("An action was rejected")
            QMessageBox.warning(self, "SecureDoc stopped", message)

    def _task_finished(self) -> None:
        self.task = None
        self.progress_bar.hide()
        self.run_button.setEnabled(True)
        self.advanced_button.setEnabled(True)
        self._update_workspace()

    def run_demo(self) -> None:
        password = self.password_field.text()
        self.password_field.clear()
        if len(password) < 12:
            QMessageBox.warning(
                self,
                "Password too short",
                "Use a demo password with at least 12 characters.",
            )
            return

        self._start(
            "Starting the local example…",
            lambda report: self._make_demo(password, report),
        )

    @staticmethod
    def _make_demo(password: str, report: Callable[[str], None]) -> JobResult:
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
            pin="",
            sample=folder / "sample.txt",
            package=folder / "sample.sdoc",
            recovered=folder / "sample-opened.txt",
        )
        try:
            report("Creating the local root certificate…")
            files.pin = initialize_ca(
                files.root_key,
                files.root_cert,
                password,
                files.crl,
            )
            for name, key, cert in (
                ("Alice", files.alice_key, files.alice_cert),
                ("Bob", files.bob_key, files.bob_cert),
            ):
                report(f"Creating {name}'s practice identity…")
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
            report("Signing and encrypting the sample for Bob…")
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
            report("Checking the signature and opening Bob's copy…")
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

        message = (
            "The complete sample succeeded. Alice signed the file, the signature "
            "was checked, and Bob opened it.\n"
            f"Workspace: {folder}\n"
            f"Protected package: {files.package.name}\n"
            f"Opened copy: {files.recovered.name}\n"
            f"Demo root fingerprint: {files.pin}\n"
            "This practice run trusts the root it just created. Real use needs "
            "independent fingerprint confirmation."
        )
        return JobResult("Demo completed", message, files)

    def pick_document(self) -> None:
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a document",
            str(Path.home()),
            "All files (*)",
        )
        if selected:
            self.document_path.setText(selected)
            self._set_status("Document selected. Choose Protect and verify when ready.")

    def protect_own_file(self) -> None:
        if self.demo is None:
            return
        if not self.selected_document:
            self.pick_document()
        if not self.selected_document:
            return
        password = self._ask_password("Protect a document")
        if password is None:
            return

        demo = self.demo
        source = Path(self.selected_document)
        try:
            if source.stat().st_size > MAX_DOCUMENT_BYTES:
                QMessageBox.warning(
                    self,
                    "File is too large",
                    "SecureDoc supports documents up to 16 MiB.",
                )
                return
        except OSError as exc:
            QMessageBox.warning(self, "Cannot read file", str(exc))
            return
        output = self._new_path(demo.folder, source.stem, ".sdoc")

        def operation(report: Callable[[str], None]) -> JobResult:
            report("Signing and encrypting the selected document…")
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
            report("Checking the new package signature…")
            verify_file(
                output,
                demo.root_cert,
                demo.pin,
                crl_path=demo.crl,
            )
            return JobResult(
                "Document protected",
                f"Protected and signature checked.\nPackage saved: {output}",
                selected_package=str(output),
            )

        self._start("Preparing to protect your file…", operation)

    def pick_package(self) -> None:
        start = str(self.demo.folder) if self.demo is not None else str(Path.home())
        selected, _ = QFileDialog.getOpenFileName(
            self,
            "Choose a SecureDoc package",
            start,
            "SecureDoc package (*.sdoc)",
        )
        if selected:
            self.package_path.setText(selected)
            self._set_status("Package selected. Choose an action.")

    def open_own_file(self) -> None:
        if self.demo is None:
            return
        if not self.selected_package:
            self.pick_package()
        if not self.selected_package:
            return
        password = self._ask_password("Open a protected file")
        if password is None:
            return

        demo = self.demo
        source = Path(self.selected_package)
        output = self._new_path(demo.folder, f"{source.stem}-opened", ".txt")

        def operation(report: Callable[[str], None]) -> JobResult:
            report("Checking the signature and decrypting the file…")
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
            return JobResult(
                "Document opened",
                f"Verified and opened successfully.\nRecovered copy: {output}\n"
                f"Original filename: {original_name}",
            )

        self._start("Preparing to open the package…", operation)

    def verify_own_file(self) -> None:
        if self.demo is None:
            return
        if not self.selected_package:
            self.pick_package()
        if not self.selected_package:
            return

        demo = self.demo
        package = Path(self.selected_package)
        expected_signer = self.expected_signer.text().strip() or None

        def operation(report: Callable[[str], None]) -> JobResult:
            report("Checking signature and certificate trust…")
            result = verify_file(
                package,
                demo.root_cert,
                demo.pin,
                crl_path=demo.crl,
                expected_signer=expected_signer,
            )
            pin_status = (
                "Expected signer fingerprint matched."
                if expected_signer
                else "No exact signer fingerprint was required."
            )
            return JobResult(
                "Signature checked",
                "Signature, certificate trust, and current revocation list passed. "
                "The encrypted file was not decrypted.\n"
                f"Filename: {result.filename}\n"
                f"Signer: {result.signer_subject}\n"
                f"Signer SHA-256: {result.signer_fingerprint}\n"
                f"Recipient SHA-256: {result.recipient_fingerprint}\n"
                f"{pin_status}",
            )

        self._start("Preparing to check the signature…", operation)

    def _ask_password(self, title: str) -> str | None:
        password, accepted = QInputDialog.getText(
            self,
            title,
            "Enter the same demo password:",
            QLineEdit.EchoMode.Password,
        )
        if not accepted:
            return None
        if len(password) < 12:
            QMessageBox.warning(
                self,
                "Password too short",
                "Use the same demo password with at least 12 characters.",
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

    def open_workspace(self) -> None:
        if self.demo is None:
            return
        if not QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.demo.folder))):
            self._set_status(
                "Could not open the folder in your file manager.", error=True
            )

    def copy_fingerprint(self) -> None:
        if self.demo is None:
            return
        QApplication.clipboard().setText(self.demo.pin)
        self._set_status("Demo fingerprint copied. It is public, not a password.")

    def clear_activity(self) -> None:
        self.activity_list.clear()
        self._set_status("Session history cleared.")

    def open_advanced(self) -> None:
        from securedoc.gui.desktop import Desktop

        if self.advanced_window is None:
            self.advanced_window = Desktop()
        self.advanced_window.show()
        self.advanced_window.raise_()
        self.advanced_window.activateWindow()

    def closeEvent(self, event) -> None:
        if self.task is not None:
            QMessageBox.information(
                self,
                "Please wait",
                "Wait for the current file operation to finish before closing.",
            )
            event.ignore()
            return
        event.accept()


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
