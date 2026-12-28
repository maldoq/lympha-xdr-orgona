"""Thème clair / sombre : jetons de couleur, feuille de style Qt, icônes Segoe Fluent."""
from __future__ import annotations

import ctypes
from pathlib import Path
from string import Template

from PySide6.QtCore import QRect, QSettings, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtWidgets import QApplication, QWidget

ASSETS = Path(__file__).resolve().parent / "assets"

LIGHT = dict(
    bg="#E8ECF2", surface="#EFF2F7", surface_alt="#E0E5ED", surface_alt2="#E9EDF3", sidebar="#E8ECF2",
    border="#D9DFE8", border_strong="#B4BDCB", hover="#DEE4ED", pressed="#D3DAE5",
    text="#1F2530", muted="#566070", disabled="#8E97A5", scroll="#BEC6D3",
    accent="#245FD6", accent_btn="#2F6FEB", accent_hover="#255BD0", accent_soft="#D9E5FB", accent_disabled="#A3BCEE",
    accent_text="#FFFFFF", danger="#B42D0A", danger_bg="#FAE0DC", danger_btn="#D92D20", danger_btn_hover="#B42318",
    warn="#8A5200", warn_bg="#FAE8C3", success="#0B6B43", success_bg="#CFEEDD",
    selection="#CFDFFB", toast_bg="#1F2937", toast_text="#F9FAFB", icon="#566070",
    edge="#F7F9FC", btn_edge="#CDD5E1", btn_top="#F6F8FB", btn_bottom="#E6EAF1",  # relief : arête et dégradé
    shade="#70788CA8", light="#E6FFFFFF", well="#DDE3EC",                         # ombre, reflet, fond d'un creux
)
DARK = dict(
    bg="#1D2026", surface="#23272E", surface_alt="#2B3038", surface_alt2="#262A32", sidebar="#1D2026",
    border="#30353E", border_strong="#4C535F", hover="#2C313A", pressed="#1A1D22",
    text="#ECEEF2", muted="#A3A9B5", disabled="#6B727E", scroll="#474E5A",
    accent="#7AA5FF", accent_btn="#3D72DD", accent_hover="#4F83EC", accent_soft="#263352", accent_disabled="#33476B",
    accent_text="#FFFFFF", danger="#F97066", danger_bg="#3B2224", danger_btn="#D92D20", danger_btn_hover="#B42318",
    warn="#F5B04A", warn_bg="#3A301D", success="#4CCB8F", success_bg="#1E382E",
    selection="#2B3C60", toast_bg="#E7E9EC", toast_text="#141619", icon="#A9B0BC",
    edge="#2C313A", btn_edge="#3B424D", btn_top="#2E333C", btn_bottom="#252931",
    shade="#6E000000", light="#0CFFFFFF", well="#181B20",
)

_state: dict = {"mode": "light", "tokens": LIGHT}

QSS = Template("""
QMainWindow, QWidget#root, QWidget#content, QStackedWidget#pages, QDialog { background: $bg; }
QWidget { color: $text; }
QToolTip { background: $surface; color: $text; border: 1px solid $border; padding: 6px 8px; border-radius: 6px; }

/* ---- Barre latérale ---- */
QFrame#sidebar { background: $sidebar; border: none; }
QLabel#appName { font-size: 15pt; font-weight: 700; }
QFrame#prompt { background: $surface; border: 1px solid $border_strong; border-radius: 12px; }
QLabel#appTag { color: $muted; font-size: 9pt; }
QLabel#projectCode { color: $muted; border: 1px solid $border; border-radius: 6px; padding: 1px 6px;
                     font-size: 8pt; font-weight: 600; }
QPushButton#nav { text-align: left; padding: 9px 12px; border: 1px solid transparent; border-radius: 10px;
                  background: transparent; color: $muted; font-weight: 500; }
QPushButton#nav:hover { background: $hover; color: $text; }
QPushButton#nav:checked { background: transparent; color: $accent; font-weight: 600; }
QPushButton#nav:focus { border-color: $accent; }

QPushButton#linkRow { border: none; border-radius: 8px; background: transparent; text-align: left; padding: 0; }
QPushButton#linkRow:hover, QPushButton#linkRow:focus { background: $hover; }

/* ---- Textes ---- */
QLabel[role="title"] { font-size: 19pt; font-weight: 700; }
QLabel[role="subtitle"], QLabel[role="muted"] { color: $muted; }
QLabel[role="caption"] { color: $muted; font-size: 9pt; font-weight: 600; }
QLabel[role="stat"] { font-size: 19pt; font-weight: 700; }
QLabel[role="stat"][tone="danger"] { color: $danger; }
QLabel[role="stat"][tone="warn"] { color: $warn; }
QLabel[role="stat"][tone="success"] { color: $success; }
QLabel[role="section"] { font-size: 11pt; font-weight: 600; }
QLabel[role="section"][tone="success"] { color: $success; }
QLabel[role="section"][tone="danger"] { color: $danger; }
QLabel[role="section"][tone="warn"] { color: $warn; }
QLabel[role="rowTitle"] { font-weight: 600; }
QLabel[role="rowValue"] { font-weight: 600; }
QLabel[role="small"] { color: $muted; font-size: 9pt; }
QLabel[role="small"][tone="warn"] { color: $warn; }
QLabel[role="small"][tone="danger"] { color: $danger; }
QLabel[role="small"][tone="success"] { color: $success; }
QLabel[role="kind"] { color: $muted; font-size: 9pt; font-weight: 600; }
QLabel[role="kind"][tone="accent"] { color: $accent; }
QLabel[role="kind"][tone="success"] { color: $success; }
QLabel[role="badge"] { border-radius: 9px; padding: 2px 9px; font-size: 8.5pt; font-weight: 600;
                       background: $surface_alt; color: $muted; }
QLabel[role="badge"][tone="danger"] { background: $danger_bg; color: $danger; }
QLabel[role="badge"][tone="warn"] { background: $warn_bg; color: $warn; }
QLabel[role="badge"][tone="success"] { background: $success_bg; color: $success; }
QLabel[role="badge"][tone="accent"] { background: $accent_soft; color: $accent; }

/* ---- Boutons ---- */
QPushButton { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $btn_top, stop:1 $btn_bottom);
              border: 1px solid $btn_edge; border-radius: 10px; padding: 7px 16px; color: $text; }
QPushButton:focus { border-color: $accent; }
QPushButton:hover { background: $hover; }
QPushButton:pressed { background: $pressed; }
QPushButton:disabled { color: $disabled; background: $surface_alt; border-color: $border; }
QPushButton[variant="primary"] { background: $accent_btn; border: 1px solid $accent_btn; color: $accent_text; font-weight: 600; }
QPushButton[variant="primary"]:hover { background: $accent_hover; border-color: $accent_hover; }
QPushButton[variant="primary"]:disabled { background: $accent_disabled; border-color: $accent_disabled; color: $accent_text; }
QPushButton[variant="danger"] { background: $danger_btn; border: 1px solid $danger_btn; color: #FFFFFF; font-weight: 600; }
QPushButton[variant="danger"]:hover { background: $danger_btn_hover; border-color: $danger_btn_hover; }
QPushButton[variant="danger"]:disabled { background: $surface_alt; border-color: $border; color: $disabled; }
QPushButton[variant="ghost"] { background: transparent; border: 1px solid transparent; color: $muted; padding: 6px 9px; }
QPushButton[variant="ghost"]:focus { border-color: $accent; }
QPushButton[variant="ghost"]:hover { background: $hover; color: $text; }
QPushButton[variant="ghost"]:disabled { background: transparent; color: $disabled; }
QPushButton[variant="chip"] { border-radius: 14px; padding: 4px 16px; min-height: 20px; }
QPushButton[variant="chip"]:checked { background: $accent_soft; border-color: $accent; color: $accent; }
QFrame#segmented { background: transparent; border: none; }
QPushButton[variant="segment"] { border: none; background: transparent; border-radius: 7px; padding: 5px 14px; color: $muted; }
QPushButton[variant="segment"]:hover { color: $text; }
QPushButton[variant="segment"]:checked { background: $btn_top; color: $text; font-weight: 600; }

/* ---- Cartes ---- */
QFrame#separator { background: $border; border: none; }
QFrame#card { background: $surface; border: 1px solid $edge; border-radius: 16px; }
QFrame#card[clickable="true"]:hover { border-color: $border_strong; }
QFrame#card[clickable="true"]:focus { border-color: $accent; }
QFrame#row { background: $surface; border: 1px solid $edge; border-radius: 14px; }
QFrame#row:hover { border-color: $border_strong; }
QFrame#row[checked="true"] { border-color: $accent; }
QFrame#banner { background: $accent_soft; border: none; border-radius: 14px; }
QFrame#alert { background: $danger_bg; border: 1px solid $danger; border-radius: 14px; }
QFrame#alert[tone="warn"] { background: $warn_bg; border-color: $warn; }
QFrame#alert QLabel { color: $danger; font-weight: 600; background: transparent; }
QFrame#alert QLabel[tone="warn"] { color: $warn; }
QFrame#statusStrip { background: $bg; border: none; }
QFrame#toast { background: $toast_bg; border-radius: 10px; }
QFrame#toast QLabel { color: $toast_text; }

/* ---- Champs ---- */
QLineEdit { background: $well; border: 1px solid $border; border-radius: 8px; padding: 6px 10px;
            selection-background-color: $accent; selection-color: $accent_text; }
QLineEdit:focus { border-color: $accent; }
QPlainTextEdit#patterns { background: $surface; border: 1px solid $border; border-radius: 8px; padding: 6px; }
QPlainTextEdit#patterns:focus { border-color: $accent; }
QListWidget#timeline { background: transparent; border: none; outline: 0; }
QListWidget#folders { background: $surface; border: 1px solid $border; border-radius: 8px; padding: 4px; outline: 0; }
QListWidget#folders::item { padding: 6px 8px; border-radius: 6px; }
QListWidget#folders::item:hover { background: $hover; }
QListWidget#folders::item:selected { background: $selection; color: $text; }
QSpinBox, QComboBox { background: $well; border: 1px solid $border; border-radius: 7px; padding: 3px 8px;
                      min-height: 20px; selection-background-color: $accent; selection-color: $accent_text; }
QSpinBox:focus, QComboBox:focus, QComboBox:on { border-color: $accent; }
QSpinBox[tone="warn"] { border-color: $warn; color: $warn; }
QSpinBox { padding-right: 20px; }
QSpinBox::up-button, QSpinBox::down-button { subcontrol-origin: border; width: 18px; border: none; background: transparent; }
QSpinBox::up-button { subcontrol-position: top right; }
QSpinBox::down-button { subcontrol-position: bottom right; }
QSpinBox::up-button:hover, QSpinBox::down-button:hover { background: $hover; border-radius: 4px; }
QSpinBox::up-arrow { image: url($chev_up); width: 10px; height: 10px; }
QSpinBox::down-arrow { image: url($chev_down); width: 10px; height: 10px; }
QComboBox::drop-down { border: none; width: 22px; }
QComboBox::down-arrow { image: url($chev_down); width: 10px; height: 10px; }
QComboBox QAbstractItemView { background: $surface; border: 1px solid $border; padding: 4px; outline: 0;
                              selection-background-color: $selection; selection-color: $text; }

/* ---- Bouton flottant « Nettoyage éclair » ---- */
QPushButton#fab { border: none; border-radius: 28px; color: #FFFFFF; font-weight: 700; font-size: 10.5pt;
                  padding: 0 20px 0 16px; text-align: left;
                  background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #14B8A6, stop:1 #2F6FEB); }
QPushButton#fab:hover { background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #10A394, stop:1 #255BD0); }
QPushButton#fab:pressed { background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #0E8C80, stop:1 #1F4DB3); }
QPushButton#fab:disabled { background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #7FCFC6, stop:1 #8FAEEF); }

QCheckBox { spacing: 8px; background: transparent; }
QCheckBox::indicator, QTableView::indicator { width: 16px; height: 16px; border-radius: 5px;
                                              border: 1px solid $border_strong; background: $surface; }
QCheckBox::indicator:hover, QTableView::indicator:hover { border-color: $accent; }
QCheckBox::indicator:checked, QTableView::indicator:checked { background: $accent_btn; border-color: $accent_btn; image: url($check); }
QCheckBox::indicator:disabled { background: $surface_alt; border-color: $border; }

/* ---- Tableaux ---- */
QTableView { background: $surface; border: 1px solid $border; border-radius: 14px; gridline-color: transparent;
             alternate-background-color: $surface_alt2; selection-background-color: $selection;
             selection-color: $text; outline: 0; }
QTableView::item { padding: 0 10px; border: none; }
QTableView::item:selected { background: $selection; color: $text; }
QHeaderView { background: transparent; border: none; }
QHeaderView::section { background: $surface; color: $muted; border: none; border-bottom: 1px solid $border;
                       padding: 9px 10px; font-weight: 600; font-size: 9pt; }
QHeaderView::section:first { border-top-left-radius: 12px; }
QHeaderView::section:last { border-top-right-radius: 12px; }
QTableCornerButton::section { background: $surface; border: none; }

/* ---- Défilement, progression, journal ---- */
QScrollArea, QScrollArea > QWidget > QWidget { background: transparent; border: none; }
QScrollBar:vertical { background: transparent; width: 12px; margin: 4px 3px; }
QScrollBar:horizontal { background: transparent; height: 12px; margin: 3px 4px; }
QScrollBar::handle { background: $scroll; border-radius: 3px; min-height: 30px; min-width: 30px; }
QScrollBar::handle:hover { background: $border_strong; }
QScrollBar::add-line, QScrollBar::sub-line { width: 0; height: 0; }
QScrollBar::add-page, QScrollBar::sub-page { background: none; }
QProgressBar { background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 $well, stop:1 $surface_alt); border: none; border-radius: 4px; max-height: 8px; min-height: 8px; }
QProgressBar::chunk { background: $accent; border-radius: 4px; }
QProgressBar[tone="warn"]::chunk { background: $warn; }
QProgressBar[tone="danger"]::chunk { background: $danger; }
QPlainTextEdit#log { background: $surface; border: 1px solid $border; border-radius: 12px; padding: 8px;
                     font-family: "Cascadia Mono", "Consolas"; font-size: 9pt; }
QMessageBox QLabel { color: $text; }
""")


def tokens() -> dict:
    return _state["tokens"]


def is_dark() -> bool:
    return _state["mode"] == "dark"


def system_prefers_dark() -> bool:
    try:
        return QGuiApplication.styleHints().colorScheme() == Qt.ColorScheme.Dark
    except AttributeError:
        return False


def preferred_mode() -> str:
    saved = QSettings().value("theme", "")
    if saved in ("light", "dark"):
        return saved
    return "dark" if system_prefers_dark() else "light"


def _palette(t: dict) -> QPalette:
    R, G = QPalette.ColorRole, QPalette.ColorGroup
    p = QPalette()
    for role, key in [
        (R.Window, "bg"), (R.WindowText, "text"), (R.Base, "surface"), (R.AlternateBase, "surface_alt2"),
        (R.Text, "text"), (R.Button, "surface"), (R.ButtonText, "text"), (R.Highlight, "accent"),
        (R.HighlightedText, "accent_text"), (R.ToolTipBase, "surface"), (R.ToolTipText, "text"),
        (R.PlaceholderText, "muted"), (R.Link, "accent"),
    ]:
        p.setColor(role, QColor(t[key]))
    for role in (R.WindowText, R.Text, R.ButtonText):
        p.setColor(G.Disabled, role, QColor(t["disabled"]))
    return p


def _ui_font() -> QFont:
    families = set(QFontDatabase.families())
    for family in ("Segoe UI Variable Text", "Segoe UI"):
        if family in families:
            return QFont(family, 10)
    return QApplication.font()


def apply(app: QApplication, mode: str) -> None:
    _state["mode"] = mode
    _state["tokens"] = DARK if mode == "dark" else LIGHT
    app.setStyle("Fusion")
    app.setFont(_ui_font())
    app.setPalette(_palette(tokens()))
    app.setStyleSheet(QSS.substitute(
        tokens(),
        check=(ASSETS / "check.svg").as_posix(),
        chev_up=(ASSETS / "chevron-up.svg").as_posix(),
        chev_down=(ASSETS / "chevron-down.svg").as_posix(),
    ))


def toggle(app: QApplication) -> str:
    mode = "light" if is_dark() else "dark"
    QSettings().setValue("theme", mode)
    apply(app, mode)
    return mode


def set_titlebar_theme(widget: QWidget) -> None:
    """Barre de titre Windows sombre/claire assortie au thème (Windows 10 20H1+ / 11)."""
    try:
        value = ctypes.c_int(1 if is_dark() else 0)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(int(widget.winId()), 20, ctypes.byref(value), ctypes.sizeof(value))
    except (OSError, AttributeError):
        pass


# ----------------------------------------------------------------------
# Icônes : glyphes de la police Segoe Fluent Icons (Windows 11) / MDL2 (Windows 10)
# ----------------------------------------------------------------------
class Glyph:
    USB = "\uE88E"
    NETWORK = "\uE774"
    HOME = "\uE80F"
    UPDATE = "\uE896"
    NOTES = "\uE8A5"
    ADD = "\uE710"
    EDIT = "\uE70F"
    DELETE = "\uE74D"
    UP = "\uE70E"
    DOWN = "\uE70D"
    MACHINE = "\uE7F8"
    CLEAN = ""
    MEMORY = ""
    FOLDER = ""
    JOURNAL = ""
    SETTINGS = ""
    REFRESH = ""
    THEME = ""
    SEARCH = ""
    UNDO = ""
    SHIELD = ""
    CHECK = ""
    INFO = ""
    COPY = ""
    FLASH = ""


def _icon_family() -> str | None:
    families = set(QFontDatabase.families())
    for family in ("Segoe Fluent Icons", "Segoe MDL2 Assets"):
        if family in families:
            return family
    return None


def _glyph_pixmap(glyph: str, color: str, size: int) -> QPixmap:
    ratio = 2
    pixmap = QPixmap(size * ratio, size * ratio)
    pixmap.setDevicePixelRatio(ratio)
    pixmap.fill(Qt.GlobalColor.transparent)
    family = _icon_family()
    if family:
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        font = QFont(family)
        font.setPixelSize(int(size * 0.78))
        painter.setFont(font)
        painter.setPen(QColor(color))
        painter.drawText(QRect(0, 0, size, size), Qt.AlignmentFlag.AlignCenter, glyph)
        painter.end()
    return pixmap


def icon(glyph: str, color: str | None = None, size: int = 18, checked_color: str | None = None) -> QIcon:
    result = QIcon()
    result.addPixmap(_glyph_pixmap(glyph, color or tokens()["icon"], size), QIcon.Mode.Normal, QIcon.State.Off)
    if checked_color:
        result.addPixmap(_glyph_pixmap(glyph, checked_color, size), QIcon.Mode.Normal, QIcon.State.On)
    return result


def pixmap(glyph: str, color: str | None = None, size: int = 18) -> QPixmap:
    return _glyph_pixmap(glyph, color or tokens()["icon"], size)
