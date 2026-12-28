"""Composants d'interface réutilisables : pages, cartes, badges, contrôle segmenté, toast, confirmation."""
from __future__ import annotations

from PySide6.QtCore import (
    QEasingCurve,
    QPoint,
    QPropertyAnimation,
    QRect,
    QRectF,
    QSize,
    Qt,
    QTimer,
    QVariantAnimation,
    Signal,
)
from PySide6.QtGui import QColor, QFont, QFontMetrics, QPainter
from PySide6.QtWidgets import (
    QAbstractButton,
    QButtonGroup,
    QCheckBox,
    QDialog,
    QFrame,
    QGraphicsDropShadowEffect,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QStyledItemDelegate,
    QVBoxLayout,
    QWidget,
)

from . import relief, theme
from .common import SORT_ROLE


def set_prop(widget: QWidget, name: str, value) -> None:
    """Change une propriété utilisée par la feuille de style et force le recalcul du style."""
    widget.setProperty(name, value)
    widget.style().unpolish(widget)
    widget.style().polish(widget)
    widget.update()


def label(text: str = "", role: str | None = None, wrap: bool = False) -> QLabel:
    lbl = QLabel(text)
    if role:
        lbl.setProperty("role", role)
    lbl.setWordWrap(wrap)
    return lbl


def button(text: str, variant: str | None = None, glyph: str | None = None, tooltip: str = "") -> QPushButton:
    btn = QPushButton(text)
    if variant:
        btn.setProperty("variant", variant)
    if glyph:
        color = "#FFFFFF" if variant in ("primary", "danger") else None
        btn.setIcon(theme.icon(glyph, color, 16))
    if tooltip:
        btn.setToolTip(tooltip)
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    if variant in (None, "primary", "danger"):
        relief.raised(btn, relief.BUTTON)
    return btn


class ElidedLabel(QLabel):
    """Texte sur une ligne, coupé par « … » s'il manque de place. Jamais interprété : il peut venir d'un malware."""

    def __init__(self, text: str, role: str):
        super().__init__()
        self.setProperty("role", role)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setText(text)

    def setText(self, text: str) -> None:
        self._full = " ".join(text.split())
        self._cut()

    def _cut(self) -> None:
        shown = self.fontMetrics().elidedText(self._full, Qt.TextElideMode.ElideRight, max(self.width(), 40))
        super().setText(shown)
        self.setToolTip(self._full[:500] if shown != self._full else "")

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        self._cut()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._cut()  # la police du thème n'est connue qu'à l'affichage


class Badge(QLabel):
    def __init__(self, text: str = "", tone: str | None = None):
        super().__init__(text)
        self.setProperty("role", "badge")
        if tone:
            self.setProperty("tone", tone)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set(self, text: str, tone: str | None = None) -> None:
        self.setText(text)
        set_prop(self, "tone", tone or "")


class Card(QFrame):
    def __init__(self, margins=(18, 16, 18, 16), spacing: int = 6):
        super().__init__()
        self.setObjectName("card")
        self.layout_ = QVBoxLayout(self)
        self.layout_.setContentsMargins(*margins)
        self.layout_.setSpacing(spacing)
        relief.raised(self)

    @staticmethod
    def column(*widgets: QWidget) -> QVBoxLayout:
        """Textes empilés, serrés."""
        column = QVBoxLayout()
        column.setSpacing(1)
        for widget in widgets:
            column.addWidget(widget)
        return column


class StatCard(Card):
    """Carte de statistique : légende, grande valeur, indication."""

    def __init__(self, caption: str, value: str = "—", hint: str = ""):
        super().__init__()
        self.caption = label(caption, "caption")
        self.value = label(value, "stat")
        self.hint = label(hint, "small")
        self.layout_.addWidget(self.caption)
        self.layout_.addWidget(self.value)
        self.layout_.addWidget(self.hint)

    def set(self, value: str, hint: str | None = None, tone: str | None = None) -> None:
        self.value.setText(value)
        set_prop(self.value, "tone", tone or "")
        if hint is not None:
            self.hint.setText(hint)


class GaugeCard(StatCard):
    """Carte de jauge : valeur + barre colorée selon le seuil."""

    def __init__(self, caption: str):
        super().__init__(caption)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.layout_.insertWidget(2, self.bar)

    def set_gauge(self, percent: float, value: str, hint: str) -> None:
        tone = "danger" if percent >= 90 else "warn" if percent >= 75 else ""
        self.bar.setValue(int(percent))
        set_prop(self.bar, "tone", tone)
        self.set(value, hint, tone)


class AlertBar(QFrame):
    """Bandeau rouge d'alerte : texte à gauche, boutons à droite."""

    def __init__(self):
        super().__init__()
        self.setObjectName("alert")
        row = QHBoxLayout(self)
        row.setContentsMargins(16, 10, 12, 10)
        row.setSpacing(10)
        self.text = label("", wrap=True)
        self.text.setTextFormat(Qt.TextFormat.PlainText)
        row.addWidget(self.text, 1)
        self.actions = QHBoxLayout()
        self.actions.setSpacing(8)
        row.addLayout(self.actions)

    def set(self, text: str, tone: str = "danger") -> None:
        self.text.setText(text)
        set_prop(self, "tone", tone)
        set_prop(self.text, "tone", tone)


class Page(QWidget):
    """Page standard : titre + sous-titre à gauche, actions à droite, puis contenu."""

    def __init__(self, title: str, subtitle: str):
        super().__init__()
        self.setProperty("reliefHost", True)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(32, 26, 32, 20)
        outer.setSpacing(18)
        self.outer = outer

        header = QHBoxLayout()
        header.setSpacing(10)
        titles = QVBoxLayout()
        titles.setSpacing(2)
        self.title = label(title, "title")
        titles.addWidget(self.title)
        self.subtitle = label(subtitle, "subtitle", wrap=True)
        titles.addWidget(self.subtitle)
        header.addLayout(titles, 1)
        self.header_actions = QHBoxLayout()
        self.header_actions.setSpacing(8)
        header.addLayout(self.header_actions)
        header.setAlignment(self.header_actions, Qt.AlignmentFlag.AlignBottom)
        outer.addLayout(header)

        self.body = QVBoxLayout()
        self.body.setSpacing(14)
        outer.addLayout(self.body, 1)

    def set_back(self, text: str, action) -> QPushButton:
        """Page ouverte depuis une autre : bouton de retour au-dessus du titre."""
        btn = button(f"‹  {text}", "ghost")
        btn.setAccessibleName(f"Retour à {text}")
        btn.clicked.connect(lambda: action())
        self.outer.insertWidget(0, btn, 0, Qt.AlignmentFlag.AlignLeft)
        self._back = btn
        self.show_back(True)
        return btn

    def show_back(self, visible: bool) -> None:
        self._back.setVisible(visible)
        self.outer.setContentsMargins(32, 12 if visible else 26, 32, 20)
        self.outer.setSpacing(12 if visible else 18)


class SegmentedControl(QFrame):
    changed = Signal(int)

    def __init__(self, labels: list[str]):
        super().__init__()
        self.setObjectName("segmented")
        relief.sunken(self)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(3, 3, 3, 3)
        layout.setSpacing(2)
        self.group = QButtonGroup(self)
        self.group.setExclusive(True)
        self.buttons: list[QPushButton] = []
        for i, text in enumerate(labels):
            btn = button(text, "segment")
            btn.setCheckable(True)
            self.group.addButton(btn, i)
            self.buttons.append(btn)
            layout.addWidget(btn)
            self.set_label(i, text)
        self.buttons[0].setChecked(True)
        self.group.idClicked.connect(self.changed.emit)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)

    def set_label(self, index: int, text: str) -> None:
        btn = self.buttons[index]
        btn.setText(text)
        font = QFont(btn.font())
        font.setBold(True)  # l'onglet choisi est en gras : on réserve sa largeur maximale
        btn.setMinimumWidth(QFontMetrics(font).horizontalAdvance(text) + 36)

    def current(self) -> int:
        return self.group.checkedId()


class EmptyState(QWidget):
    def __init__(self, glyph: str, title: str, text: str):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setSpacing(6)
        self.icon = QLabel()
        self.icon.setPixmap(theme.pixmap(glyph, size=40))
        self.icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.title = label(title, "section")
        self.title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text = label(text, "muted", wrap=True)
        self.text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.text.setMaximumWidth(460)
        layout.addWidget(self.icon)
        layout.addSpacing(4)
        layout.addWidget(self.title)
        layout.addWidget(self.text, 0, Qt.AlignmentFlag.AlignHCenter)

    def set(self, title: str, text: str) -> None:
        self.title.setText(title)
        self.text.setText(text)


class EmptyOr(QStackedWidget):
    """Affiche un état vide tant qu'il n'y a pas de données, puis le contenu."""

    def __init__(self, empty: EmptyState, content: QWidget):
        super().__init__()
        self.empty, self.content = empty, content
        self.addWidget(empty)
        self.addWidget(content)

    def show_content(self, visible: bool) -> None:
        self.setCurrentIndex(1 if visible else 0)


class TextDelegate(QStyledItemDelegate):
    """Coupe le texte à la fin (le tableau coupe au milieu, ce qui convient aux chemins mais pas aux phrases)."""

    def initStyleOption(self, option, index) -> None:
        super().initStyleOption(option, index)
        option.textElideMode = Qt.TextElideMode.ElideRight


class BarDelegate(QStyledItemDelegate):
    """Dessine une fine barre proportionnelle sous la valeur (ex. mémoire privée)."""

    def __init__(self, parent, max_value_fn):
        super().__init__(parent)
        self._max = max_value_fn

    def paint(self, painter: QPainter, option, index) -> None:
        super().paint(painter, option, index)
        value = index.data(SORT_ROLE) or 0
        maximum = self._max() or 1
        if value <= 0:
            return
        rect = option.rect.adjusted(10, option.rect.height() - 8, -10, -4)
        ratio = max(0.02, min(1.0, value / maximum))
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        track = QColor(theme.tokens()["surface_alt"])
        painter.setBrush(track)
        painter.drawRoundedRect(QRectF(rect), 2, 2)
        fill = QColor(theme.tokens()["accent"])
        painter.setBrush(fill)
        bar = QRectF(rect)
        bar.setWidth(rect.width() * ratio)
        painter.drawRoundedRect(bar, 2, 2)
        painter.restore()


class Toast(QFrame):
    """Notification éphémère en bas à droite de la fenêtre."""

    def __init__(self, parent: QWidget):
        super().__init__(parent)
        self.setObjectName("toast")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        self.text = QLabel()
        self.text.setWordWrap(True)
        self.text.setMinimumWidth(300)
        self.text.setMaximumWidth(420)
        layout.addWidget(self.text)
        self.timer = QTimer(self, singleShot=True, timeout=self.hide)
        self.hide()

    def show_message(self, text: str, duration_ms: int = 5000) -> None:
        self.text.setText(text)
        self.adjustSize()
        parent = self.parentWidget()
        self.move(parent.width() - self.width() - 24, parent.height() - self.height() - 56)
        self.show()
        self.raise_()
        self.timer.start(duration_ms)


class ConfirmDialog(QDialog):
    def __init__(self, parent, title: str, message: str, details: list[str] | None,
                 confirm_text: str, danger: bool, option: str | None = None, cancel_text: str = "Annuler"):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(460)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 22, 24, 20)
        layout.setSpacing(10)
        layout.addWidget(label(title, "section"))
        body = label(message, "muted", wrap=True)
        body.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(body)
        if details:
            box = Card(margins=(14, 10, 14, 10), spacing=3)
            shown = details[:10]
            for line in shown:
                item = label(line, wrap=True)
                item.setTextFormat(Qt.TextFormat.PlainText)  # noms de fichiers : jamais interprétés comme du HTML
                item.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                box.layout_.addWidget(item)
            if len(details) > len(shown):
                box.layout_.addWidget(label(f"… et {len(details) - len(shown)} autre(s)", "small"))
            layout.addWidget(box)
        self.option = None
        if option:
            self.option = QCheckBox(option)
            layout.addWidget(self.option)
        layout.addSpacing(6)
        buttons = QHBoxLayout()
        buttons.addStretch(1)
        cancel = button(cancel_text)
        ok = button(confirm_text, "danger" if danger else "primary")
        cancel.clicked.connect(self.reject)
        ok.clicked.connect(self.accept)
        cancel.setDefault(True)
        buttons.addWidget(cancel)
        buttons.addWidget(ok)
        layout.addLayout(buttons)
        theme.set_titlebar_theme(self)


def confirm(parent, title: str, message: str, details: list[str] | None = None,
            confirm_text: str = "Confirmer", danger: bool = False, cancel_text: str = "Annuler") -> bool:
    return ConfirmDialog(parent, title, message, details, confirm_text, danger,
                         cancel_text=cancel_text).exec() == QDialog.DialogCode.Accepted


def confirm_with_option(parent, title: str, message: str, details: list[str] | None, confirm_text: str,
                        danger: bool, option: str) -> tuple[bool, bool]:
    """Comme ``confirm`` avec une case à cocher (ex. « Ne plus demander ») : renvoie (accepté, case cochée)."""
    dlg = ConfirmDialog(parent, title, message, details, confirm_text, danger, option)
    accepted = dlg.exec() == QDialog.DialogCode.Accepted
    return accepted, bool(dlg.option and dlg.option.isChecked())


class Switch(QAbstractButton):
    """Interrupteur on/off animé, aux couleurs du thème."""

    W, H = 38, 22

    def __init__(self, parent: QWidget | None = None):
        super().__init__(parent)
        self.setCheckable(True)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedSize(self.W, self.H)
        self._pos = 0.0
        self._anim = QVariantAnimation(self, duration=140, easingCurve=QEasingCurve.Type.OutCubic)
        self._anim.valueChanged.connect(self._set_pos)
        self.toggled.connect(self._animate)

    def set_silent(self, checked: bool) -> None:
        """Change l'état sans émettre de signal ni d'animation."""
        self.blockSignals(True)
        self.setChecked(checked)
        self.blockSignals(False)
        self._set_pos(1.0 if checked else 0.0)

    def _animate(self, checked: bool) -> None:
        self._anim.stop()
        self._anim.setStartValue(self._pos)
        self._anim.setEndValue(1.0 if checked else 0.0)
        self._anim.start()

    def _set_pos(self, value) -> None:
        self._pos = float(value)
        self.update()

    def paintEvent(self, _event) -> None:
        t = theme.tokens()
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(Qt.PenStyle.NoPen)
        off, on = QColor(t["border_strong"]), QColor(t["accent_btn"])
        track = QColor(
            int(off.red() + (on.red() - off.red()) * self._pos),
            int(off.green() + (on.green() - off.green()) * self._pos),
            int(off.blue() + (on.blue() - off.blue()) * self._pos),
        )
        if not self.isEnabled():
            track.setAlpha(110)
        painter.setBrush(track)
        painter.drawRoundedRect(QRectF(0, 0, self.W, self.H), self.H / 2, self.H / 2)
        knob = QColor("#FFFFFF")
        if not self.isEnabled():
            knob.setAlpha(200)
        painter.setBrush(knob)
        x = 3 + self._pos * (self.W - self.H)
        painter.drawEllipse(QRectF(x, 3, self.H - 6, self.H - 6))
        painter.end()


class SettingRow(QWidget):
    """Un réglage : titre, explication et interrupteur. ``note`` : état passager, comme une installation en cours."""

    def __init__(self, title: str, text: str, action):
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 10, 12, 10)
        row.setSpacing(16)
        texts = QVBoxLayout()
        texts.setSpacing(1)
        texts.addWidget(label(title, "rowTitle", wrap=True))
        texts.addWidget(label(text, "small", wrap=True))
        self.note = label("", "small", wrap=True)
        self.note.setTextFormat(Qt.TextFormat.PlainText)
        set_prop(self.note, "tone", "warn")
        self.note.hide()
        texts.addWidget(self.note)
        self.switch = Switch()
        self.switch.setAccessibleName(title)
        self.switch.toggled.connect(action)
        row.addLayout(texts, 1)
        row.addWidget(self.switch)


class LinkRow(QPushButton):
    """Ligne cliquable qui mène à une autre page : icône, titre, explication, valeur."""

    def __init__(self, glyph: str, title: str, text: str, tone: str = ""):
        super().__init__()
        self._tone = tone
        self.setObjectName("linkRow")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAccessibleName(title)
        self.setAccessibleDescription(text)
        self.setFixedHeight(58)
        row = QHBoxLayout(self)
        row.setContentsMargins(12, 0, 12, 0)
        row.setSpacing(14)
        self._glyph, self.icon_label = glyph, QLabel()
        texts = QVBoxLayout()
        texts.setSpacing(1)
        texts.addStretch(1)
        texts.addWidget(ElidedLabel(title, "rowTitle"))
        self.hint = ElidedLabel(text, "small")
        texts.addWidget(self.hint)
        texts.addStretch(1)
        self.value = label("", "small")
        chevron = label("›", "muted")
        row.addWidget(self.icon_label)
        row.addLayout(texts, 1)
        row.addWidget(self.value)
        row.addWidget(chevron)
        for child in self.findChildren(QLabel):
            child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self._paint_icon()

    def _paint_icon(self) -> None:
        color = theme.tokens()[self._tone] if self._tone else None
        self.icon_label.setPixmap(theme.pixmap(self._glyph, color, 20))

    def set_value(self, text: str, tone: str = "") -> None:
        self.value.setText(text)
        set_prop(self.value, "tone", tone)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._paint_icon()  # le thème a pu changer


class StateLine(QWidget):
    """Rappel d'un réglage là où il compte, avec un bouton vers Paramètres."""

    def __init__(self, action):
        super().__init__()
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        self.text = label("", "small", wrap=True)
        self.text.setTextFormat(Qt.TextFormat.PlainText)
        btn = button("Paramètres", "ghost", glyph=theme.Glyph.SETTINGS)
        btn.clicked.connect(lambda: action())
        row.addWidget(self.text, 1)
        row.addWidget(btn)

    def set(self, text: str) -> None:
        self.text.setText(text)


class FlashButton(QPushButton):
    """Bouton flottant rond (icône seule) qui se déploie au survol pour afficher son libellé."""

    SIZE = 56

    def __init__(self, parent: QWidget, text: str, glyph: str, tooltip: str = ""):
        super().__init__(parent)
        self.setObjectName("fab")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setIcon(theme.icon(glyph, "#FFFFFF", 22))
        self.setIconSize(QSize(22, 22))
        self.setToolTip(tooltip)
        self._label = text
        self._status = ""
        self._anchor = QPoint(self.SIZE, self.SIZE)
        self.resize(self.SIZE, self.SIZE)

        shadow = QGraphicsDropShadowEffect(self)
        shadow.setBlurRadius(26)
        shadow.setOffset(0, 6)
        shadow.setColor(QColor(47, 111, 235, 95))
        self.setGraphicsEffect(shadow)

        self._anim = QPropertyAnimation(self, b"geometry", self)
        self._anim.setDuration(170)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.finished.connect(self._after_animation)

    def place(self, right: int, bottom: int) -> None:
        """Ancre le coin inférieur droit du bouton (il se déploie vers la gauche)."""
        self._anchor = QPoint(right, bottom)
        self._anim.stop()
        self.setGeometry(self._rect(self._wanted_width()))
        self._after_animation()

    def set_status(self, text: str) -> None:
        """Texte affiché en permanence (ex. « Nettoyage… ») ; vide pour revenir au comportement normal."""
        self._status = text
        self._refresh()

    def _expanded(self) -> bool:
        return bool(self._status) or self.underMouse()

    def _wanted_width(self) -> int:
        if not self._expanded():
            return self.SIZE
        font = QFont(self.font())
        font.setBold(True)
        text_width = QFontMetrics(font).horizontalAdvance(self._status or self._label)
        return 16 + 22 + 10 + text_width + 26

    def _rect(self, width: int) -> QRect:
        return QRect(self._anchor.x() - width, self._anchor.y() - self.SIZE, width, self.SIZE)

    def _refresh(self) -> None:
        if not self._expanded():
            self.setText("")
        self._anim.stop()
        self._anim.setStartValue(self.geometry())
        self._anim.setEndValue(self._rect(self._wanted_width()))
        self._anim.start()

    def _after_animation(self) -> None:
        self.setText(f"  {self._status or self._label}" if self._expanded() else "")

    def enterEvent(self, event) -> None:
        super().enterEvent(event)
        self._refresh()

    def leaveEvent(self, event) -> None:
        super().leaveEvent(event)
        self._refresh()


def notice(parent, title: str, message: str) -> None:
    dlg = QDialog(parent)
    dlg.setWindowTitle(title)
    layout = QVBoxLayout(dlg)
    layout.setContentsMargins(24, 22, 24, 20)
    layout.addWidget(label(title, "section"))
    body = label(message, "muted", wrap=True)
    body.setTextFormat(Qt.TextFormat.PlainText)
    layout.addWidget(body)
    row = QHBoxLayout()
    row.addStretch(1)
    ok = button("OK", "primary")
    ok.clicked.connect(dlg.accept)
    row.addWidget(ok)
    layout.addLayout(row)
    dlg.setMinimumWidth(380)
    theme.set_titlebar_theme(dlg)
    dlg.exec()
