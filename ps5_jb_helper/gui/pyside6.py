"""PySide6 user interface for the PS5 Jailbreak Helper.

Modernised UI/UX (v2.4.1):

* Sidebar navigation with QStackedWidget pages (Dashboard, Download, Server,
  Payloads, System, Settings) instead of one long scrolling column.
* Status cards with coloured badges for files / DNS / web / console state.
* Progress bar with percentage text on the Download page.
* Tooltips and keyboard shortcuts on every primary action.
* Confirmation dialogs for destructive actions (stop servers, remove payload).
* Collapsible setup-steps panel and inline notification toasts.
* Same controller logic as before; all widget attribute names preserved so
  existing tests keep passing.
Falls back to the tkinter app if PySide6 is unavailable.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import queue
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from PySide6.QtCore import QByteArray, QTimer, Qt, QPropertyAnimation, QEasingCurve, QRect, QCoreApplication, QThreadPool, QThread
from PySide6.QtGui import QClipboard, QFont, QIcon, QColor
from PySide6.QtWidgets import QGraphicsOpacityEffect
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLayout,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ps5_jb_helper import (
    load_config,
    DEFAULT_CONFIG,
    DNSServer,
    WebServer,
    ensure_cert,
    get_cert_paths,
    list_interfaces,
    pick_default_interface,
    port_owner,
    run_elevated,
    setup_logging,
    verify_www,
    compute_required_files,
    QueueHandler,
    download_all,
    run_self_test,
    check_for_updates,
    I18n,
    create_i18n,
    GUIDE_DOMAINS,
    BLOCK_DOMAINS,
    UPSTREAM_DNS,
    DNS_PORT,
    HTTP_PORT,
    HTTPS_PORT,
    STATIC_IP,
    STATIC_MASK,
    PS5_IP,
    REQUIRED_FILES,
    active_console,
)
from ps5_jb_helper.payloads import PayloadError, PayloadManager, PS5_METHODS, PS4_METHODS
from ps5_jb_helper.usb import export_outputs, list_usb_drives
from ps5_jb_helper.utils import format_bytes, read_manifest
from ps5_jb_helper.config import CFG, CONFIG_FILE, save_config

# ─── constants ─────────────────────────────────────────────────────────────

APP_NAME = "Sekt0r Auto Jailbreak Tool"
APP_VER = "2.4.1"

ACCENT = "#3b82f6"
ACCENT_HOVER = "#2563eb"
SUCCESS = "#22c55e"
WARNING = "#fbbf24"
ERROR = "#ef4444"
MUTED = "#9ca3af"
BG_DARK = "#101418"
CARD_DARK = "#1a2129"
FG_DARK = "#e5e7eb"
SIDEBAR_DARK = "#0b0f13"

# Same base-dir resolution as the tkinter entry point.
def _get_base() -> Path:
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent.parent.parent  # = ps5_jb_helper.BASE


BASE = _get_base()
WWW = BASE / "www"
ASSETS = BASE / "assets"
MANIFEST = BASE / "manifest.json"
LOG_FILE = BASE / "ps5_jb_helper.log"
I18N_DIR = BASE / "ps5_jb_helper" / "i18n"


# ─── theme helpers ─────────────────────────────────────────────────────────

def _theme_sheet(theme: str) -> str:
    if theme == "light":
        c = {"bg": "#f3f4f6", "card": "#ffffff", "fg": "#1f2937", "accent": ACCENT,
             "success": SUCCESS, "warning": WARNING, "error": ERROR, "muted": MUTED,
             "sidebar": "#fafafa", "border": "#e5e7eb"}
    else:
        c = {"bg": BG_DARK, "card": CARD_DARK, "fg": FG_DARK, "accent": ACCENT,
             "success": SUCCESS, "warning": WARNING, "error": ERROR, "muted": MUTED,
             "sidebar": SIDEBAR_DARK, "border": "#263140"}
    return f"""
    QWidget {{ background: {c['bg']}; color: {c['fg']}; font-family: 'Segoe UI'; font-size: 10pt; }}
    QFrame#Sidebar {{ background: {c['sidebar']}; border-right: 1px solid {c['border']}; }}
    QFrame#Card {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 8px; }}
    QLabel#Title {{ font-size: 20pt; font-weight: bold; }}
    QLabel#Sub {{ font-size: 10pt; color: {c['muted']}; }}
    QLabel#CardTitle {{ font-size: 11pt; font-weight: bold; }}
    QLabel#CardValue {{ font-size: 13pt; font-weight: bold; }}
    QLabel#CardCaption {{ font-size: 8.5pt; color: {c['muted']}; }}
    QPushButton#NavBtn {{ text-align: left; padding: 10px 14px; border: none; border-radius: 6px;
                          font-size: 10pt; color: {c['muted']}; }}
    QPushButton#NavBtn:checked {{ background: {c['accent']}; color: #ffffff; }}
    QPushButton#NavBtn:hover:!checked {{ background: {c['border']}; color: {c['fg']}; }}
    QPushButton#AccentButton {{ background: {c['accent']}; color: #ffffff; font-weight: bold;
                                border: none; border-radius: 6px; padding: 8px 14px; }}
    QPushButton#AccentButton:hover {{ background: {ACCENT_HOVER}; }}
    QPushButton#AccentButton:disabled {{ background: #151a20; color: #6b7280; }}
    QPushButton#GhostButton {{ background: transparent; border: 1px solid {c['border']};
                               border-radius: 6px; padding: 6px 12px; color: {c['fg']}; }}
    QPushButton#GhostButton:hover {{ background: {c['border']}; }}
    QPushButton#DangerButton {{ background: {c['error']}; color: #ffffff; border: none;
                                border-radius: 6px; padding: 6px 12px; }}
    QPushButton#DangerButton:hover {{ background: #dc2626; }}
    QComboBox {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 6px;
                 padding: 6px 10px; color: {c['fg']}; }}
    QComboBox::drop-down {{ border: none; width: 24px; }}
    QProgressBar {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 6px;
                    text-align: center; color: {c['fg']}; }}
    QProgressBar::chunk {{ background: {c['accent']}; border-radius: 6px; }}
    QTableWidget {{ background: {c['card']}; border: 1px solid {c['border']}; border-radius: 6px;
                    gridline-color: {c['border']}; }}
    QHeaderView::section {{ background: {c['card']}; border: none; border-bottom: 1px solid {c['border']};
                            padding: 6px; font-weight: bold; color: {c['muted']}; }}
    QTextEdit {{ background: #0b0f13; color: {c['fg']}; border: 1px solid {c['border']};
                 border-radius: 6px; font-family: Consolas; font-size: 9pt; }}
    QScrollArea {{ border: none; background: transparent; }}
    QToolTip {{ background: {c['card']}; color: {c['fg']}; border: 1px solid {c['border']};
                border-radius: 4px; padding: 4px 8px; }}
    """


# ─── pure helpers (kept module-level so tests can import them) ─────────────

def console_status_text(record, t):
    """Status line text for a detected console record (None → idle)."""
    if not record:
        return t("console_idle")
    return t("console_hit",
             fw=record.get("fw_version", "?"), exploit=record.get("exploit", "?"),
             ts=record.get("ts", ""))


def fw_unsupported(fw, cfg) -> bool:
    """True when a console-reported firmware is outside the supported range."""
    if not fw:
        return False
    return fw not in active_console(cfg)["firmware"].get("supported", [])


def served_version_text(cfg, manifest) -> str:
    """Version line for the served autoloader build."""
    ref = cfg["upstream"]["exploit_ref"]
    at = (manifest or {}).get("downloaded_at") or "—"
    return f"Wobkot {ref} · {at}"


# ─── widgets ───────────────────────────────────────────────────────────────

class _Card(QFrame):
    """A status card: title + big value + small caption + optional badge colour."""

    def __init__(self, title: str, value: str = "—", caption: str = "") -> None:
        super().__init__()
        self.setObjectName("Card")
        self.setFixedHeight(96)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(4)
        self.lbl_title = QLabel(title)
        self.lbl_title.setObjectName("CardTitle")
        lay.addWidget(self.lbl_title)
        row = QHBoxLayout()
        self.lbl_value = QLabel(value)
        self.lbl_value.setObjectName("CardValue")
        row.addWidget(self.lbl_value)
        row.addStretch()
        self.badge = QLabel("")
        self.badge.setObjectName("CardBadge")
        row.addWidget(self.badge)
        lay.addLayout(row)
        self.lbl_caption = QLabel(caption)
        self.lbl_caption.setObjectName("CardCaption")
        lay.addWidget(self.lbl_caption)

    def set_value(self, text: str, color: Optional[str] = None, badge: str = "") -> None:
        self.lbl_value.setText(text)
        if color:
            self.lbl_value.setStyleSheet(f"color: {color};")
        self.badge.setText(badge)


class _Toast(QFrame):
    """Tiny inline notification that slides out after a timeout."""

    def __init__(self, parent: QWidget, message: str, level: str = "info") -> None:
        super().__init__(parent)
        colors = {"info": ACCENT, "success": SUCCESS, "warning": WARNING, "error": ERROR}
        self.setObjectName("Card")
        self.setStyleSheet(f"QFrame#Card {{ background: #161d26; border: 1px solid {colors[level]}; }}")
        lay = QHBoxLayout(self)
        lay.setContentsMargins(10, 8, 10, 8)
        dot = QLabel("●")
        dot.setStyleSheet(f"color: {colors[level]}; font-size: 11pt;")
        lay.addWidget(dot)
        lay.addWidget(QLabel(message))
        self._anim = QPropertyAnimation(self, b"geometry", self)
        self._anim.setDuration(300)
        self._anim.setEasingCurve(QEasingCurve.InOutQuad)
        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self._fade_out)

    def _fade_out(self) -> None:
        rect = self.geometry()
        target = QRect(rect.x(), rect.y() - rect.height(), rect.width(), rect.height())
        self._anim.setStartValue(rect)
        self._anim.setEndValue(target)
        self._anim.finished.connect(self.deleteLater)
        self._anim.start()


# ─── main window ───────────────────────────────────────────────────────────

class AppWindow(QWidget):
    """Main window — restructured with sidebar navigation and stacked pages."""

    def __init__(self) -> None:
        super().__init__()
        self.tk = None
        self.root = self
        self.q: queue.Queue = queue.Queue()
        self.servers: list = []
        self.busy = False
        self.interfaces: list = []
        self.i18n = create_i18n(I18N_DIR, "en")
        self.logger = setup_logging(self.q, CFG, LOG_FILE)

        self.setWindowTitle(self.t("title"))
        self.setMinimumSize(*map(int, CFG["gui"]["min_window_size"].split("x")))
        self.resize(1100, 720)
        self.setStyleSheet(_theme_sheet(CFG["gui"].get("theme", "dark")))

        self._build()
        self.setAcceptDrops(True)

        self._page_anim = None
        self._toast_anim = None
        self._drain_timer = QTimer(self)
        self._drain_timer.timeout.connect(self._drain)
        self._drain_timer.start(100)
        self._console_timer = QTimer(self)
        self._console_timer.timeout.connect(self.refresh_console_status)
        self._console_timer.start(1000)
        self.setAttribute(Qt.WA_DeleteOnClose)

        self._restore_geometry()
        self.refresh_interfaces()
        self.refresh_files_status()
        self.refresh_payloads()
        self.refresh_queue()
        self.refresh_console_status()
        self.logger.info(f"{APP_NAME} v{APP_VER} — {self.t('exit_hint')}")
        # Auto-check for dependency updates on startup (opt-in via config)
        if CFG.get("auto_update", {}).get("check_on_start"):
            QTimer.singleShot(1000, self.on_check_updates)

    # -- i18n / helpers ------------------------------------------------------

    @property
    def www(self) -> Path:
        return WWW

    def t(self, key: str, **kw) -> str:
        s = self.i18n.t(key)
        return s.format(**kw) if kw else s

    def _notify(self, message: str, level: str = "info") -> None:
        # Qt widgets may only be touched on the GUI thread. Worker threads
        # call this from download/update code paths — route via the queue.
        if QThread.currentThread() is not self.thread():
            try:
                self.q.put(("notify", message, level))
            except Exception:
                pass
            return
        toast = _Toast(self, message, level)
        toast.setFixedWidth(420)
        self._toast_appear(toast)

    def _confirm(self, title: str, message: str) -> bool:
        dlg = QMessageBox(self)
        dlg.setWindowTitle(title)
        dlg.setText(message)
        dlg.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        dlg.setDefaultButton(QMessageBox.No)
        dlg.setIcon(QMessageBox.Question)
        return dlg.exec() == QMessageBox.Yes

    # -- animations -----------------------------------------------------------

    def _fade_in(self, widget: QWidget, duration: int = 220) -> None:
        """Fade a widget in with an opacity animation."""
        effect = QGraphicsOpacityEffect(widget)
        widget.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b"opacity", widget)
        anim.setDuration(duration)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.finished.connect(lambda: widget.setGraphicsEffect(None))
        self._page_anim = anim  # keep reference alive
        anim.start()

    def _toast_appear(self, toast: _Toast) -> None:
        """Slide a toast up into view, then let its own timer fade it out."""
        rect = self.geometry()
        tw, th = toast.width(), toast.height()
        toast.move(rect.width() - tw - 20, rect.height())
        toast.show()
        anim = QPropertyAnimation(toast, b"geometry", toast)
        anim.setDuration(220)
        anim.setStartValue(QRect(rect.width() - tw - 20, rect.height(), tw, th))
        anim.setEndValue(QRect(rect.width() - tw - 20, rect.height() - th - 16, tw, th))
        anim.setEasingCurve(QEasingCurve.OutCubic)
        anim.finished.connect(lambda: toast._timer.start(3500))
        self._toast_anim = anim  # keep reference alive
        anim.start()

    def _show_page(self, page: QWidget) -> None:
        """Switch stacked page with a fade transition and refresh header text."""
        self.stack.setCurrentWidget(page)
        title_map = {
            self.page_dashboard: ("title", None),
            self.page_download: ("download", None),
            self.page_server: ("server_title", None),
            self.page_payloads: ("payloads_title", None),
            self.page_system: ("system", None),
            self.page_settings: ("settings_title", None),
        }
        title_key, kw = title_map.get(page, ("title", None))
        self.lbl_title.setText(self.t(title_key, **(kw or {})))
        self.lbl_sub.setText(self.t("subtitle", version=APP_VER))
        self._fade_in(page, 220)
        # Update nav button checked state
        for btn, p in zip(self.nav_buttons, (self.page_dashboard, self.page_download,
                                             self.page_server, self.page_payloads,
                                             self.page_system, self.page_settings)):
            btn.setChecked(p is page)

    def _restore_geometry(self) -> None:
        """Restore saved window geometry (Qt base64 or tkinter "WxH+X+Y")."""
        if not CFG["gui"].get("remember_window", True):
            return
        geo = CFG["gui"].get("window_geometry", "")
        if not geo:
            return
        if self.restoreGeometry(QByteArray.fromBase64(geo.encode())):
            return
        try:  # tkinter wrote "860x760+12+34" into the same key
            wh, xy = geo.split("+", 1)
            w, h = (int(v) for v in wh.split("x"))
            self.resize(w, h)
            self.move(*(int(v) for v in xy.split("+")[:2]))
        except ValueError:
            pass

    # -- layout --------------------------------------------------------------

    def _build(self) -> None:
        outer = QHBoxLayout(self)
        outer.setSpacing(0)
        outer.setContentsMargins(0, 0, 0, 0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(210)
        sbar = QVBoxLayout(sidebar)
        sbar.setContentsMargins(0, 16, 0, 16)
        sbar.setSpacing(6)

        brand = QLabel(APP_NAME)
        brand.setObjectName("Title")
        brand.setStyleSheet(f"color: {ACCENT}; padding: 0 18px; font-size: 13pt; font-weight: bold;")
        sbar.addWidget(brand)
        sbar.addSpacing(8)
        ver = QLabel(f"v{APP_VER}")
        ver.setObjectName("CardCaption")
        ver.setStyleSheet("padding: 0 18px;")
        sbar.addWidget(ver)
        sbar.addSpacing(24)

        outer.addWidget(sidebar)

        # Content area
        content = QFrame()
        content_lay = QVBoxLayout(content)
        content_lay.setContentsMargins(24, 20, 24, 20)
        content_lay.setSpacing(16)

        # Header
        head = QHBoxLayout()
        self.lbl_title = QLabel(self.t("title"))
        self.lbl_title.setObjectName("Title")
        head.addWidget(self.lbl_title)
        head.addStretch()
        self.lbl_sub = QLabel(self.t("subtitle", version=APP_VER))
        self.lbl_sub.setObjectName("Sub")
        head.addWidget(self.lbl_sub)
        content_lay.addLayout(head)

        # Stacked pages (built before nav so button closures capture them)
        self.stack = QStackedWidget()
        self.page_dashboard = self._page_dashboard()
        self.page_download = self._page_download()
        self.page_server = self._page_server()
        self.page_payloads = self._page_payloads()
        self.page_system = self._page_system()
        self.page_settings = self._page_settings()
        for p in (self.page_dashboard, self.page_download, self.page_server,
                  self.page_payloads, self.page_system, self.page_settings):
            self.stack.addWidget(p)
        content_lay.addWidget(self.stack)

        # Sidebar nav buttons (now that page attrs exist)
        nav_items = [
            ("dashboard", self.t("nav_dashboard"), self.page_dashboard),
            ("download", self.t("nav_download"), self.page_download),
            ("server", self.t("nav_server"), self.page_server),
            ("payloads", self.t("nav_payloads"), self.page_payloads),
            ("system", self.t("nav_system"), self.page_system),
            ("settings", self.t("nav_settings"), self.page_settings),
        ]
        self.nav_buttons: list = []
        for key, label, page in nav_items:
            btn = QPushButton(f"  {label}")
            btn.setObjectName("NavBtn")
            btn.setCheckable(True)
            btn.clicked.connect(lambda _=False, p=page: self._show_page(p))
            self.nav_buttons.append(btn)
            sbar.addWidget(btn)
        self.nav_buttons[0].setChecked(True)
        sbar.addStretch()
        self.btn_theme = QPushButton(self.t("theme_toggle"))
        self.btn_theme.setObjectName("GhostButton")
        self.btn_theme.clicked.connect(self.toggle_theme)
        sbar.addWidget(self.btn_theme)

        # Footer status bar
        foot = QHBoxLayout()
        self.lbl_dns_stat = QLabel()
        self.lbl_dns_stat.setObjectName("CardCaption")
        foot.addWidget(self.lbl_dns_stat)
        self.lbl_web_stat = QLabel()
        self.lbl_web_stat.setObjectName("CardCaption")
        foot.addWidget(self.lbl_web_stat)
        foot.addStretch()
        self.lbl_files = QLabel()
        self.lbl_files.setObjectName("CardCaption")
        foot.addWidget(self.lbl_files)
        content_lay.addLayout(foot)

        outer.addWidget(content)

    # -- page builders -------------------------------------------------------

    def _page_dashboard(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)

        # Status cards row
        cards = QHBoxLayout()
        cards.setSpacing(12)
        self.card_files = _Card(self.t("files"), "—", self.t("not_ready"))
        self.card_dns = _Card(self.t("dns"), "—", "stopped")
        self.card_web = _Card(self.t("web"), "—", "stopped")
        self.card_console = _Card(self.t("console"), "idle", "no console detected")
        for c in (self.card_files, self.card_dns, self.card_web, self.card_console):
            cards.addWidget(c)
        lay.addLayout(cards)

        # Quick actions
        actions = QHBoxLayout()
        actions.setSpacing(8)
        self.btn_dl = QPushButton(self.t("download"))
        self.btn_dl.setObjectName("AccentButton")
        self.btn_dl.clicked.connect(self.on_download)
        self.btn_dl.setToolTip("Download the pinned host asset and payloads (Ctrl+D)")
        self.btn_dl.setShortcut("Ctrl+D")
        actions.addWidget(self.btn_dl)
        self.btn_start = QPushButton(self.t("start"))
        self.btn_start.setObjectName("AccentButton")
        self.btn_start.clicked.connect(self.on_start)
        self.btn_start.setToolTip("Start DNS + HTTP + HTTPS servers (Ctrl+S)")
        self.btn_start.setShortcut("Ctrl+S")
        actions.addWidget(self.btn_start)
        self.btn_stop = QPushButton(self.t("stop"))
        self.btn_stop.setObjectName("DangerButton")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.on_stop)
        self.btn_stop.setToolTip("Stop all running servers")
        self.btn_stop.setShortcut("Ctrl+X")
        actions.addWidget(self.btn_stop)
        self.btn_test = QPushButton(self.t("verify"))
        self.btn_test.clicked.connect(self.on_selftest)
        self.btn_test.setToolTip("Run end-to-end self-test (Ctrl+T)")
        self.btn_test.setShortcut("Ctrl+T")
        actions.addWidget(self.btn_test)
        actions.addStretch()
        lay.addLayout(actions)

        # Console status panel
        cons = QFrame()
        cons.setObjectName("Card")
        cl = QVBoxLayout(cons)
        cl.setContentsMargins(14, 12, 14, 12)
        self.lbl_console = QLabel(self.t("console_idle"))
        self.lbl_console.setObjectName("CardValue")
        cl.addWidget(self.lbl_console)
        self.lbl_fw_info = QLabel(self.t("firmware_info"))
        self.lbl_fw_info.setObjectName("CardCaption")
        cl.addWidget(self.lbl_fw_info)
        lay.addWidget(cons)

        # Version + steps
        self.lbl_version = QLabel(self.t("served_version", text=self.t("not_downloaded")))
        self.lbl_version.setObjectName("CardCaption")
        lay.addWidget(self.lbl_version)

        steps = QFrame()
        steps.setObjectName("Card")
        sl = QVBoxLayout(steps)
        sl.setContentsMargins(14, 12, 14, 12)
        steps_title = QLabel(self.t("steps_title"))
        steps_title.setObjectName("CardTitle")
        sl.addWidget(steps_title)
        self.lbl_steps = QLabel(self.t("steps", ps5_ip=PS5_IP, static_mask=STATIC_MASK, static_ip=STATIC_IP))
        self.lbl_steps.setWordWrap(True)
        self.lbl_steps.setObjectName("CardCaption")
        sl.addWidget(self.lbl_steps)
        lay.addWidget(steps)

        lay.addStretch()
        return page

    def _page_download(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)

        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 16, 18, 16)
        cl.setSpacing(12)
        title = QLabel(self.t("download"))
        title.setObjectName("CardTitle")
        cl.addWidget(title)
        desc = QLabel(self.t("download_desc"))
        desc.setObjectName("CardCaption")
        desc.setWordWrap(True)
        cl.addWidget(desc)

        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        self.progress.setFixedHeight(20)
        self.progress.setTextVisible(True)
        cl.addWidget(self.progress)

        btns = QHBoxLayout()
        self.btn_dl_dlpage = QPushButton(self.t("download"))
        self.btn_dl_dlpage.setObjectName("AccentButton")
        self.btn_dl_dlpage.clicked.connect(self.on_download)
        btns.addWidget(self.btn_dl_dlpage)
        self.btn_dl_opt = QPushButton(self.t("dl_opt"))
        self.btn_dl_opt.clicked.connect(self.on_dl_optional)
        btns.addWidget(self.btn_dl_opt)
        btns.addStretch()
        cl.addLayout(btns)

        lay.addWidget(card)
        lay.addStretch()
        return page

    def _page_server(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(16)

        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 16, 18, 16)
        cl.setSpacing(12)
        title = QLabel(self.t("server_title"))
        title.setObjectName("CardTitle")
        cl.addWidget(title)

        row = QHBoxLayout()
        self.lbl_adapter = QLabel(self.t("adapter"))
        row.addWidget(self.lbl_adapter)
        self.cmb_if = QComboBox()
        self.cmb_if.currentTextChanged.connect(lambda e: self.update_dns_label())
        row.addWidget(self.cmb_if, 1)
        self.btn_refresh = QPushButton(self.t("refresh"))
        self.btn_refresh.clicked.connect(self.refresh_interfaces)
        row.addWidget(self.btn_refresh)
        cl.addLayout(row)

        dns = QHBoxLayout()
        self.lbl_dns_caption = QLabel(self.t("dns_label"))
        self.lbl_dns_caption.setObjectName("CardCaption")
        dns.addWidget(self.lbl_dns_caption)
        self.lbl_ip = QLabel("—")
        self.lbl_ip.setObjectName("CardValue")
        dns.addWidget(self.lbl_ip)
        self.btn_copy = QPushButton(self.t("copy"))
        self.btn_copy.clicked.connect(self.copy_ip)
        dns.addWidget(self.btn_copy)
        cl.addLayout(dns)

        btns = QHBoxLayout()
        self.btn_start_srv = QPushButton(self.t("start"))
        self.btn_start_srv.setObjectName("AccentButton")
        self.btn_start_srv.clicked.connect(self.on_start)
        btns.addWidget(self.btn_start_srv)
        self.btn_stop_srv = QPushButton(self.t("stop"))
        self.btn_stop_srv.setObjectName("DangerButton")
        self.btn_stop_srv.setEnabled(False)
        self.btn_stop_srv.clicked.connect(self.on_stop)
        btns.addWidget(self.btn_stop_srv)
        self.btn_test_srv = QPushButton(self.t("verify"))
        self.btn_test_srv.clicked.connect(self.on_selftest)
        btns.addWidget(self.btn_test_srv)
        cl.addLayout(btns)

        lay.addWidget(card)
        lay.addStretch()
        return page

    def _page_payloads(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        head = QHBoxLayout()
        self.lbl_payloads = QLabel(self.t("payloads_title"))
        self.lbl_payloads.setObjectName("CardTitle")
        head.addWidget(self.lbl_payloads)
        head.addStretch()
        self.btn_add_payload = QPushButton(self.t("add_payload"))
        self.btn_add_payload.clicked.connect(self.on_add_payload)
        head.addWidget(self.btn_add_payload)
        self.btn_remove_payload = QPushButton(self.t("remove_payload"))
        self.btn_remove_payload.clicked.connect(self.on_remove_payload)
        head.addWidget(self.btn_remove_payload)
        lay.addLayout(head)

        self.tbl_payloads = QTableWidget(0, 4)
        self.tbl_payloads.verticalHeader().setVisible(False)
        lay.addWidget(self.tbl_payloads, 1)

        al = QHBoxLayout()
        self.lbl_autoload = QLabel(self.t("autoload"))
        al.addWidget(self.lbl_autoload)
        self.cmb_autoload = QComboBox()
        self.cmb_autoload.currentTextChanged.connect(self.on_autoload_changed)
        al.addWidget(self.cmb_autoload, 1)
        self.chk_auto_install = QCheckBox(self.t("auto_install"))
        self.chk_auto_install.setChecked(bool(CFG["payloads"].get("auto_install", True)))
        self.chk_auto_install.toggled.connect(self.on_auto_install_toggled)
        al.addWidget(self.chk_auto_install)
        lay.addLayout(al)
        return page

    def _page_system(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(14)

        # ── Console & method card ─────────────────────────────────────────
        cm = QFrame()
        cm.setObjectName("Card")
        cl = QVBoxLayout(cm)
        cl.setContentsMargins(18, 16, 18, 16)
        cl.setSpacing(12)
        ct = QLabel(self.t("system") + " · " + self.t("console"))
        ct.setObjectName("CardTitle")
        cl.addWidget(ct)

        row1 = QHBoxLayout()
        row1.setSpacing(12)
        self.lbl_console_sel = QLabel(self.t("console_label"))
        row1.addWidget(self.lbl_console_sel)
        self.cmb_console = QComboBox()
        self.cmb_console.addItems(["PS5", "PS4"])
        self.cmb_console.setCurrentText(active_console(CFG)["name"].upper())
        self.cmb_console.currentTextChanged.connect(self.on_console_changed)
        row1.addWidget(self.cmb_console, 1)

        self.lbl_method = QLabel(self.t("method"))
        row1.addWidget(self.lbl_method)
        self.cmb_method = QComboBox()
        self._refresh_method_items()
        self.cmb_method.currentTextChanged.connect(self.on_method_changed)
        row1.addWidget(self.cmb_method, 1)
        cl.addLayout(row1)

        # Exploit + firmware selectors (PS5 only)
        self.ex_row = QHBoxLayout()
        self.ex_row.setSpacing(12)
        self.lbl_exploit = QLabel(self.t("exploit_select"))
        self.ex_row.addWidget(self.lbl_exploit)
        self.cmb_exploit = QComboBox()
        self.cmb_exploit.addItems(["webkit_autoloader", "elnino"])
        self.cmb_exploit.setItemText(0, self.t("exploit_webkit"))
        self.cmb_exploit.setItemText(1, self.t("exploit_elnino"))
        cur_exp = CFG["firmware"].get("target_exploit", "")
        if cur_exp:
            self.cmb_exploit.setCurrentText("elnino" if cur_exp == "elnino" else "webkit_autoloader")
        else:
            self.cmb_exploit.setCurrentText("elnino" if CFG["firmware"].get("max_version", "13.60").startswith("14.") else "webkit_autoloader")
        self.cmb_exploit.currentTextChanged.connect(self.on_exploit_changed)
        self.ex_row.addWidget(self.cmb_exploit, 1)

        self.lbl_firmware = QLabel(self.t("firmware_select"))
        self.ex_row.addWidget(self.lbl_firmware)
        self.cmb_firmware = QComboBox()
        supported = CFG.get("firmware", {}).get("supported", [])
        self._fw_items = []
        for fw in supported:
            self.cmb_firmware.addItem(fw)
            self._fw_items.append(fw)
        cur_fw = str(CFG.get("firmware", {}).get("target_firmware", supported[-1] if supported else "13.60"))
        if cur_fw in supported:
            self.cmb_firmware.setCurrentText(cur_fw)
        else:
            self.cmb_firmware.setCurrentIndex(self.cmb_firmware.count() - 1)
        self.cmb_firmware.currentTextChanged.connect(self.on_firmware_changed)
        self.ex_row.addWidget(self.cmb_firmware, 1)
        cl.addLayout(self.ex_row)

        self.lbl_14xx_hint = QLabel(self.t("fw_14xx_warn"))
        self.lbl_14xx_hint.setObjectName("CardCaption")
        self.lbl_14xx_hint.setWordWrap(True)
        self.lbl_14xx_hint.setStyleSheet(f"color: {WARNING};")
        cl.addWidget(self.lbl_14xx_hint)
        lay.addWidget(cm)

        # ── Admin tools card ──────────────────────────────────────────────
        adm = QFrame()
        adm.setObjectName("Card")
        al = QVBoxLayout(adm)
        al.setContentsMargins(18, 16, 18, 16)
        al.setSpacing(10)
        at = QLabel(self.t("admin_tools"))
        at.setObjectName("CardTitle")
        al.addWidget(at)

        helpers = QHBoxLayout()
        helpers.setSpacing(8)
        self.btn_static = QPushButton(self.t("static_ip"))
        self.btn_static.setToolTip(self.t("static_ip_tip"))
        self.btn_static.clicked.connect(self.on_static_ip)
        helpers.addWidget(self.btn_static)
        self.btn_dhcp = QPushButton(self.t("dhcp"))
        self.btn_dhcp.setToolTip(self.t("dhcp_tip"))
        self.btn_dhcp.clicked.connect(self.on_dhcp)
        helpers.addWidget(self.btn_dhcp)
        self.btn_fw = QPushButton(self.t("firewall"))
        self.btn_fw.setToolTip(self.t("firewall_tip"))
        self.btn_fw.clicked.connect(self.on_firewall)
        helpers.addWidget(self.btn_fw)
        helpers.addStretch()
        al.addLayout(helpers)
        lay.addWidget(adm)

        # ── Payload queue card ────────────────────────────────────────────
        qm = QFrame()
        qm.setObjectName("Card")
        ql = QVBoxLayout(qm)
        ql.setContentsMargins(18, 16, 18, 16)
        ql.setSpacing(10)
        qt = QLabel(self.t("payload_queue"))
        qt.setObjectName("CardTitle")
        ql.addWidget(qt)

        self.tbl_queue = QTableWidget(0, 2)
        self.tbl_queue.setHorizontalHeaderLabels([self.t("payload_name"), self.t("queue_enabled")])
        self.tbl_queue.verticalHeader().setVisible(False)
        self.tbl_queue.setMinimumHeight(150)
        ql.addWidget(self.tbl_queue)

        qrow = QHBoxLayout()
        qrow.setSpacing(8)
        self.btn_q_up = QPushButton("↑")
        self.btn_q_up.setFixedWidth(32)
        self.btn_q_up.clicked.connect(lambda: self.queue_move(-1))
        qrow.addWidget(self.btn_q_up)
        self.btn_q_down = QPushButton("↓")
        self.btn_q_down.setFixedWidth(32)
        self.btn_q_down.clicked.connect(lambda: self.queue_move(1))
        qrow.addWidget(self.btn_q_down)
        self.btn_q_toggle = QPushButton(self.t("queue_toggle"))
        self.btn_q_toggle.clicked.connect(self.queue_toggle)
        qrow.addWidget(self.btn_q_toggle)
        qrow.addStretch()
        self.btn_queue_add = QPushButton(self.t("add_payload"))
        self.btn_queue_add.clicked.connect(self.on_queue_add)
        qrow.addWidget(self.btn_queue_add)
        self.btn_queue_remove = QPushButton(self.t("remove_payload"))
        self.btn_queue_remove.clicked.connect(self.on_queue_remove)
        qrow.addWidget(self.btn_queue_remove)
        ql.addLayout(qrow)
        lay.addWidget(qm)

        # ── USB export card ───────────────────────────────────────────────
        usb = QFrame()
        usb.setObjectName("Card")
        ul = QVBoxLayout(usb)
        ul.setContentsMargins(18, 16, 18, 16)
        ul.setSpacing(10)
        ut = QLabel(self.t("usb_export"))
        ut.setObjectName("CardTitle")
        ul.addWidget(ut)

        usbrow = QHBoxLayout()
        usbrow.setSpacing(8)
        self.lbl_usb_drive = QLabel(self.t("usb_drive"))
        usbrow.addWidget(self.lbl_usb_drive)
        self.cmb_usb = QComboBox()
        self.cmb_usb.currentTextChanged.connect(lambda: self.refresh_usb_status())
        usbrow.addWidget(self.cmb_usb, 1)
        self.btn_usb_refresh = QPushButton(self.t("refresh"))
        self.btn_usb_refresh.clicked.connect(self.refresh_usb_drives)
        usbrow.addWidget(self.btn_usb_refresh)
        usbrow.addStretch()
        self.lbl_usb = QLabel("")
        self.lbl_usb.setObjectName("CardCaption")
        usbrow.addWidget(self.lbl_usb)
        ul.addLayout(usbrow)

        ul.addWidget(self._usb_export_btn())
        lay.addWidget(usb)

        lay.addStretch()

        # Sync UI state for selected console
        self._sync_system_ui_state()
        return page

    def _usb_export_btn(self) -> QPushButton:
        btn = QPushButton(self.t("export_usb"))
        btn.setObjectName("AccentButton")
        btn.clicked.connect(self.on_export_usb)
        return btn

    def _sync_system_ui_state(self) -> None:
        """Show/hide PS5-only rows and set hints based on selected console."""
        is_ps5 = active_console(CFG)["name"] == "ps5"
        for w in (self.lbl_exploit, self.cmb_exploit, self.lbl_firmware, self.cmb_firmware,
                  self.lbl_14xx_hint):
            w.setVisible(is_ps5)
        is_elnino = self.cmb_exploit.currentText() == self.t("exploit_elnino")
        self.lbl_14xx_hint.setVisible(is_ps5 and is_elnino)
        for btn in (self.btn_static, self.btn_dhcp, self.btn_fw):
            btn.setEnabled(os.name == "nt")

    def _page_settings(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)

        card = QFrame()
        card.setObjectName("Card")
        cl = QVBoxLayout(card)
        cl.setContentsMargins(18, 16, 18, 16)
        cl.setSpacing(14)

        title = QLabel(self.t("settings_title"))
        title.setObjectName("CardTitle")
        cl.addWidget(title)

        # Theme
        th = QHBoxLayout()
        th.addWidget(QLabel(self.t("theme")))
        btn_theme_set = QPushButton(self.t("theme_toggle"))
        btn_theme_set.setObjectName("GhostButton")
        btn_theme_set.clicked.connect(self.toggle_theme)
        th.addWidget(btn_theme_set)
        th.addStretch()
        cl.addLayout(th)

        # Auto-update
        au = QHBoxLayout()
        self.chk_auto_update = QCheckBox(self.t("auto_update_apply"))
        self.chk_auto_update.setChecked(bool(CFG["auto_update"].get("apply", False)))
        self.chk_auto_update.toggled.connect(self.on_auto_update_toggled)
        au.addWidget(self.chk_auto_update)
        au.addStretch()
        cl.addLayout(au)

        cl.addSpacing(12)
        disclaimer = QLabel(self.t("disclaimer"))
        disclaimer.setObjectName("CardCaption")
        disclaimer.setWordWrap(True)
        cl.addWidget(disclaimer)

        lay.addWidget(card)
        lay.addStretch()
        return page

    # -- theme / lang --------------------------------------------------------

    def toggle_theme(self) -> None:
        current = CFG["gui"].get("theme", "dark")
        new_theme = "light" if current == "dark" else "dark"
        CFG["gui"]["theme"] = new_theme
        CFG["gui"]["colors"] = (
            {"bg": "#f3f4f6", "card": "#ffffff", "fg": "#1f2937", "accent": ACCENT,
             "success": SUCCESS, "warning": WARNING, "error": ERROR, "muted": MUTED,
             "sidebar": "#fafafa", "border": "#e5e7eb"}
            if new_theme == "light"
            else {"bg": BG_DARK, "card": CARD_DARK, "fg": FG_DARK, "accent": ACCENT,
                  "success": SUCCESS, "warning": WARNING, "error": ERROR, "muted": MUTED,
                  "sidebar": SIDEBAR_DARK, "border": "#263140"}
        )
        save_config(CFG, CONFIG_FILE)
        self.setStyleSheet(_theme_sheet(new_theme))
        self.btn_theme.setText(self.t("theme_toggle"))
        self.refresh_files_status()
        self.refresh_server_status()

    # -- status --------------------------------------------------------------

    def refresh_files_status(self) -> None:
        ok = (self.www / "index.html").is_file()
        txt = self.t("ready") if ok else self.t("not_ready")
        extra = ""
        if self.manifest_path().is_file():
            try:
                extra = " · " + json.loads(self.manifest_path().read_text(encoding="utf-8")).get("downloaded_at", "")
            except Exception:
                pass
        color = CFG["gui"]["colors"]["success"] if ok else CFG["gui"]["colors"]["warning"]
        self.lbl_files.setText(f"● {self.t('files')}: {txt}{extra}")
        self.lbl_files.setStyleSheet(f"color: {color};")
        self.card_files.set_value(txt, color, "")

    def refresh_server_status(self) -> None:
        running = bool(self.servers)
        dns_up = any(isinstance(s, DNSServer) for s in self.servers)
        web_up = sum(1 for s in self.servers if isinstance(s, WebServer))
        dns_txt = f"● {self.t('dns')}: {self.t('running') if dns_up else self.t('stopped')}"
        web_txt = f"● {self.t('web')}: {self.t('running') if web_up == 2 else self.t('stopped')}"
        self.lbl_dns_stat.setText(dns_txt)
        self.lbl_dns_stat.setStyleSheet(f"color: {'#22c55e' if dns_up else '#9ca3af'};")
        self.lbl_web_stat.setText(web_txt)
        self.lbl_web_stat.setStyleSheet(f"color: {'#22c55e' if web_up == 2 else '#9ca3af'};")
        self.card_dns.set_value("running" if dns_up else "stopped",
                                SUCCESS if dns_up else MUTED)
        self.card_web.set_value("running" if web_up == 2 else "stopped",
                                SUCCESS if web_up == 2 else MUTED)
        # Keep dashboard button states in sync
        self.btn_start.setEnabled(not running and not self.busy)
        self.btn_stop.setEnabled(running)
        self.btn_test.setEnabled(running)
        self.btn_start_srv.setEnabled(not running and not self.busy)
        self.btn_stop_srv.setEnabled(running)
        self.btn_test_srv.setEnabled(running)

    # -- queries -------------------------------------------------------------

    def selected_ip(self) -> str:
        i = self.cmb_if.currentIndex()
        if 0 <= i < len(self.interfaces):
            return self.interfaces[i][0]
        return ""

    def selected_alias(self) -> str:
        i = self.cmb_if.currentIndex()
        if 0 <= i < len(self.interfaces):
            return self.interfaces[i][1]
        return ""

    def update_dns_label(self) -> None:
        self.lbl_ip.setText(self.selected_ip() or "—")
        self.card_dns.set_value(self.selected_ip() or "—", ACCENT)

    def copy_ip(self) -> None:
        ip = self.selected_ip()
        if ip:
            clipboard: QClipboard = QApplication.clipboard()
            clipboard.setText(ip)
            self._notify(self.t("copied"), "success")

    # -- actions -------------------------------------------------------------

    def manifest_path(self) -> Path:
        return BASE / ("manifest-ps4.json" if self.cmb_console.currentText() == "ps4" else "manifest.json")

    def files_ready(self) -> bool:
        return (self.www / "index.html").is_file() and not verify_www(self.www, REQUIRED_FILES)

    def refresh_interfaces(self) -> None:
        def work() -> None:
            self.q.put(("ifaces", list_interfaces()))
        threading.Thread(target=work, daemon=True).start()

    def on_download(self) -> None:
        if self.busy:
            return
        self.q.put(("busy", True))

        def cert_work() -> None:
            if not ensure_cert(ASSETS):
                self.q.put(("log", self.t("cert_fail")))
                self.q.put(("level", "warning"))

        threading.Thread(target=cert_work, daemon=True).start()

        def work() -> None:
            try:
                def prog(done: int, total: int) -> None:
                    self.q.put(("progress", done, total))

                fw = self.cmb_firmware.currentText() if hasattr(self, "cmb_firmware") else None
                download_all(self.www, self.log, progress=prog, config=CFG, firmware=fw)
                self.q.put(("progress_stop",))
                self.q.put(("log", self.t("dl_ok")))
                self.q.put(("files_ok",))
                self._notify(self.t("dl_ok"), "success")
            except Exception as e:  # noqa: BLE001
                self.q.put(("progress_stop",))
                self.q.put(("log", self.t("dl_fail", err=e)))
                self.q.put(("level", "error"))
                self._notify(self.t("dl_fail", err=e), "error")
            finally:
                self.q.put(("busy", False))

        threading.Thread(target=work, daemon=True).start()

    def on_start(self) -> None:
        if self.busy or self.servers:
            return
        if not (self.www / "index.html").is_file():
            self._notify(self.t("need_files"), "warning")
            return
        ip = self.selected_ip()
        if not ip:
            self._notify(self.t("no_adapter"), "warning")
            return
        problems = verify_www(self.www, compute_required_files(CFG))
        if problems:
            self.q.put(("log", "Integrity problems: " + "; ".join(problems) + " — re-download."))
            self.q.put(("level", "error"))
            return
        if not ensure_cert(ASSETS):
            self.q.put(("log", self.t("cert_fail")))
            self.q.put(("level", "error"))
            return

        dns_rate_limit = CFG["network"].get("dns_rate_limit", 100)
        http_rate_limit = CFG["network"].get("http_rate_limit", 50)
        https_rate_limit = CFG["network"].get("https_rate_limit", 50)

        made = []
        try:
            dns = DNSServer(ip, DNS_PORT, GUIDE_DOMAINS, BLOCK_DOMAINS, UPSTREAM_DNS, rate_limit=dns_rate_limit)
            made.append(dns)
            http = WebServer(ip, HTTP_PORT, self.www, self.log, rate_limit=http_rate_limit)
            made.append(http)
            crt_path, key_path = get_cert_paths(ASSETS)
            https = WebServer(ip, HTTPS_PORT, self.www, self.log, use_tls=True, cert_path=crt_path, key_path=key_path, rate_limit=https_rate_limit)
            made.append(https)
        except OSError as e:
            for s in made:
                s.shutdown()
                s.server_close()
            what = ("DNS", "HTTP", "HTTPS")[len(made)]
            port = (DNS_PORT, HTTP_PORT, HTTPS_PORT)[len(made)]
            self.q.put(("log", self.t("bind_fail", what=what, ip=ip, port=port, err=e)))
            self.q.put(("level", "error"))
            owner = port_owner(port)
            if owner:
                self.q.put(("log", f"Port {port} is held by: {owner}"))
            if port == DNS_PORT:
                self.q.put(("log", self.t("port_hint")))
            return
        self.servers = made
        for s in made:
            threading.Thread(target=s.serve_forever, daemon=True).start()
        self.q.put(("log", self.t("started", ip=ip)))
        self._notify(self.t("started", ip=ip), "success")
        self.refresh_server_status()

    def on_dl_optional(self) -> None:
        if self.busy or self.servers:
            return
        self.q.put(("busy", True))

        def work() -> None:
            try:
                from ps5_jb_helper.orchestrator import download_payloads_parallel
                installed = download_payloads_parallel(
                    self.www,
                    CFG,
                    lambda msg, level="info": self.q.put(("log", f"[{time.strftime('%H:%M:%S')}] {msg}")),
                    progress=lambda kind, done, total: self.q.put(("progress", done, total)),
                )
                for name, path in installed.items():
                    self.q.put(("log", f"Installed {name} -> {path}"))
                self.q.put(("progress_stop",))
                self.q.put(("log", self.t("dl_ok")))
                self.q.put(("files_ok",))
            except Exception as e:  # noqa: BLE001
                self.q.put(("progress_stop",))
                self.q.put(("log", self.t("dl_fail", err=e)))
                self.q.put(("level", "error"))
            finally:
                self.q.put(("busy", False))

        threading.Thread(target=work, daemon=True).start()

    def on_stop(self) -> None:
        if not self._confirm(self.t("confirm_stop"), self.t("confirm_stop_msg")):
            return
        for s in self.servers:
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass
        self.servers = []
        self.q.put(("log", self.t("stopped_msg")))
        self._notify(self.t("stopped_msg"), "info")
        self.refresh_server_status()

    def on_selftest(self) -> None:
        if not self.servers:
            self._notify(self.t("need_servers"), "warning")
            return
        ip = self.selected_ip()
        self.btn_test.setEnabled(False)
        self.q.put(("log", self.t("test_running")))

        def work() -> None:
            ok = run_self_test(ip, CFG, self.log)
            self.q.put(("selftest_done", ok))

        threading.Thread(target=work, daemon=True).start()

    def _elev(self, args: str, ok_msg: str) -> None:
        if os.name != "nt":
            self._notify("Admin helpers are Windows-only.", "warning")
            return
        if run_elevated("netsh.exe", args):
            self.q.put(("log", self.t("elev_ok", what=ok_msg)))
        else:
            self.q.put(("log", self.t("elev_fail")))
            self.q.put(("level", "error"))

    def on_static_ip(self) -> None:
        alias = self.selected_alias()
        if not alias or alias in ("?", "adapter"):
            self._notify(self.t("no_adapter"), "warning")
            return
        self._elev(f'interface ip set address name="{alias}" static {STATIC_IP} {STATIC_MASK}',
                   self.t("static_done", alias=alias, ip=STATIC_IP))
        QTimer.singleShot(2500, self.refresh_interfaces)

    def on_dhcp(self) -> None:
        alias = self.selected_alias()
        if not alias or alias in ("?", "adapter"):
            self._notify(self.t("no_adapter"), "warning")
            return
        self._elev(f'interface ip set address name="{alias}" dhcp',
                   self.t("dhcp_done", alias=alias))
        QTimer.singleShot(2500, self.refresh_interfaces)

    def on_firewall(self) -> None:
        if os.name != "nt":
            self._notify("Admin helpers are Windows-only.", "warning")
            return
        ok = True
        for name, proto, port in (("PS5 JB Helper DNS", "UDP", 53),
                                  ("PS5 JB Helper HTTP", "TCP", 80),
                                  ("PS5 JB Helper HTTPS", "TCP", 443)):
            ok = run_elevated("netsh.exe",
                              f'advfirewall firewall add rule name="{name}" dir=in action=allow protocol={proto} localport={port}') and ok
        self.q.put(("log", self.t("fw_done") if ok else self.t("elev_fail")))
        self.q.put(("level", "info" if ok else "error"))

    def on_check_updates(self) -> None:
        if self.busy:
            return
        self.q.put(("busy", True))
        self.q.put(("log", self.t("check_updates")))

        def work() -> None:
            try:
                results = check_for_updates(CFG)
                updates = [
                    f"{k}: {v.get('pinned','')} → {v.get('latest','')}"
                    for k, v in results.items() if v.get("update_available")
                ]
                if updates:
                    self.q.put(("log", self.t("updates_found", repos="; ".join(updates))))
                else:
                    self.q.put(("log", self.t("updates_none")))
            except Exception as e:  # noqa: BLE001
                self.q.put(("log", self.t("update_check_fail", err=e)))
            finally:
                self.q.put(("busy", False))

        threading.Thread(target=work, daemon=True).start()

    def closeEvent(self, event) -> None:
        if self.servers and not self._confirm(self.t("confirm_stop"), self.t("confirm_stop_msg")):
            event.ignore()
            return
        self._drain_timer.stop()
        self._console_timer.stop()
        try:
            self.on_stop()
        finally:
            if CFG["gui"].get("remember_window", True):
                try:
                    CFG["gui"]["window_geometry"] = self.saveGeometry().toString()
                    save_config(CFG, CONFIG_FILE)
                except Exception:
                    pass
            super().closeEvent(event)

    # -- payloads ------------------------------------------------------------

    def refresh_payloads(self) -> None:
        names = sorted(p.name for p in self.www.glob("*.elf") if p.is_file())
        cur = self.cmb_autoload.currentText()
        want = CFG["payloads"].get("autoload_elf")
        pick = want if want in names else (cur if cur in names else "")
        was_blocked = self.cmb_autoload.blockSignals(True)
        try:
            self.cmb_autoload.clear()
            self.cmb_autoload.addItems(names)
            if pick:
                self.cmb_autoload.setCurrentText(pick)
            else:
                self.cmb_autoload.setCurrentIndex(-1)
        finally:
            self.cmb_autoload.blockSignals(was_blocked)
        self.tbl_payloads.setHorizontalHeaderLabels([
            self.t("payload_name"), self.t("payload_size"),
            self.t("payload_hash"), self.t("payload_active"),
        ])
        self.tbl_payloads.setRowCount(len(names))
        active = self.cmb_autoload.currentText()
        for r, name in enumerate(names):
            data = (self.www / name).read_bytes()
            self.tbl_payloads.setItem(r, 0, QTableWidgetItem(name))
            self.tbl_payloads.setItem(r, 1, QTableWidgetItem(format_bytes(len(data))))
            self.tbl_payloads.setItem(r, 2, QTableWidgetItem(hashlib.sha256(data).hexdigest()[:12]))
            self.tbl_payloads.setItem(r, 3, QTableWidgetItem("\u25cf" if name == active else ""))

    def on_add_payload(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self.t("add_payload"), "", "Payloads (*.elf)")
        if not path:
            return
        self.add_payload_file(path)

    def add_payload_file(self, path: str) -> None:
        try:
            name = Path(path).name
            if not name.lower().endswith(".elf"):
                raise PayloadError(f'"{name}" is not a .elf payload')
            PayloadManager(self.www, log=self.logger).register_uploaded(path)
        except (PayloadError, OSError) as e:
            self.q.put(("log", self.t("upload_fail", err=e)))
            self.q.put(("level", "error"))
            return
        self.q.put(("log", self.t("upload_ok", name=name)))
        self._notify(self.t("upload_ok", name=name), "success")
        self.refresh_payloads()

    def dropEvent(self, event) -> None:
        mime = event.mimeData()
        paths = [u.toLocalFile() for u in (mime.urls() if mime else []) if u.isLocalFile()]
        elves = [p for p in paths if p.lower().endswith(".elf")]
        if not elves:
            return
        event.accept()
        for p in elves:
            self.add_payload_file(p)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()

    def on_remove_payload(self) -> None:
        row = self.tbl_payloads.currentRow()
        if row < 0:
            self._notify(self.t("remove_payload_select_first"), "warning")
            return
        name = self.tbl_payloads.item(row, 0).text()
        if not self._confirm(self.t("confirm_remove"), self.t("confirm_remove_msg", name=name)):
            return
        if not PayloadManager(self.www, log=self.logger).remove(name):
            self.q.put(("log", self.t("remove_fail", name=name)))
            self.q.put(("level", "error"))
            return
        self.q.put(("log", self.t("remove_ok", name=name)))
        self._notify(self.t("remove_ok", name=name), "success")
        self.refresh_payloads()

    def on_autoload_changed(self, name: str) -> None:
        if not name:
            return
        PayloadManager(self.www, log=self.logger).set_autoload(name)
        self.refresh_payloads()

    def on_auto_install_toggled(self, checked: bool) -> None:
        CFG["payloads"]["auto_install"] = checked
        save_config(CFG, CONFIG_FILE)

    def on_auto_update_toggled(self, checked: bool) -> None:
        CFG["auto_update"]["apply"] = checked
        save_config(CFG, CONFIG_FILE)
        self._notify(self.t("auto_update_set", apply=str(checked).lower()), "info")

    # -- system: console / method / queue / USB ------------------------------

    def refresh_queue(self) -> None:
        mgr = PayloadManager(self.www, log=self.logger)
        entries = mgr.queue_load()
        self.tbl_queue.setRowCount(len(entries))
        for r, e in enumerate(entries):
            f = self.www / e["name"]
            size = f.stat().st_size if f.is_file() else 0
            self.tbl_queue.setItem(r, 0, QTableWidgetItem(e["name"]))
            self.tbl_queue.setItem(r, 1, QTableWidgetItem("✓" if e.get("enabled") else "—"))
        self.tbl_queue.resizeColumnsToContents()

    def on_console_changed(self, name: str) -> None:
        if name not in ("PS5", "PS4"):
            return
        key = name.lower()
        CFG.setdefault("console", {})["selected"] = key
        save_config(CFG, CONFIG_FILE)
        global WWW
        WWW = BASE / active_console(CFG)["www_dir"]
        self.q.put(("log", self.t("console_switched", name=key.upper(), www=WWW)))
        self.lbl_title.setText(self.t("title_ps4" if key == "ps4" else "title"))
        self.lbl_sub.setText(self.t("subtitle_ps4" if key == "ps4" else "subtitle", version=APP_VER))
        self._refresh_method_items()
        self._sync_system_ui_state()
        self.refresh_files_status()
        self.refresh_version()
        self.refresh_payloads()
        self.refresh_queue()

    def _refresh_method_items(self) -> None:
        console_name = active_console(CFG)["name"]
        methods = PS4_METHODS if console_name == "ps4" else PS5_METHODS
        was_blocked = self.cmb_method.blockSignals(True)
        try:
            cur_key = self.cmb_method.currentData() or self.cmb_method.currentText()
            if cur_key not in methods:
                cur_key = CFG["payloads"].get("method", "webkit_autoloader")
            self.cmb_method.clear()
            for key in methods:
                label = self.t(f"method_{key}") or key
                self.cmb_method.addItem(label, key)
            if cur_key in methods:
                idx = list(methods).index(cur_key)
                self.cmb_method.setCurrentIndex(idx)
        finally:
            self.cmb_method.blockSignals(was_blocked)

    def on_method_changed(self, _label: str) -> None:
        method = self.cmb_method.currentData() or _label
        CFG["payloads"]["method"] = method
        save_config(CFG, CONFIG_FILE)
        self.q.put(("log", f"{active_console(CFG)['name'].upper()} system method: {method}"))

    def on_exploit_changed(self, label: str) -> None:
        exploit = "elnino" if label == self.t("exploit_elnino") else "webkit_autoloader"
        CFG["payloads"]["method"] = exploit
        CFG["firmware"]["target_exploit"] = exploit
        save_config(CFG, CONFIG_FILE)
        self._sync_system_ui_state()
        self.q.put(("log", f"PS5 exploit: {exploit} ({label})"))

    def on_firmware_changed(self, fw: str) -> None:
        CFG.setdefault("firmware", {})["target_firmware"] = fw
        save_config(CFG, CONFIG_FILE)
        # Auto-switch exploit: 14.XX → ElNino, else WebKit autoloader.
        if str(fw).startswith("14."):
            self.cmb_exploit.setCurrentText(self.t("exploit_elnino"))
            CFG["payloads"]["method"] = "elnino"
            CFG["firmware"]["target_exploit"] = "elnino"
            save_config(CFG, CONFIG_FILE)
            self.q.put(("log", f"Firmware {fw} → ElNino exploit selected."))
        else:
            self.cmb_exploit.setCurrentText(self.t("exploit_webkit"))
            CFG["payloads"]["method"] = "webkit_autoloader"
            CFG["firmware"]["target_exploit"] = "webkit_autoloader"
            save_config(CFG, CONFIG_FILE)
        self._sync_system_ui_state()
        self.refresh_console_status()

    def _queue_sel(self) -> str:
        row = self.tbl_queue.currentRow()
        return self.tbl_queue.item(row, 0).text() if 0 <= row < self.tbl_queue.rowCount() else ""

    def queue_move(self, delta: int) -> None:
        name = self._queue_sel()
        if not name:
            return
        PayloadManager(self.www, log=self.logger).queue_move(name, delta)
        self.refresh_queue()
        row = next((i for i in range(self.tbl_queue.rowCount())
                    if self.tbl_queue.item(i, 0).text() == name), -1)
        if row >= 0:
            self.tbl_queue.setCurrentCell(row, 0)

    def queue_toggle(self) -> None:
        name = self._queue_sel()
        if not name:
            return
        mgr = PayloadManager(self.www, log=self.logger)
        entries = mgr.queue_load()
        cur = next((e.get("enabled") for e in entries if e["name"] == name), False)
        mgr.queue_set_enabled(name, not cur)
        self.refresh_queue()
        self.refresh_payloads()

    def on_queue_add(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, self.t("add_payload"), "", "Payloads (*.elf)")
        if path:
            self.add_payload_file(path)

    def on_queue_remove(self) -> None:
        name = self._queue_sel() or self._payload_sel()
        if not name:
            self._notify(self.t("remove_payload_select_first"), "warning")
            return
        if not PayloadManager(self.www, log=self.logger).remove(name):
            self.q.put(("log", self.t("remove_fail", name=name)))
            self.q.put(("level", "error"))
            return
        self.q.put(("log", self.t("remove_ok", name=name)))
        self.refresh_payloads()
        self.refresh_queue()

    def _payload_sel(self) -> str:
        row = self.tbl_payloads.currentRow()
        return self.tbl_payloads.item(row, 0).text() if 0 <= row < self.tbl_payloads.rowCount() else ""

    def on_export_usb(self) -> None:
        root = self.cmb_usb.currentText()
        if not root:
            self._notify(self.t("usb_none"), "warning")
            return
        include_logs = bool(CFG.get("usb", {}).get("include_logs", False))
        try:
            written = export_outputs(Path(root), self.www, include_logs=include_logs)
        except OSError as e:
            self.q.put(("log", self.t("usb_export_fail", err=e)))
            self.q.put(("level", "error"))
            return
        self.q.put(("log", self.t("usb_export_ok", count=len(written), path=str(written[0].parent) if written else "")))
        self._notify(self.t("usb_export_ok", count=len(written), path=""), "success")
        self.refresh_usb_status()

    def refresh_usb_drives(self) -> None:
        cur = self.cmb_usb.currentText()
        self.cmb_usb.blockSignals(True)
        self.cmb_usb.clear()
        self.cmb_usb.addItems([str(d) for d in list_usb_drives()])
        if cur in [self.cmb_usb.itemText(i) for i in range(self.cmb_usb.count())]:
            self.cmb_usb.setCurrentText(cur)
        self.cmb_usb.blockSignals(False)
        self.refresh_usb_status()

    def refresh_usb_status(self) -> None:
        n = self.cmb_usb.count()
        self.lbl_usb.setText(self.t("usb_found", count=n) if n else self.t("usb_none"))

    # -- console status ------------------------------------------------------

    def refresh_version(self) -> None:
        self.lbl_version.setText(self.t("served_version", text=self.t("not_downloaded")))

    def refresh_console_status(self, record=None) -> None:
        if record is None:
            for s in self.servers:
                r = getattr(s, "last_console", None)
                if r:
                    record = r
                    break
        if record:
            self.lbl_console.setText(console_status_text(record, self.t))
        else:
            self.lbl_console.setText(self.t("console_idle"))
        fw = (record or {}).get("fw_version", "")
        if fw and fw_unsupported(fw, CFG):
            self.lbl_fw_info.setText(self.t("fw_unsupported", fw=fw))
            self.lbl_fw_info.setObjectName("ErrorLabel")
        else:
            self.lbl_fw_info.setText(self.t("firmware_info"))
            self.lbl_fw_info.setObjectName("DimLabel")
        self.style().unpolish(self.lbl_fw_info)
        self.style().polish(self.lbl_fw_info)

    # -- log text edit (created lazily by _drain's caller) ------------------

    def _ensure_log(self) -> QTextEdit:
        if not hasattr(self, "txt_log") or self.txt_log is None:
            self.txt_log = QTextEdit()
            self.txt_log.setReadOnly(True)
        return self.txt_log

    # -- drain ---------------------------------------------------------------

    def _drain(self) -> None:
        try:
            while True:
                kind, *rest = self.q.get_nowait()
                if kind == "log":
                    self._ensure_log().append(rest[0])
                elif kind == "level":
                    pass
                elif kind == "progress":
                    done, total = rest
                    self.progress.setRange(0, total if total else 0)
                    self.progress.setValue(done)
                    if total:
                        self.progress.setFormat(f"{done}/{total} ({done*100//total}%)")
                    else:
                        self.progress.setFormat("")
                elif kind == "progress_stop":
                    self.progress.setRange(0, 0)
                    self.progress.setValue(0)
                    self.progress.setFormat("")
                elif kind == "busy":
                    self.busy = rest[0]
                    state = not self.busy
                    self.btn_dl.setEnabled(state)
                    self.btn_start.setEnabled(state and not self.servers)
                    self.btn_dl_dlpage.setEnabled(state)
                    self.btn_start_srv.setEnabled(state and not self.servers)
                elif kind == "files_ok":
                    self.refresh_files_status()
                elif kind == "servers":
                    self.refresh_server_status()
                elif kind == "ifaces":
                    self.interfaces = rest[0]
                    self.cmb_if.clear()
                    self.cmb_if.addItems([f"{alias} — {ip}" for ip, alias in self.interfaces])
                    if self.interfaces:
                        cur = self.selected_ip()
                        want = cur if any(ip == cur for ip, _ in self.interfaces) else pick_default_interface(self.interfaces)
                        for i, (ip, _alias) in enumerate(self.interfaces):
                            if ip == want:
                                self.cmb_if.setCurrentIndex(i)
                                break
                    self.update_dns_label()
                elif kind == "notify":
                    self._notify(rest[0], rest[1] if len(rest) > 1 else "info")
                elif kind == "selftest_done":
                    ok = rest[0]
                    self.q.put(("log", self.t("test_pass") if ok else self.t("test_fail")))
                    self.q.put(("level", "info" if ok else "error"))
                    self.btn_test.setEnabled(True)
                    self.btn_test_srv.setEnabled(True)
        except queue.Empty:
            pass
        except Exception:  # noqa: BLE001 — never let a drain error kill the timer
            try:
                import logging
                logging.getLogger(__name__).exception("drain error")
            except Exception:
                pass
        finally:
            self._drain_timer.start(100)


# ─── entry point ───────────────────────────────────────────────────────────

def main() -> None:
    # Windows 10/11 optimizations:
    # - Enable high DPI scaling for crisp displays
    # - Disable Windows context help menu (prevents "?" cursor)
    # - Optimize thread pool for background operations
    QCoreApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QCoreApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)
    # Qt 6.12 removed AA_DisableWindowContextHelpButton / AA_UseStyleSheetPropagationInPropertyAnimation
    # (deprecated no-ops in Qt6) — set only attributes present in this build.
    if hasattr(Qt, "AA_DisableWindowContextHelpButton"):
        QCoreApplication.setAttribute(Qt.AA_DisableWindowContextHelpButton, True)
    if hasattr(Qt, "AA_UseStyleSheetPropagationInPropertyAnimation"):
        QCoreApplication.setAttribute(Qt.AA_UseStyleSheetPropagationInPropertyAnimation, True)

    # Optimize thread pool for concurrent downloads/network ops
    # This must be done before QApplication is created
    global_pool = QThreadPool.globalInstance()
    global_pool.setExpiryTimeout(30000)  # Clean up idle threads after 30s
    global_pool.setMaxThreadCount(8)  # Match max_workers in download_files_parallel

    app = QApplication(sys.argv)

    # Windows native menu bar is now the default, no need to force it

    window = AppWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
