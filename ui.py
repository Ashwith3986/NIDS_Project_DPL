import sys
import threading
import time
from datetime import datetime
from collections import deque
from queue import Queue
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget,
    QVBoxLayout, QHBoxLayout, QGridLayout,
    QPushButton, QLabel, QTableWidget,
    QTableWidgetItem, QTabWidget, QLineEdit,
    QCheckBox, QComboBox, QSystemTrayIcon,
    QMenu, QAction, QHeaderView, QFrame,
    QScrollArea, QSpinBox, QDoubleSpinBox,
    QMessageBox, QSplitter, QFileDialog
)
from PyQt5.QtCore import (
    Qt, QTimer, pyqtSignal, QObject,
    QThread, pyqtSlot
)
from PyQt5.QtGui import (
    QColor, QPalette, QFont, QIcon,
    QPainter, QPixmap
)
import shared

# ── Dark theme colors ─────────────────────────
BG_DARK  = '#0a0c14'
BG_PANEL = '#0f1225'
BG_CARD  = '#1a1d2e'
ACCENT   = '#60a5fa'
GREEN    = '#34d399'
RED      = '#f87171'
AMBER    = '#fbbf24'
PURPLE   = '#a78bfa'
BORDER   = '#1e2a45'
TEXT_PRI = '#e2e8f0'
TEXT_SEC = '#6b7280'

STYLE = f"""
QMainWindow, QWidget {{ background-color: {BG_DARK}; color: {TEXT_PRI}; font-family: 'Segoe UI', Arial, sans-serif; font-size: 13px; }}
QTabWidget::pane {{ border: 1px solid {BORDER}; background: {BG_PANEL}; border-radius: 8px; }}
QTabBar::tab {{ background: {BG_DARK}; color: {TEXT_SEC}; padding: 10px 20px; border: 1px solid {BORDER}; border-bottom: none; border-radius: 6px 6px 0 0; margin-right: 2px; }}
QTabBar::tab:selected {{ background: {BG_PANEL}; color: {ACCENT}; border-bottom: 2px solid {ACCENT}; }}
QPushButton {{ background: {BG_CARD}; color: {TEXT_PRI}; border: 1px solid {BORDER}; border-radius: 8px; padding: 8px 16px; font-size: 13px; }}
QPushButton:hover {{ background: {BORDER}; border-color: {ACCENT}; }}
QPushButton:pressed {{ background: {BG_DARK}; }}
QPushButton#startBtn {{ background: #0d2a1a; color: {GREEN}; border-color: #1a4731; font-weight: bold; font-size: 14px; padding: 12px 24px; }}
QPushButton#startBtn:hover {{ background: #1a4731; }}
QPushButton#stopBtn {{ background: #2d1515; color: {RED}; border-color: #742a2a; font-weight: bold; font-size: 14px; padding: 12px 24px; }}
QPushButton#stopBtn:hover {{ background: #742a2a; }}
QPushButton#refreshBtn {{ background: #0d1f3c; color: {ACCENT}; border-color: #1e3a5f; font-weight: bold; font-size: 14px; padding: 12px 24px; }}
QPushButton#refreshBtn:hover {{ background: #1e3a5f; }}
QTableWidget {{ background: {BG_PANEL}; color: {TEXT_PRI}; border: 1px solid {BORDER}; border-radius: 8px; gridline-color: {BORDER}; }}
QTableWidget::item {{ padding: 6px; border-bottom: 1px solid {BORDER}; }}
QTableWidget::item:selected {{ background: {BG_CARD}; color: {ACCENT}; }}
QHeaderView::section {{ background: {BG_CARD}; color: {TEXT_SEC}; padding: 8px; border: none; border-bottom: 1px solid {BORDER}; font-size: 11px; letter-spacing: 0.5px; }}
QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox {{ background: {BG_CARD}; color: {TEXT_PRI}; border: 1px solid {BORDER}; border-radius: 6px; padding: 8px 12px; }}
QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {{ border-color: {ACCENT}; }}
QComboBox::drop-down {{ border: none; }}
QComboBox QAbstractItemView {{ background: {BG_CARD}; color: {TEXT_PRI}; border: 1px solid {BORDER}; selection-background-color: {BORDER}; }}
QCheckBox {{ color: {TEXT_PRI}; spacing: 8px; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {BORDER}; border-radius: 4px; background: {BG_CARD}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}
QScrollBar:vertical {{ background: {BG_DARK}; width: 6px; border-radius: 3px; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 3px; }}
QLabel#sectionTitle {{ font-size: 11px; color: {TEXT_SEC}; letter-spacing: 0.8px; font-weight: bold; padding: 4px 0; }}
"""

packet_queue = shared.packet_queue
stop_event = threading.Event()
DASHBOARD_STARTED = False 

class Signals(QObject):
    update_stats  = pyqtSignal(dict)
    new_alert     = pyqtSignal(dict)
    status_change = pyqtSignal(str, str)
    start_ready   = pyqtSignal(list)
    start_failed  = pyqtSignal(str)

signals = Signals()

class StatCard(QFrame):
    def __init__(self, label, value='0', color=ACCENT, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"QFrame {{ background: {BG_PANEL}; border: 1px solid {BORDER}; border-top: 3px solid {color}; border-radius: 12px; }}")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet(f"color: {color}; font-size: 28px; font-weight: bold; border: none; background: transparent;")
        self.value_label.setAlignment(Qt.AlignCenter)
        self.desc_label = QLabel(label.upper())
        self.desc_label.setStyleSheet(f"color: {TEXT_SEC}; font-size: 11px; letter-spacing: 0.5px; border: none; background: transparent;")
        self.desc_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.value_label)
        layout.addWidget(self.desc_label)

    def update_value(self, val):
        self.value_label.setText(str(val))

class HomeTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.running = False
        self.nids_threads = []
        self._build_ui()
        signals.start_ready.connect(self._on_start_ready)
        signals.start_failed.connect(self._on_start_failed)

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)

        self.status_banner = QLabel("Deep Defender is stopped — press Start to begin")
        self.status_banner.setStyleSheet(f"background: #160d0d; color: {RED}; border: 1px solid #742a2a; border-radius: 10px; padding: 12px 20px; font-size: 14px;")
        self.status_banner.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.status_banner)

        btn_row = QHBoxLayout()
        self.start_btn = QPushButton("Start Deep Defender")
        self.start_btn.setObjectName('startBtn')
        self.start_btn.clicked.connect(self.start_nids)
        self.stop_btn = QPushButton("Stop Deep Defender")
        self.stop_btn.setObjectName('stopBtn')
        self.stop_btn.clicked.connect(self.stop_nids)
        self.stop_btn.setEnabled(False)
        
        self.refresh_btn = QPushButton("Force Refresh")
        self.refresh_btn.setObjectName('refreshBtn')
        self.refresh_btn.clicked.connect(self.force_refresh)
        
        self.dash_btn = QPushButton("Open Dashboard")
        self.dash_btn.clicked.connect(self.open_dashboard)
        
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addWidget(self.refresh_btn)
        btn_row.addWidget(self.dash_btn)
        layout.addLayout(btn_row)

        cards_layout = QGridLayout()
        cards_layout.setSpacing(12)
        self.card_total   = StatCard('Total Packets', '0', ACCENT)
        self.card_normal  = StatCard('Normal', '0', GREEN)
        self.card_attack  = StatCard('Attacks', '0', RED)
        self.card_blocked = StatCard('Blocked IPs', '0', PURPLE)
        self.card_skipped = StatCard('Skipped', '0', AMBER)
        cards_layout.addWidget(self.card_total,   0, 0)
        cards_layout.addWidget(self.card_normal,  0, 1)
        cards_layout.addWidget(self.card_attack,  0, 2)
        cards_layout.addWidget(self.card_blocked, 0, 3)
        cards_layout.addWidget(self.card_skipped, 0, 4)
        layout.addLayout(cards_layout)

        feed_header = QHBoxLayout()
        feed_title = QLabel("LIVE PACKET FEED")
        feed_title.setObjectName('sectionTitle')
        feed_header.addWidget(feed_title)
        feed_header.addStretch()
        self.show_all_check = QCheckBox('Show all packets')
        self.show_all_check.setChecked(True)
        feed_header.addWidget(self.show_all_check)
        clear_btn = QPushButton('Clear')
        clear_btn.setFixedWidth(70)
        clear_btn.clicked.connect(self.clear_feed)
        feed_header.addWidget(clear_btn)
        layout.addLayout(feed_header)

        self.feed_table = QTableWidget(0, 7)
        self.feed_table.setHorizontalHeaderLabels(['Time', 'Status', 'Confidence', 'Protocol', 'Source IP', 'Destination IP', 'Size'])
        hh = self.feed_table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.Stretch)
        hh.setSectionResizeMode(5, QHeaderView.Stretch)
        self.feed_table.verticalHeader().setVisible(False)
        self.feed_table.setAlternatingRowColors(True)
        self.feed_table.setStyleSheet(f'alternate-background-color: #12152a;')
        layout.addWidget(self.feed_table)

        self.pkt_count_label = QLabel('0 packets displayed')
        self.pkt_count_label.setStyleSheet(f'color: {TEXT_SEC}; font-size: 11px;')
        layout.addWidget(self.pkt_count_label)

    def start_nids(self):
        self.start_btn.setEnabled(False)
        self.status_banner.setText("Loading Deep Defender models & starting capture...")
        self.status_banner.setStyleSheet(f"background: #0d1f3c; color: {ACCENT}; border: 1px solid #1e3a5f; border-radius: 10px; padding: 12px 20px; font-size: 14px;")

        def _boot():
            try:
                import dashboard as _dash
                import detect as _detect
                global DASHBOARD_STARTED
                _detect._stop_event.clear()
                _detect.STOP_SNIFF = False
                shared._stop_event.clear()
                stop_event.clear()

                with shared.stats_lock:
                    shared.stats.update({'total': 0, 'normal': 0, 'attack': 0, 'skipped': 0, 'blocked': 0})

                while not shared.packet_queue.empty():
                    try:
                        shared.packet_queue.get_nowait()
                    except Exception:
                        break

                if not DASHBOARD_STARTED:
                    dash_t = threading.Thread(target=_dash.run_dashboard, daemon=True)
                    dash_t.start()
                    DASHBOARD_STARTED = True

                threads = _dash.run_nids_all_interfaces()
                signals.start_ready.emit(threads)
            except Exception as e:
                signals.start_failed.emit(str(e))

        threading.Thread(target=_boot, daemon=True).start()

    @pyqtSlot(list)
    def _on_start_ready(self, threads):
        self.nids_threads = threads
        self.running = True
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.status_banner.setText("Deep Defender is running — replaying CICIDS2018 dataset traffic")
        self.status_banner.setStyleSheet(f"background: #0d2a1a; color: {GREEN}; border: 1px solid #1a4731; border-radius: 10px; padding: 12px 20px; font-size: 14px;")
        signals.status_change.emit('running', GREEN)

    @pyqtSlot(str)
    def _on_start_failed(self, err):
        self.running = False
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_banner.setText("Deep Defender failed to start")
        self.status_banner.setStyleSheet(f"background: #160d0d; color: {RED}; border: 1px solid #742a2a; border-radius: 10px; padding: 12px 20px; font-size: 14px;")
        QMessageBox.critical(self, 'Error', f'Failed to start:\n{err}')

    def stop_nids(self):
        try:
            import detect as _detect
            _detect._stop_event.set()
            _detect.STOP_SNIFF = True
        except Exception:
            pass
        shared._stop_event.set()
        stop_event.set()
        self.running = False
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_banner.setText("Deep Defender is stopped")
        self.status_banner.setStyleSheet(f"background: #160d0d; color: {RED}; border: 1px solid #742a2a; border-radius: 10px; padding: 12px 20px;")
        signals.status_change.emit('stopped', RED)

    def force_refresh(self):
        main_window = self.window()
        if hasattr(main_window, 'refresh'): main_window.refresh()

    def open_dashboard(self):
        import webbrowser
        webbrowser.open('http://localhost:8080')

    def update_stats(self, data):
        self.card_total.update_value(data.get('total', 0))
        self.card_normal.update_value(data.get('normal', 0))
        self.card_attack.update_value(data.get('attack', 0))
        self.card_blocked.update_value(data.get('blocked', 0))
        self.card_skipped.update_value(data.get('skipped', 0))

    def add_feed_row(self, pkt_data):
        status = pkt_data.get('status', 'Normal')
        if not self.show_all_check.isChecked() and status == 'Normal': return
        if self.feed_table.rowCount() >= 500: self.feed_table.removeRow(0)
        row = self.feed_table.rowCount()
        self.feed_table.insertRow(row)
        confidence = pkt_data.get('confidence', 0)
        
        row_color = QColor(RED) if status == 'ATTACK' else QColor(GREEN)
        
        if confidence >= 0.85: conf_color = QColor('#ff2222')
        elif confidence >= 0.50: conf_color = QColor(AMBER)
        else: conf_color = QColor(GREEN)
        
        values = [pkt_data.get('time', ''), status, f"{confidence:.3f}", pkt_data.get('protocol', ''), pkt_data.get('src_ip', 'N/A'), pkt_data.get('dst_ip', 'N/A'), str(pkt_data.get('pkt_len', 0)) + 'B']
        colors = [row_color, row_color, conf_color, QColor(ACCENT), QColor(TEXT_PRI), QColor(TEXT_SEC), QColor(TEXT_SEC)]
        
        for col, (val, clr) in enumerate(zip(values, colors)):
            item = QTableWidgetItem(val)
            item.setForeground(clr)
            item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable)
            self.feed_table.setItem(row, col, item)
        self.feed_table.scrollToBottom()
        self.pkt_count_label.setText(f'{self.feed_table.rowCount()} packets displayed')

    def clear_feed(self):
        self.feed_table.setRowCount(0)
        self.pkt_count_label.setText('0 packets displayed')

class AlertsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_alerts = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        top_row = QHBoxLayout()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText('Search alerts...')
        self.search_box.textChanged.connect(self.filter_alerts)
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(['All', 'ATTACK', 'BLOCKED'])
        self.filter_combo.currentTextChanged.connect(self.filter_alerts)
        export_btn = QPushButton('Export CSV')
        export_btn.clicked.connect(self.export_csv)
        top_row.addWidget(self.search_box)
        top_row.addWidget(self.filter_combo)
        top_row.addWidget(export_btn)
        layout.addLayout(top_row)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['Time', 'Attack Type', 'Source IP', 'Confidence', 'Blocked'])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)
        self.count_label = QLabel('0 alerts total')
        layout.addWidget(self.count_label)

    def add_alert(self, alert_data):
        self.all_alerts.insert(0, alert_data)
        self.filter_alerts()
        self.count_label.setText(f'{len(self.all_alerts)} alerts total')

    def filter_alerts(self):
        search = self.search_box.text().lower()
        ftype = self.filter_combo.currentText()
        filtered = []
        for a in self.all_alerts:
            if ftype == 'BLOCKED' and not a.get('blocked'):
                continue
            if ftype == 'ATTACK' and a.get('blocked'):
                continue
            if search and not (
                search in a.get('message', '').lower()
                or search in a.get('src_ip', '').lower()
                or search in a.get('attack_type', '').lower()
            ):
                continue
            filtered.append(a)

        self.table.setRowCount(0)
        for a in filtered:
            row = self.table.rowCount()
            self.table.insertRow(row)
            conf_val = float(a.get('confidence', 0.0))
            conf_str = f"{conf_val:.2f}"
            clr = QColor(RED) if conf_val > 0.5 else QColor(AMBER)
            blocked_str = 'Yes' if a.get('blocked') else 'No'
            items = [
                a.get('time', ''),
                a.get('attack_type', 'INTRUSION DETECTED'),
                a.get('src_ip', 'unknown'),
                conf_str,
                blocked_str,
            ]
            for col, val in enumerate(items):
                item = QTableWidgetItem(val)
                item.setForeground(clr)
                item.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable)
                self.table.setItem(row, col, item)

    def export_csv(self):
        import csv
        path, _ = QFileDialog.getSaveFileName(self, 'Save CSV', '', 'CSV (*.csv)')
        if path:
            with open(path, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(['Time', 'Attack Type', 'Source IP', 'Confidence', 'Blocked', 'Message'])
                for a in self.all_alerts:
                    writer.writerow([
                        a.get('time', ''),
                        a.get('attack_type', 'INTRUSION DETECTED'),
                        a.get('src_ip', ''),
                        f"{float(a.get('confidence', 0.0)):.2f}",
                        'Yes' if a.get('blocked') else 'No',
                        a.get('message', ''),
                    ])

class BlockedTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._known_ips = set()
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        top_row = QHBoxLayout()
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText('Manual IP Block...')
        block_btn = QPushButton('Block IP')
        block_btn.clicked.connect(self.manual_block)
        top_row.addWidget(self.ip_input)
        top_row.addWidget(block_btn)
        layout.addLayout(top_row)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(['IP Address', 'Time', 'Action'])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)

    def add_blocked_ip(self, ip):
        if ip in self._known_ips:
            return
        self._known_ips.add(ip)
        row = self.table.rowCount()
        self.table.insertRow(row)
        self.table.setItem(row, 0, QTableWidgetItem(ip))
        self.table.setItem(row, 1, QTableWidgetItem(datetime.now().strftime('%H:%M:%S')))
        btn = QPushButton('Unblock')
        btn.clicked.connect(lambda _, addr=ip: self.unblock_row(addr))
        self.table.setCellWidget(row, 2, btn)

    def sync_blocked_ips(self, ips):
        for ip in ips:
            if ip not in self._known_ips:
                self.add_blocked_ip(ip)

    def unblock_row(self, ip):
        try:
            import detect as _detect
            _detect.unblock_ip(ip)
            import dashboard as _dash
            with _dash.data_lock:
                if ip in _dash.dashboard_data['blocked_ips']:
                    _dash.dashboard_data['blocked_ips'].remove(ip)
        except Exception as e:
            QMessageBox.warning(self, 'Unblock Error', f'Could not unblock {ip}:\n{e}')
            return
        self._known_ips.discard(ip)
        for row in range(self.table.rowCount()):
            item = self.table.item(row, 0)
            if item and item.text() == ip:
                self.table.removeRow(row)
                break

    def manual_block(self):
        ip = self.ip_input.text().strip()
        if ip:
            import detect as _detect
            ok = _detect.block_ip(ip)
            if ok:
                self.add_blocked_ip(ip)
                self.ip_input.clear()
            else:
                QMessageBox.warning(
                    self,
                    'Block Failed',
                    f'Could not block "{ip}". Ensure it is a valid non-local IP and run as Administrator for Windows Firewall rules.'
                )

class ModelTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        arch_frame = QFrame()
        arch_frame.setStyleSheet(f'background: {BG_PANEL}; border: 1px solid {BORDER}; border-radius: 12px;')
        arch_layout = QVBoxLayout(arch_frame)
        title = QLabel('ARCHITECTURE SUMMARY')
        title.setObjectName('sectionTitle')
        arch_layout.addWidget(title)

        items = [
            ('Architecture', 'Weighted Bagging Ensemble (ANN+CNN+Pipeline)'),
            ('Training Device', 'NVIDIA GeForce RTX 5050 (8GB VRAM)'),
            ('Dataset', 'CICIDS2018 (77-Feature Flow Vector)'),
            ('Ensemble Count', '6 Combined Models (3 ANN + 2 CNN + 1 Pipeline)'),
            ('Acceleration', 'TensorFlow DirectML (GPU)'),
        ]
        for lbl, val in items:
            arch_layout.addWidget(QLabel(f"{lbl}: {val}"))
        layout.addWidget(arch_frame)
        layout.addStretch()

class SettingsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(10)
        layout.setContentsMargins(20, 20, 20, 20)
        title = QLabel('DETECTION & BLOCKING SETTINGS')
        title.setObjectName('sectionTitle')
        layout.addWidget(title)

        layout.addWidget(QLabel('Alert Threshold (0.05 – 0.99):'))
        self.thresh_spin = QDoubleSpinBox()
        self.thresh_spin.setRange(0.05, 0.99)
        self.thresh_spin.setSingleStep(0.05)
        self.thresh_spin.setDecimals(2)
        self.thresh_spin.setValue(0.50)
        layout.addWidget(self.thresh_spin)

        layout.addWidget(QLabel('Auto-Block Threshold (0.10 – 0.99):'))
        self.block_thresh_spin = QDoubleSpinBox()
        self.block_thresh_spin.setRange(0.10, 0.99)
        self.block_thresh_spin.setSingleStep(0.05)
        self.block_thresh_spin.setDecimals(2)
        self.block_thresh_spin.setValue(0.75)
        layout.addWidget(self.block_thresh_spin)

        self.enable_block_check = QCheckBox('Enable automatic Windows Firewall IP blocking')
        self.enable_block_check.setChecked(True)
        layout.addWidget(self.enable_block_check)

        self.apply_btn = QPushButton('Apply Settings')
        self.apply_btn.clicked.connect(self.apply_settings)
        layout.addWidget(self.apply_btn)
        layout.addStretch()

    def apply_settings(self):
        import detect as _detect
        _detect.THRESHOLD = self.thresh_spin.value()
        _detect.BLOCK_THRESHOLD = self.block_thresh_spin.value()
        _detect.ENABLE_BLOCKING = self.enable_block_check.isChecked()
        QMessageBox.information(self, 'Success', 'Settings Updated.')

class NIDSMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('Deep Defender NIDS')
        self.setMinimumSize(1200, 750)
        self.setStyleSheet(STYLE)
        self._setup_ui()
        self._setup_tray()
        self._setup_timer()

    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        
        self.tabs = QTabWidget()
        self.home_tab = HomeTab()
        self.alerts_tab = AlertsTab()
        self.blocked_tab = BlockedTab()
        self.model_tab = ModelTab()
        self.settings_tab = SettingsTab()
        
        self.tabs.addTab(self.home_tab, 'Home')
        self.tabs.addTab(self.alerts_tab, 'Alerts')
        self.tabs.addTab(self.blocked_tab, 'Blocked IPs')
        self.tabs.addTab(self.model_tab, 'Model Info')
        self.tabs.addTab(self.settings_tab, 'Settings')
        main_layout.addWidget(self.tabs)

        signals.update_stats.connect(self.home_tab.update_stats)

    def _setup_tray(self):
        self.tray = QSystemTrayIcon(self)
        px = QPixmap(16, 16)
        px.fill(QColor(ACCENT))
        self.tray.setIcon(QIcon(px))
        tray_menu = QMenu(self)
        show_action = QAction('Show Deep Defender', self)
        show_action.triggered.connect(self._restore_window)
        quit_action = QAction('Stop & Quit', self)
        quit_action.triggered.connect(self.quit_app)
        tray_menu.addAction(show_action)
        tray_menu.addAction(quit_action)
        self.tray.setContextMenu(tray_menu)
        self.tray.activated.connect(self._on_tray_activated)
        self.tray.show()

    def _restore_window(self):
        self.showNormal()
        self.activateWindow()

    def _on_tray_activated(self, reason):
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            self._restore_window()

    def quit_app(self):
        self.home_tab.stop_nids()
        try:
            import detect as _detect
            _detect.unblock_all()
        except Exception:
            pass
        self.tray.hide()
        QApplication.quit()

    def _setup_timer(self):
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(100)

    # 🟢 RECTIFIED: Master Refresh with Confidence Gate 🟢
    def refresh(self):
        if not self.home_tab.running:
            return

        try:
            with shared.stats_lock:
                data = {k: shared.stats[k] for k in ['total', 'normal', 'attack', 'skipped', 'blocked']}
            signals.update_stats.emit(data)
        except Exception:
            pass

        try:
            if 'detect' in sys.modules:
                _detect = sys.modules['detect']
                with _detect._state_lock:
                    ips = list(_detect.blocked_ips)
                self.blocked_tab.sync_blocked_ips(ips)
        except Exception:
            pass

        try:
            processed = 0
            while not packet_queue.empty() and processed < 30:
                pkt = packet_queue.get_nowait()
                self.home_tab.add_feed_row(pkt)

                status = pkt.get('status')
                confidence = pkt.get('confidence', 0.0)

                if status == 'ATTACK' and confidence > 0.30:
                    atk_type = pkt.get('attack_type', 'INTRUSION DETECTED')
                    is_blocked = bool(pkt.get('blocked', False))
                    self.alerts_tab.add_alert({
                        'time': pkt['time'],
                        'attack_type': atk_type,
                        'confidence': confidence,
                        'blocked': is_blocked,
                        'message': f"{atk_type} | Confidence: {confidence:.2f}",
                        'src_ip': pkt['src_ip'],
                    })
                processed += 1
        except Exception:
            pass

    def closeEvent(self, event):
        reply = QMessageBox.question(
            self,
            'Deep Defender',
            'Minimize to system tray or quit Deep Defender?\n(Yes = Minimize to Tray, No = Stop & Quit)',
            QMessageBox.Yes | QMessageBox.No | QMessageBox.Cancel,
            QMessageBox.Yes,
        )
        if reply == QMessageBox.Yes:
            event.ignore()
            self.hide()
            self.tray.showMessage('Deep Defender', 'Running in background. Right-click tray icon to Quit.', QSystemTrayIcon.Information, 2000)
        elif reply == QMessageBox.No:
            event.accept()
            self.quit_app()
        else:
            event.ignore()

def main():
    app = QApplication(sys.argv)
    window = NIDSMainWindow()
    window.show()
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()