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
QMainWindow, QWidget {{
    background-color: {BG_DARK};
    color: {TEXT_PRI};
    font-family: 'Segoe UI', Arial, sans-serif;
    font-size: 13px;
}}
QTabWidget::pane {{
    border: 1px solid {BORDER};
    background: {BG_PANEL};
    border-radius: 8px;
}}
QTabBar::tab {{
    background: {BG_DARK};
    color: {TEXT_SEC};
    padding: 10px 20px;
    border: 1px solid {BORDER};
    border-bottom: none;
    border-radius: 6px 6px 0 0;
    margin-right: 2px;
}}
QTabBar::tab:selected {{
    background: {BG_PANEL};
    color: {ACCENT};
    border-bottom: 2px solid {ACCENT};
}}
QPushButton {{
    background: {BG_CARD};
    color: {TEXT_PRI};
    border: 1px solid {BORDER};
    border-radius: 8px;
    padding: 8px 16px;
    font-size: 13px;
}}
QPushButton:hover {{
    background: {BORDER};
    border-color: {ACCENT};
}}
QPushButton:pressed {{ background: {BG_DARK}; }}
QPushButton#startBtn {{
    background: #0d2a1a;
    color: {GREEN};
    border-color: #1a4731;
    font-weight: bold;
    font-size: 14px;
    padding: 12px 24px;
}}
QPushButton#startBtn:hover {{ background: #1a4731; }}
QPushButton#stopBtn {{
    background: #2d1515;
    color: {RED};
    border-color: #742a2a;
    font-weight: bold;
    font-size: 14px;
    padding: 12px 24px;
}}
QPushButton#stopBtn:hover {{ background: #742a2a; }}
QTableWidget {{
    background: {BG_PANEL};
    color: {TEXT_PRI};
    border: 1px solid {BORDER};
    border-radius: 8px;
    gridline-color: {BORDER};
}}
QTableWidget::item {{
    padding: 6px;
    border-bottom: 1px solid {BORDER};
}}
QTableWidget::item:selected {{
    background: {BG_CARD};
    color: {ACCENT};
}}
QHeaderView::section {{
    background: {BG_CARD};
    color: {TEXT_SEC};
    padding: 8px;
    border: none;
    border-bottom: 1px solid {BORDER};
    font-size: 11px;
    letter-spacing: 0.5px;
}}
QLineEdit, QSpinBox, QDoubleSpinBox {{
    background: {BG_CARD};
    color: {TEXT_PRI};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 8px 12px;
}}
QLineEdit:focus, QSpinBox:focus,
QDoubleSpinBox:focus {{ border-color: {ACCENT}; }}
QComboBox {{
    background: {BG_CARD};
    color: {TEXT_PRI};
    border: 1px solid {BORDER};
    border-radius: 6px;
    padding: 8px 12px;
}}
QComboBox::drop-down {{ border: none; }}
QComboBox QAbstractItemView {{
    background: {BG_CARD};
    color: {TEXT_PRI};
    border: 1px solid {BORDER};
    selection-background-color: {BORDER};
}}
QCheckBox {{ color: {TEXT_PRI}; spacing: 8px; }}
QCheckBox::indicator {{
    width: 16px; height: 16px;
    border: 1px solid {BORDER};
    border-radius: 4px;
    background: {BG_CARD};
}}
QCheckBox::indicator:checked {{
    background: {ACCENT};
    border-color: {ACCENT};
}}
QScrollBar:vertical {{
    background: {BG_DARK};
    width: 6px;
    border-radius: 3px;
}}
QScrollBar::handle:vertical {{
    background: {BORDER};
    border-radius: 3px;
}}
QLabel#sectionTitle {{
    font-size: 11px;
    color: {TEXT_SEC};
    letter-spacing: 0.8px;
    font-weight: bold;
    padding: 4px 0;
}}
"""

# ── Global packet queue ───────────────────────
import shared
packet_queue = shared.packet_queue

# ── Signal bridge ─────────────────────────────
class Signals(QObject):
    update_stats  = pyqtSignal(dict)
    new_alert     = pyqtSignal(dict)
    status_change = pyqtSignal(str, str)

signals = Signals()

# ── Stat card widget ──────────────────────────
class StatCard(QFrame):
    def __init__(self, label, value='0',
                 color=ACCENT, parent=None):
        super().__init__(parent)
        self.setStyleSheet(f"""
            QFrame {{
                background: {BG_PANEL};
                border: 1px solid {BORDER};
                border-top: 3px solid {color};
                border-radius: 12px;
            }}
        """)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet(
            f"color: {color}; font-size: 28px;"
            f"font-weight: bold; border: none;"
            f"background: transparent;")
        self.value_label.setAlignment(Qt.AlignCenter)
        self.desc_label = QLabel(label.upper())
        self.desc_label.setStyleSheet(
            f"color: {TEXT_SEC}; font-size: 11px;"
            f"letter-spacing: 0.5px; border: none;"
            f"background: transparent;")
        self.desc_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.value_label)
        layout.addWidget(self.desc_label)

    def update_value(self, val):
        self.value_label.setText(str(val))

# ── Home tab ──────────────────────────────────
class HomeTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.running = False
        self.nids_threads = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)

        self.status_banner = QLabel(
            "NIDS is stopped — press Start to begin")
        self.status_banner.setStyleSheet(
            f"background: #160d0d; color: {RED};"
            f"border: 1px solid #742a2a;"
            f"border-radius: 10px;"
            f"padding: 12px 20px; font-size: 14px;")
        self.status_banner.setAlignment(
            Qt.AlignCenter)
        layout.addWidget(self.status_banner)

        btn_row = QHBoxLayout()
        self.start_btn = QPushButton("Start NIDS")
        self.start_btn.setObjectName('startBtn')
        self.start_btn.clicked.connect(
            self.start_nids)
        self.stop_btn = QPushButton("Stop NIDS")
        self.stop_btn.setObjectName('stopBtn')
        self.stop_btn.clicked.connect(self.stop_nids)
        self.stop_btn.setEnabled(False)
        self.dash_btn = QPushButton(
            "Open Dashboard in Browser")
        self.dash_btn.clicked.connect(
            self.open_dashboard)
        btn_row.addWidget(self.start_btn)
        btn_row.addWidget(self.stop_btn)
        btn_row.addWidget(self.dash_btn)
        layout.addLayout(btn_row)

        cards_layout = QGridLayout()
        cards_layout.setSpacing(12)
        self.card_total   = StatCard(
            'Total Packets', '0', ACCENT)
        self.card_normal  = StatCard(
            'Normal', '0', GREEN)
        self.card_attack  = StatCard(
            'Attacks', '0', RED)
        self.card_blocked = StatCard(
            'Blocked IPs', '0', PURPLE)
        self.card_skipped = StatCard(
            'Skipped', '0', AMBER)
        cards_layout.addWidget(
            self.card_total,   0, 0)
        cards_layout.addWidget(
            self.card_normal,  0, 1)
        cards_layout.addWidget(
            self.card_attack,  0, 2)
        cards_layout.addWidget(
            self.card_blocked, 0, 3)
        cards_layout.addWidget(
            self.card_skipped, 0, 4)
        layout.addLayout(cards_layout)

        feed_header = QHBoxLayout()
        feed_title = QLabel("LIVE PACKET FEED")
        feed_title.setObjectName('sectionTitle')
        feed_header.addWidget(feed_title)
        feed_header.addStretch()
        self.show_all_check = QCheckBox(
            'Show all packets')
        self.show_all_check.setChecked(True)
        self.show_all_check.setToolTip(
            'Checked = all packets. '
            'Unchecked = attacks only.')
        feed_header.addWidget(self.show_all_check)
        clear_btn = QPushButton('Clear')
        clear_btn.setFixedWidth(70)
        clear_btn.clicked.connect(self.clear_feed)
        feed_header.addWidget(clear_btn)
        layout.addLayout(feed_header)

        self.feed_table = QTableWidget(0, 7)
        self.feed_table.setHorizontalHeaderLabels([
            'Time', 'Status', 'Confidence',
            'Protocol', 'Source IP',
            'Destination IP', 'Size'
        ])
        hh = self.feed_table.horizontalHeader()
        hh.setSectionResizeMode(
            0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(
            1, QHeaderView.Fixed)
        hh.setSectionResizeMode(
            2, QHeaderView.Fixed)
        hh.setSectionResizeMode(
            3, QHeaderView.Fixed)
        hh.setSectionResizeMode(
            4, QHeaderView.Stretch)
        hh.setSectionResizeMode(
            5, QHeaderView.Stretch)
        hh.setSectionResizeMode(
            6, QHeaderView.Fixed)
        self.feed_table.setColumnWidth(1, 80)
        self.feed_table.setColumnWidth(2, 90)
        self.feed_table.setColumnWidth(3, 80)
        self.feed_table.setColumnWidth(6, 70)
        self.feed_table.verticalHeader()\
            .setVisible(False)
        self.feed_table.verticalHeader()\
            .setDefaultSectionSize(28)
        self.feed_table.setAlternatingRowColors(True)
        self.feed_table.setStyleSheet(
            f'alternate-background-color: #12152a;')
        layout.addWidget(self.feed_table)

        self.pkt_count_label = QLabel(
            '0 packets displayed')
        self.pkt_count_label.setStyleSheet(
            f'color: {TEXT_SEC}; font-size: 11px;')
        layout.addWidget(self.pkt_count_label)

    def start_nids(self):
        try:
            import dashboard as _dash
            import detect as _detect

            # ── KEY FIX: Register queue ──────────
            # detect.py writes directly to this queue
            # No import of ui.py from detect.py needed

            # Start dashboard server
            dash_t = threading.Thread(
                target=_dash.run_dashboard,
                daemon=True)
            dash_t.start()

            # Start NIDS on all interfaces
            self.nids_threads = \
                _dash.run_nids_all_interfaces()

            self.running = True
            self.start_btn.setEnabled(False)
            self.stop_btn.setEnabled(True)
            self.status_banner.setText(
                "NIDS is running — "
                "monitoring all interfaces")
            self.status_banner.setStyleSheet(
                f"background: #0d2a1a;"
                f"color: {GREEN};"
                f"border: 1px solid #1a4731;"
                f"border-radius: 10px;"
                f"padding: 12px 20px;"
                f"font-size: 14px;")
            signals.status_change.emit(
                'running', GREEN)
        except Exception as e:
            QMessageBox.critical(
                self, 'Error',
                f'Failed to start NIDS:\n{e}')

    def stop_nids(self):
        self.running = False
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.status_banner.setText(
            "NIDS is stopped — "
            "press Start to begin")
        self.status_banner.setStyleSheet(
            f"background: #160d0d; color: {RED};"
            f"border: 1px solid #742a2a;"
            f"border-radius: 10px;"
            f"padding: 12px 20px; font-size: 14px;")
        signals.status_change.emit('stopped', RED)

    def open_dashboard(self):
        import webbrowser
        webbrowser.open('http://localhost:8080')

    def update_stats(self, data):
        self.card_total.update_value(
            data.get('total', 0))
        self.card_normal.update_value(
            data.get('normal', 0))
        self.card_attack.update_value(
            data.get('attack', 0))
        self.card_blocked.update_value(
            data.get('blocked', 0))
        self.card_skipped.update_value(
            data.get('skipped', 0))

    def add_feed_row(self, pkt_data):
        status = pkt_data.get('status', 'Normal')
        if not self.show_all_check.isChecked():
            if status == 'Normal':
                return
        if self.feed_table.rowCount() >= 500:
            self.feed_table.removeRow(0)
        row = self.feed_table.rowCount()
        self.feed_table.insertRow(row)
        confidence = pkt_data.get('confidence', 0)
        if status == 'ATTACK':
            row_color = QColor(RED)
            bg_color  = QColor('#1a0808')
        else:
            row_color = QColor(GREEN)
            bg_color  = None
        if confidence >= 0.95:
            conf_color = QColor('#ff2222')
        elif confidence >= 0.80:
            conf_color = QColor(RED)
        elif confidence >= 0.50:
            conf_color = QColor(AMBER)
        else:
            conf_color = QColor(GREEN)
        values = [
            pkt_data.get('time', ''),
            status,
            f"{confidence:.3f}",
            pkt_data.get('protocol', ''),
            pkt_data.get('src_ip', 'N/A'),
            pkt_data.get('dst_ip', 'N/A'),
            str(pkt_data.get('pkt_len', 0)) + 'B',
        ]
        colors = [
            row_color, row_color, conf_color,
            QColor(ACCENT), QColor(TEXT_PRI),
            QColor(TEXT_SEC), QColor(TEXT_SEC),
        ]
        for col, (val, clr) in enumerate(
                zip(values, colors)):
            item = QTableWidgetItem(val)
            item.setForeground(clr)
            item.setFlags(
                Qt.ItemIsEnabled |
                Qt.ItemIsSelectable)
            if bg_color and col < 2:
                item.setBackground(bg_color)
            self.feed_table.setItem(row, col, item)
        self.feed_table.scrollToBottom()
        self.pkt_count_label.setText(
            f'{self.feed_table.rowCount()} '
            f'packets displayed')

    def clear_feed(self):
        self.feed_table.setRowCount(0)
        self.pkt_count_label.setText(
            '0 packets displayed')

# ── Alerts tab ────────────────────────────────
class AlertsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.all_alerts = []
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)
        top_row = QHBoxLayout()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText(
            'Search alerts...')
        self.search_box.textChanged.connect(
            self.filter_alerts)
        self.filter_combo = QComboBox()
        self.filter_combo.addItems([
            'All', 'ATTACK', 'BLOCKED',
            'SYN FLOOD', 'ARP SPOOFING',
            'ICMP FLOOD', 'SSH BRUTE FORCE',
            'RDP ATTACK', 'DATABASE ATTACK',
        ])
        self.filter_combo.currentTextChanged.connect(
            self.filter_alerts)
        export_btn = QPushButton('Export CSV')
        export_btn.clicked.connect(self.export_csv)
        top_row.addWidget(self.search_box)
        top_row.addWidget(self.filter_combo)
        top_row.addWidget(export_btn)
        layout.addLayout(top_row)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels([
            'Time', 'Attack Type',
            'Source IP', 'Confidence', 'Blocked'
        ])
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(
            1, QHeaderView.Stretch)
        hh.setSectionResizeMode(
            0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(
            2, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(
            3, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(
            4, QHeaderView.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(
            QTableWidget.SelectRows)
        layout.addWidget(self.table)
        self.count_label = QLabel('0 alerts total')
        self.count_label.setStyleSheet(
            f'color: {TEXT_SEC}; font-size: 12px;')
        layout.addWidget(self.count_label)

    def add_alert(self, alert_data):
        self.all_alerts.insert(0, alert_data)
        self.filter_alerts()
        self.count_label.setText(
            f'{len(self.all_alerts)} alerts total')

    def filter_alerts(self):
        search   = self.search_box.text().lower()
        ftype    = self.filter_combo.currentText()
        filtered = []
        for a in self.all_alerts:
            msg = a.get('message', '').lower()
            if search and search not in msg \
                    and search not in \
                    a.get('src_ip', '').lower():
                continue
            if ftype == 'BLOCKED' and \
                    not a.get('blocked'):
                continue
            if ftype not in [
                    'All', 'ATTACK', 'BLOCKED'] \
                    and ftype.lower() not in msg:
                continue
            filtered.append(a)
        self.table.setRowCount(0)
        for a in filtered:
            row = self.table.rowCount()
            self.table.insertRow(row)
            blocked = a.get('blocked', False)
            color   = QColor(GREEN) if blocked \
                else QColor(RED)
            msg     = a.get('message', '')
            atype   = 'INTRUSION DETECTED'
            for t in [
                'SYN FLOOD', 'ARP SPOOFING',
                'ICMP FLOOD', 'SSH BRUTE',
                'RDP ATTACK', 'FTP ATTACK',
                'DATABASE ATTACK', 'XMAS SCAN',
                'NULL SCAN', 'FIN SCAN',
                'NETBIOS SCAN'
            ]:
                if t in msg.upper():
                    atype = t
                    break
            conf = '0.00'
            if 'Confidence:' in msg:
                try:
                    conf = msg.split(
                        'Confidence:')[1].split(
                        '|')[0].strip()
                except Exception:
                    pass
            items = [
                QTableWidgetItem(
                    a.get('time', '')),
                QTableWidgetItem(atype),
                QTableWidgetItem(
                    a.get('src_ip', 'unknown')),
                QTableWidgetItem(conf),
                QTableWidgetItem(
                    'Yes' if blocked else 'No'),
            ]
            for col, item in enumerate(items):
                item.setForeground(color)
                item.setFlags(
                    Qt.ItemIsEnabled |
                    Qt.ItemIsSelectable)
                self.table.setItem(row, col, item)

    def export_csv(self):
        if not self.all_alerts:
            QMessageBox.information(
                self, 'Export',
                'No alerts to export yet.')
            return
        import csv
        path, _ = QFileDialog.getSaveFileName(
            self, 'Save Alerts CSV',
            f'nids_alerts_'
            f'{datetime.now().strftime("%Y%m%d_%H%M%S")}'
            f'.csv',
            'CSV Files (*.csv)')
        if path:
            with open(path, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'Time', 'Source IP',
                    'Message', 'Blocked'])
                for a in self.all_alerts:
                    writer.writerow([
                        a.get('time', ''),
                        a.get('src_ip', ''),
                        a.get('message', ''),
                        'Yes' if a.get('blocked')
                        else 'No',
                    ])
            QMessageBox.information(
                self, 'Export',
                f'Saved to:\n{path}')

# ── Blocked IPs tab ───────────────────────────
class BlockedTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)
        top_row = QHBoxLayout()
        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText(
            'Enter IP address to block manually...')
        block_btn = QPushButton('Block IP')
        block_btn.setStyleSheet(
            f'background: #2d1515; color: {RED};'
            f'border: 1px solid #742a2a;'
            f'border-radius: 8px;'
            f'padding: 8px 16px;')
        block_btn.clicked.connect(self.manual_block)
        top_row.addWidget(self.ip_input)
        top_row.addWidget(block_btn)
        layout.addLayout(top_row)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels([
            'IP Address', 'Blocked At', 'Action'
        ])
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(
            0, QHeaderView.Stretch)
        hh.setSectionResizeMode(
            1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(
            2, QHeaderView.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        layout.addWidget(self.table)
        unblock_all_btn = QPushButton(
            'Unblock All IPs')
        unblock_all_btn.setStyleSheet(
            f'background: {BG_CARD};'
            f'color: {AMBER};'
            f'border: 1px solid {BORDER};'
            f'border-radius: 8px;'
            f'padding: 8px 16px;')
        unblock_all_btn.clicked.connect(
            self.unblock_all)
        layout.addWidget(unblock_all_btn)

    def add_blocked_ip(self, ip):
        for r in range(self.table.rowCount()):
            if self.table.item(r, 0) and \
                    self.table.item(
                        r, 0).text() == ip:
                return
        row = self.table.rowCount()
        self.table.insertRow(row)
        ip_item   = QTableWidgetItem(ip)
        time_item = QTableWidgetItem(
            datetime.now().strftime('%H:%M:%S'))
        ip_item.setForeground(QColor(RED))
        time_item.setForeground(QColor(TEXT_SEC))
        ip_item.setFlags(
            Qt.ItemIsEnabled | Qt.ItemIsSelectable)
        time_item.setFlags(
            Qt.ItemIsEnabled | Qt.ItemIsSelectable)
        unblock_btn = QPushButton('Unblock')
        unblock_btn.setStyleSheet(
            f'background: #0d2a1a; color: {GREEN};'
            f'border: 1px solid #1a4731;'
            f'border-radius: 6px;'
            f'padding: 3px 10px; font-size: 12px;')
        unblock_btn.clicked.connect(
            lambda _, i=ip: self.unblock_ip(i))
        self.table.setItem(row, 0, ip_item)
        self.table.setItem(row, 1, time_item)
        self.table.setCellWidget(
            row, 2, unblock_btn)

    def unblock_ip(self, ip):
        try:
            import detect as _detect
            _detect.unblock_ip(ip)
            for r in range(self.table.rowCount()):
                if self.table.item(r, 0) and \
                        self.table.item(
                            r, 0).text() == ip:
                    self.table.removeRow(r)
                    break
        except Exception as e:
            QMessageBox.warning(
                self, 'Error',
                f'Could not unblock {ip}:\n{e}')

    def manual_block(self):
        ip = self.ip_input.text().strip()
        if not ip:
            return
        try:
            import detect as _detect
            _detect.block_ip(ip)
            self.add_blocked_ip(ip)
            self.ip_input.clear()
        except Exception as e:
            QMessageBox.warning(
                self, 'Error',
                f'Could not block {ip}:\n{e}')

    def unblock_all(self):
        reply = QMessageBox.question(
            self, 'Confirm',
            'Unblock all blocked IPs?',
            QMessageBox.Yes | QMessageBox.No)
        if reply == QMessageBox.Yes:
            try:
                import detect as _detect
                _detect.unblock_all()
                self.table.setRowCount(0)
            except Exception as e:
                QMessageBox.warning(
                    self, 'Error', str(e))

# ── Model info tab ────────────────────────────
class ModelTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        layout.setContentsMargins(20, 20, 20, 20)

        arch_frame = QFrame()
        arch_frame.setStyleSheet(
            f'background: {BG_PANEL};'
            f'border: 1px solid {BORDER};'
            f'border-radius: 12px;')
        arch_layout = QVBoxLayout(arch_frame)
        arch_layout.setContentsMargins(
            16, 16, 16, 16)
        title = QLabel('ARCHITECTURE SUMMARY')
        title.setObjectName('sectionTitle')
        arch_layout.addWidget(title)

        info_grid = QGridLayout()
        info_grid.setSpacing(8)
        items = [
            ('Architecture',
             'CNN + ANN Pipeline'),
            ('Total models',
             '3 (ANN, CNN, Pipeline)'),
            ('Total layers',
             '39 layers combined'),
            ('ANN layers',
             '9 — Dense + BatchNorm + Dropout'),
            ('CNN layers',
             '12 — Conv1D + MaxPool + GlobalAvgPool'),
            ('Pipeline layers',
             '18 — CNN extracts, ANN classifies'),
            ('Ensemble weights',
             '20% ANN + 20% CNN + 60% Pipeline'),
            ('Alert threshold',
             '0.80 (80% confidence)'),
            ('Block threshold',
             '0.95 (95% confidence)'),
            ('Input features',
             '119 flow-level features'),
            ('Training data',   'CICIDS2017'),
            ('Framework',
             'TensorFlow 2.21 / Keras'),
        ]
        for row, (lbl, val) in enumerate(items):
            l = QLabel(lbl)
            l.setStyleSheet(
                f'color: {TEXT_SEC};'
                f'font-size: 12px;'
                f'background: transparent;'
                f'border: none;')
            v = QLabel(val)
            v.setStyleSheet(
                f'color: {PURPLE};'
                f'font-size: 12px;'
                f'background: transparent;'
                f'border: none;')
            info_grid.addWidget(l, row, 0)
            info_grid.addWidget(v, row, 1)
        arch_layout.addLayout(info_grid)
        layout.addWidget(arch_frame)

        plots_title = QLabel('EVALUATION PLOTS')
        plots_title.setObjectName('sectionTitle')
        layout.addWidget(plots_title)

        plots_row = QHBoxLayout()
        plot_files = [
            ('Confusion Matrix\n(Ensemble)',
             'plots/cm_ensemble.png'),
            ('ROC Curves\n(All Models)',
             'plots/roc_curves.png'),
            ('Training History\n(ANN)',
             'plots/history_ann.png'),
            ('Training History\n(Pipeline)',
             'plots/history_pipeline.png'),
        ]
        for name, path in plot_files:
            btn = QPushButton(name)
            btn.setStyleSheet(
                f'background: {BG_CARD};'
                f'color: {ACCENT};'
                f'border: 1px solid {BORDER};'
                f'border-radius: 8px;'
                f'padding: 12px; font-size: 12px;')
            btn.clicked.connect(
                lambda _, p=path:
                self.open_plot(p))
            plots_row.addWidget(btn)
        layout.addLayout(plots_row)
        layout.addStretch()

    def open_plot(self, path):
        import os
        abs_path = os.path.join(
            os.path.dirname(
                os.path.abspath(__file__)),
            path)
        if os.path.exists(abs_path):
            try:
                os.startfile(abs_path)
            except Exception:
                import subprocess
                subprocess.Popen(
                    ['explorer', abs_path])
        else:
            QMessageBox.information(
                self, 'Plots not ready yet',
                f'Run train.py first to generate '
                f'evaluation plots.\n\n'
                f'Steps:\n'
                f'1. Click train.py in Spyder\n'
                f'2. Press F5\n'
                f'3. Wait for ALL MODELS SAVED\n'
                f'4. Click this button again\n\n'
                f'Expected: {path}')

# ── Settings tab ──────────────────────────────
class SettingsTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        layout.setContentsMargins(20, 20, 20, 20)

        thresh_frame = QFrame()
        thresh_frame.setStyleSheet(
            f'background: {BG_PANEL};'
            f'border: 1px solid {BORDER};'
            f'border-radius: 12px;')
        tf = QVBoxLayout(thresh_frame)
        tf.setContentsMargins(16, 16, 16, 16)
        tf.addWidget(
            self._section('DETECTION THRESHOLDS'))
        r1 = QHBoxLayout()
        r1.addWidget(
            QLabel('Alert threshold (0-1):'))
        self.thresh_spin = QDoubleSpinBox()
        self.thresh_spin.setRange(0.1, 1.0)
        self.thresh_spin.setSingleStep(0.05)
        self.thresh_spin.setValue(0.80)
        self.thresh_spin.setDecimals(2)
        r1.addWidget(self.thresh_spin)
        tf.addLayout(r1)
        r2 = QHBoxLayout()
        r2.addWidget(
            QLabel('Block threshold (0-1):'))
        self.block_spin = QDoubleSpinBox()
        self.block_spin.setRange(0.1, 1.0)
        self.block_spin.setSingleStep(0.05)
        self.block_spin.setValue(0.95)
        self.block_spin.setDecimals(2)
        r2.addWidget(self.block_spin)
        tf.addLayout(r2)
        layout.addWidget(thresh_frame)

        block_frame = QFrame()
        block_frame.setStyleSheet(
            f'background: {BG_PANEL};'
            f'border: 1px solid {BORDER};'
            f'border-radius: 12px;')
        bf = QVBoxLayout(block_frame)
        bf.setContentsMargins(16, 16, 16, 16)
        bf.addWidget(
            self._section('BLOCKING SETTINGS'))
        self.blocking_check = QCheckBox(
            'Enable auto IP blocking '
            'via Windows Firewall')
        self.blocking_check.setChecked(True)
        bf.addWidget(self.blocking_check)
        wl_row = QHBoxLayout()
        wl_row.addWidget(
            QLabel('Whitelist IPs '
                   '(comma separated):'))
        self.whitelist_input = QLineEdit()
        self.whitelist_input.setPlaceholderText(
            'e.g. 192.168.1.1, 10.0.0.1')
        wl_row.addWidget(self.whitelist_input)
        bf.addLayout(wl_row)
        wp_row = QHBoxLayout()
        wp_row.addWidget(
            QLabel('Whitelist ports '
                   '(comma separated):'))
        self.ports_input = QLineEdit(
            '80, 443, 53, 67, 68, 123')
        wp_row.addWidget(self.ports_input)
        bf.addLayout(wp_row)
        layout.addWidget(block_frame)

        apply_btn = QPushButton('Apply Settings')
        apply_btn.setStyleSheet(
            f'background: #0d2a1a; color: {GREEN};'
            f'border: 1px solid #1a4731;'
            f'border-radius: 8px;'
            f'padding: 10px 20px;'
            f'font-weight: bold;')
        apply_btn.clicked.connect(
            self.apply_settings)
        layout.addWidget(apply_btn)
        layout.addStretch()

    def _section(self, text):
        lbl = QLabel(text)
        lbl.setObjectName('sectionTitle')
        return lbl

    def apply_settings(self):
        try:
            import detect as _detect
            _detect.THRESHOLD       = \
                self.thresh_spin.value()
            _detect.BLOCK_THRESHOLD = \
                self.block_spin.value()
            _detect.ENABLE_BLOCKING = \
                self.blocking_check.isChecked()
            wl = self.whitelist_input.text()
            if wl.strip():
                _detect.WHITELIST_IPS = set(
                    ip.strip()
                    for ip in wl.split(',')
                    if ip.strip()
                )
            ports = self.ports_input.text()
            if ports.strip():
                _detect.WHITELIST_PORTS = set(
                    int(p.strip())
                    for p in ports.split(',')
                    if p.strip().isdigit()
                )
            QMessageBox.information(
                self, 'Settings Applied',
                f'Alert threshold : '
                f'{_detect.THRESHOLD}\n'
                f'Block threshold : '
                f'{_detect.BLOCK_THRESHOLD}\n'
                f'Auto-blocking   : '
                f'{_detect.ENABLE_BLOCKING}\n'
                f'Whitelist IPs   : '
                f'{_detect.WHITELIST_IPS}')
        except Exception as e:
            QMessageBox.warning(
                self, 'Error',
                f'Could not apply settings:\n{e}')

# ── Main Window ───────────────────────────────
class NIDSMainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(
            'NIDS — Network Intrusion '
            'Detection System')
        self.setMinimumSize(1200, 750)
        self.setStyleSheet(STYLE)
        self._setup_ui()
        self._setup_tray()
        self._setup_timer()

    def _setup_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        top_bar = QFrame()
        top_bar.setStyleSheet(
            f'background: {BG_PANEL};'
            f'border-bottom: 1px solid {BORDER};')
        top_bar.setFixedHeight(56)
        tb_layout = QHBoxLayout(top_bar)
        tb_layout.setContentsMargins(20, 0, 20, 0)
        logo = QLabel(
            'NIDS <span style="color:#f87171">'
            'LIVE</span>')
        logo.setTextFormat(Qt.RichText)
        logo.setStyleSheet(
            f'color: {ACCENT}; font-size: 20px;'
            f'font-weight: bold;'
            f'background: transparent;'
            f'border: none;')
        self.status_indicator = QLabel('Stopped')
        self.status_indicator.setStyleSheet(
            f'color: {RED}; font-size: 12px;'
            f'background: transparent; border: none;')
        tb_layout.addWidget(logo)
        tb_layout.addStretch()
        tb_layout.addWidget(self.status_indicator)
        main_layout.addWidget(top_bar)

        self.tabs         = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.home_tab     = HomeTab()
        self.alerts_tab   = AlertsTab()
        self.blocked_tab  = BlockedTab()
        self.model_tab    = ModelTab()
        self.settings_tab = SettingsTab()
        self.tabs.addTab(self.home_tab,     'Home')
        self.tabs.addTab(self.alerts_tab,   'Alerts')
        self.tabs.addTab(
            self.blocked_tab, 'Blocked IPs')
        self.tabs.addTab(
            self.model_tab,   'Model Info')
        self.tabs.addTab(
            self.settings_tab, 'Settings')
        main_layout.addWidget(self.tabs)

        signals.update_stats.connect(
            self.home_tab.update_stats)
        signals.status_change.connect(
            self.on_status_change)

    def _setup_tray(self):
        self.tray = QSystemTrayIcon(self)
        px = QPixmap(16, 16)
        px.fill(QColor(ACCENT))
        self.tray.setIcon(QIcon(px))
        menu   = QMenu()
        show_a = QAction('Show', self)
        dash_a = QAction('Open Dashboard', self)
        quit_a = QAction('Quit', self)
        show_a.triggered.connect(self.show)
        dash_a.triggered.connect(
            lambda: __import__(
                'webbrowser').open(
                'http://localhost:8080'))
        quit_a.triggered.connect(QApplication.quit)
        menu.addAction(show_a)
        menu.addAction(dash_a)
        menu.addSeparator()
        menu.addAction(quit_a)
        self.tray.setContextMenu(menu)
        self.tray.show()
        self.tray.activated.connect(
            self.on_tray_activated)

    def _setup_timer(self):
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(500)

    def refresh(self):
        # Update stat cards
        try:
            import shared
            data = {
            'total'  : shared.stats['total'],
            'normal' : shared.stats['normal'],
            'attack' : shared.stats['attack'],
            'skipped': shared.stats['skipped'],
            'blocked': shared.stats.get('blocked', 0),
            }
            signals.update_stats.emit(data)
        except Exception:
            pass

        # Drain packet queue into live feed
        try:
            processed = 0
            while not packet_queue.empty() \
                    and processed < 30:
                pkt = packet_queue.get_nowait()
                self.home_tab.add_feed_row(pkt)
                if pkt.get('status') == 'ATTACK':
                    self.alerts_tab.add_alert({
                        'time'   : pkt['time'],
                        'message': pkt.get(
                            'summary', ''),
                        'blocked': False,
                        'src_ip' : pkt['src_ip'],
                    })
                    try:
                        import detect as _d
                        if pkt['src_ip'] in \
                                _d.blocked_ips:
                            self.blocked_tab\
                                .add_blocked_ip(
                                    pkt['src_ip'])
                    except Exception:
                        pass
                    self.tray.showMessage(
                        'NIDS Alert',
                        f"ATTACK from "
                        f"{pkt['src_ip']} | "
                        f"p={pkt['confidence']:.2f}",
                        QSystemTrayIcon.Warning,
                        3000)
                processed += 1
        except Exception:
            pass

    @pyqtSlot(str, str)
    def on_status_change(self, status, color):
        self.status_indicator.setText(
            status.capitalize())
        self.status_indicator.setStyleSheet(
            f'color: {color}; font-size: 12px;'
            f'background: transparent; border: none;')

    def on_tray_activated(self, reason):
        if reason == QSystemTrayIcon.DoubleClick:
            self.show()
            self.raise_()

    def closeEvent(self, event):
        event.ignore()
        self.hide()
        self.tray.showMessage(
            'NIDS',
            'Running in background. '
            'Right-click tray icon to quit.',
            QSystemTrayIcon.Information, 2000)

# ── Entry point ───────────────────────────────
def main():
    app = QApplication(sys.argv)
    app.setApplicationName('NIDS')
    window = NIDSMainWindow()
    window.show()
    sys.exit(app.exec_())

if __name__ == '__main__':
    main()