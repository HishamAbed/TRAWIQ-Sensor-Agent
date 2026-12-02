import sys
import threading

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QComboBox, QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel,
    QMainWindow, QMessageBox, QPushButton, QLineEdit, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget
)

from agent.backend_client import (
    BackendTelemetryPublisher, get_backend_configuration, enroll_sensor_via_browser
)
from agent.identity import get_agent_identity
from capture.interfaces import discover_interfaces
from monitoring.live_monitor import LiveTrafficMonitor


class AgentWindow(QMainWindow):
    """Desktop controller for the local TRAWIQ sensor runtime."""

    def __init__(self):
        super().__init__()
        self.interfaces = []
        self.monitor = None
        self.backend_publisher = None
        self._pairing_result = None
        self._pairing_thread = None
        self._pairing_poll_timer = None
        self.setWindowTitle("TRAWIQ Sensor Agent")
        self.setMinimumSize(1000, 700)
        self.setStyleSheet("""
            QMainWindow, QWidget { background: #0B1220; color: #E5E7EB; }
            QFrame#card { background: #151F30; border: 1px solid #26364D; border-radius: 10px; }
            QLabel#brand { color: #2DD4BF; font-size: 30px; font-weight: 700; }
            QLabel#muted { color: #94A3B8; }
            QLabel#metric { color: #2DD4BF; font-size: 25px; font-weight: 700; }
            QComboBox, QTableWidget { background: #101A2A; color: #E5E7EB; border: 1px solid #34465F; padding: 7px; }
            QHeaderView::section { background: #202D40; color: #CBD5E1; padding: 7px; border: 0; }
            QPushButton { background: #0F766E; color: white; padding: 10px 18px; border: 0; border-radius: 6px; font-weight: 600; }
            QPushButton:disabled { background: #334155; color: #94A3B8; }
            QPushButton#secondary { background: #26364D; }
        """)

        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        brand = QLabel("TRAWIQ")
        brand.setObjectName("brand")
        subtitle = QLabel("SENSOR AGENT  |  NETWORK MONITORING")
        subtitle.setObjectName("muted")
        title_box.addWidget(brand)
        title_box.addWidget(subtitle)
        header.addLayout(title_box)
        header.addStretch()
        self.agent_label = QLabel()
        self.agent_label.setObjectName("muted")
        self.agent_label.setAlignment(Qt.AlignmentFlag.AlignRight)
        header.addWidget(self.agent_label)
        layout.addLayout(header)

        control_card = QFrame()
        control_card.setObjectName("card")
        controls = QHBoxLayout(control_card)
        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(390)
        self.refresh_button = QPushButton("Refresh adapters")
        self.refresh_button.setObjectName("secondary")
        self.start_button = QPushButton("Start monitoring")
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        self.reenroll_button = QPushButton("Re-enroll sensor")
        self.reenroll_button.setObjectName("secondary")
        controls.addWidget(QLabel("Network interface:"))
        controls.addWidget(self.interface_combo, 1)
        controls.addWidget(self.refresh_button)
        controls.addWidget(self.start_button)
        controls.addWidget(self.stop_button)
        controls.addWidget(self.reenroll_button)
        layout.addWidget(control_card)

        self.status_label = QLabel("● Ready — select an active adapter.")
        self.status_label.setObjectName("muted")
        self.backend_status_label = QLabel("Backend: not configured — local monitoring only")
        self.backend_status_label.setObjectName("muted")
        layout.addWidget(self.status_label)
        layout.addWidget(self.backend_status_label)

        metrics_card = QFrame()
        metrics_card.setObjectName("card")
        metrics = QGridLayout(metrics_card)
        self.metric_labels = {}
        metric_names = [
            ("packets", "Packets captured"),
            ("bytes", "Bytes captured"),
            ("flows", "Active flows"),
            ("events", "Security events")
        ]
        for column, (key, caption) in enumerate(metric_names):
            cell = QVBoxLayout()
            value = QLabel("0")
            value.setObjectName("metric")
            label = QLabel(caption)
            label.setObjectName("muted")
            cell.addWidget(value)
            cell.addWidget(label)
            metrics.addLayout(cell, 0, column)
            self.metric_labels[key] = value
        layout.addWidget(metrics_card)

        events_title = QLabel("Recent security events")
        events_title.setStyleSheet("font-size: 18px; font-weight: 600;")
        layout.addWidget(events_title)
        self.events_table = QTableWidget(0, 5)
        self.events_table.setHorizontalHeaderLabels(
            ["Timestamp (UTC)", "Severity", "Rule", "Title", "Protocol"]
        )
        self.events_table.setEditTriggers(
            QTableWidget.EditTrigger.NoEditTriggers
        )
        self.events_table.setSelectionBehavior(
            QTableWidget.SelectionBehavior.SelectRows
        )
        self.events_table.setAlternatingRowColors(True)
        self.events_table.horizontalHeader().setStretchLastSection(True)
        self.events_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.Stretch
        )
        layout.addWidget(self.events_table, 1)

        self.refresh_button.clicked.connect(self.load_interfaces)
        self.start_button.clicked.connect(self.start_monitoring)
        self.stop_button.clicked.connect(self.stop_monitoring)
        self.reenroll_button.clicked.connect(self.reenroll_sensor)

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh_snapshot)
        self.refresh_timer.start(1000)

        self.agent_label.setText(
            f"Agent ID: {get_agent_identity()['agent_id']}"
        )
        self.load_interfaces()
        # Start capture automatically after the interface list is populated.
        QTimer.singleShot(800, self.auto_start_monitoring)

    def load_interfaces(self):
        if self.monitor is not None:
            return
        try:
            self.interfaces = discover_interfaces()
        except Exception as error:
            QMessageBox.critical(
                self, "Adapter discovery failed", str(error)
            )
            return

        self.interface_combo.clear()
        for item in self.interfaces:
            state = "Up" if item.get("is_up") else "Down"
            address = item.get("ipv4") or "No IPv4"
            label = (
                f"{item['name']} | {item.get('type', 'Other')} | "
                f"{state} | {address}"
            )
            self.interface_combo.addItem(label)

        if not self.interfaces:
            self.status_label.setText("● No network adapters were discovered.")
        else:
            self.status_label.setText(
                f"● Ready — {len(self.interfaces)} adapter(s) discovered."
            )

    def auto_start_monitoring(self):
        """Pair in the background, then start on the default-route adapter."""
        if self.monitor is not None or not self.interfaces:
            return

        base_url, api_key = get_backend_configuration()
        if not api_key:
            self.backend_status_label.setText("Backend: opening TRAWIQ to pair this device...")
            self._pairing_result = None

            def pair_in_background():
                try:
                    self._pairing_result = (enroll_sensor_via_browser(base_url, get_agent_identity()), None)
                except Exception as error:
                    self._pairing_result = (None, error)

            self._pairing_thread = threading.Thread(
                target=pair_in_background,
                name="TRAWIQ-Sensor-Pairing",
                daemon=True,
            )
            self._pairing_thread.start()
            self._pairing_poll_timer = QTimer(self)
            self._pairing_poll_timer.timeout.connect(self._check_pairing_result)
            self._pairing_poll_timer.start(300)
            return

        self._start_default_adapter()

    def _check_pairing_result(self):
        if self._pairing_result is None:
            return
        self._pairing_poll_timer.stop()
        result, error = self._pairing_result
        self._pairing_result = None
        if error is not None:
            self.backend_status_label.setText("Backend: local-only — browser pairing is required")
            QMessageBox.information(
                self, "Connect to TRAWIQ Security",
                f"The agent can monitor locally, but cloud reporting needs you to sign in to TRAWIQ in the browser.\n\n{error}",
            )
        else:
            self.backend_status_label.setText("Backend: paired to your TRAWIQ account — connecting...")
        self._start_default_adapter()

    def _start_default_adapter(self):
        active_indexes = [
            index for index, item in enumerate(self.interfaces)
            if item.get("is_up")
        ]
        if not active_indexes:
            self.status_label.setText(
                "● No active adapter found. Connect to a network, then refresh adapters."
            )
            return

        preferred = next(
            (index for index in active_indexes
             if self.interfaces[index].get("default_route")),
            active_indexes[0],
        )
        self.interface_combo.setCurrentIndex(preferred)
        self.start_monitoring()

    def reenroll_sensor(self):
        """Replace a revoked/old device key using a fresh customer enrollment code."""
        if self.monitor is not None:
            QMessageBox.information(
                self, "Stop monitoring first",
                "Stop monitoring before replacing this sensor's backend credential.",
            )
            return
        base_url, _current_key = get_backend_configuration()
        if not base_url:
            QMessageBox.warning(self, "Backend unavailable", "Check TRAWIQ_BACKEND_URL first.")
            return
        try:
            enroll_sensor_via_browser(base_url, get_agent_identity())
        except Exception as error:
            QMessageBox.warning(self, "Re-enrollment failed", str(error))

    def start_monitoring(self):
        index = self.interface_combo.currentIndex()
        if index < 0 or index >= len(self.interfaces):
            QMessageBox.warning(self, "TRAWIQ", "Select a network adapter first.")
            return

        selected = self.interfaces[index]
        if not selected.get("is_up"):
            QMessageBox.warning(
                self, "TRAWIQ",
                "The selected adapter is Down. Choose an active adapter."
            )
            return

        try:
            monitor = LiveTrafficMonitor(interface=selected["name"])
            monitor.start()
            self.monitor = monitor
        except Exception as error:
            self.monitor = None
            QMessageBox.critical(
                self, "Unable to start monitoring",
                f"{error}\n\nCheck Npcap installation and capture permissions."
            )
            return

        try:
            self.backend_publisher = BackendTelemetryPublisher(
                identity=monitor.identity,
                interfaces_provider=lambda: list(self.interfaces),
                snapshot_provider=monitor.get_snapshot,
                active_interface_provider=lambda: monitor.interface,
            )
            self.backend_publisher.start()
            self.backend_status_label.setText("Backend: connecting...")
        except ValueError as error:
            self.backend_publisher = None
            self.backend_status_label.setText(
                f"Backend: local mode — {error}"
            )

        self.interface_combo.setEnabled(False)
        self.refresh_button.setEnabled(False)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.reenroll_button.setEnabled(False)
        self.status_label.setText(
            f"● Starting capture on {selected['name']}..."
        )
        self.refresh_snapshot()

    def stop_monitoring(self):
        if self.monitor is None:
            return
        monitor = self.monitor
        self.monitor = None
        try:
            monitor.stop()
            self.status_label.setText("● Monitoring stopped.")
        except Exception as error:
            self.status_label.setText(f"● Stop warning: {error}")

        if self.backend_publisher is not None:
            self.backend_publisher.stop()
            self.backend_publisher = None
            self.backend_status_label.setText("Backend: stopped heartbeat sent (if reachable)")

        self.interface_combo.setEnabled(True)
        self.refresh_button.setEnabled(True)
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.reenroll_button.setEnabled(True)
        self.refresh_snapshot()

    def refresh_snapshot(self):
        monitor = self.monitor
        if monitor is None:
            return

        try:
            snapshot = monitor.get_snapshot()
            capture_status = monitor.packet_capture.get_status()
            stats = snapshot["capture_stats"]
            summary = snapshot["traffic_summary"]

            self.metric_labels["packets"].setText(
                f"{stats['total_packets']:,}"
            )
            self.metric_labels["bytes"].setText(
                f"{stats['total_bytes']:,}"
            )
            self.metric_labels["flows"].setText(
                f"{summary['active_flows']:,}"
            )
            self.metric_labels["events"].setText(
                f"{len(snapshot['security_events']):,}"
            )
            self.update_events(snapshot["security_events"])

            if self.backend_publisher is not None:
                backend_status = self.backend_publisher.get_status()
                if backend_status["online"]:
                    self.backend_status_label.setText(
                        f"Backend: connected — last heartbeat {backend_status['last_success_at']}"
                    )
                elif backend_status["error"]:
                    self.backend_status_label.setText(
                        f"Backend: retrying — {backend_status['error']}"
                    )
                else:
                    self.backend_status_label.setText(
                        "Backend: waiting for first heartbeat..."
                    )

            if capture_status["error"]:
                error_message = capture_status["error"]
                self.stop_monitoring()
                self.status_label.setText(
                    f"● Capture failed: {error_message}"
                )
            elif capture_status["running"]:
                self.status_label.setText(
                    f"● Monitoring {snapshot['interface']} — capture active"
                )
            elif capture_status["thread_alive"]:
                self.status_label.setText("● Capture worker is stopping...")
            else:
                self.status_label.setText(
                    "● Capture is not running. Check adapter and Npcap permissions."
                )
        except Exception as error:
            self.status_label.setText(f"● Monitoring update failed: {error}")

    def update_events(self, events):
        recent = list(reversed(events[-100:]))
        self.events_table.setRowCount(len(recent))
        for row, event in enumerate(recent):
            values = [
                str(event.get("timestamp", "")),
                str(event.get("severity", "")),
                str(event.get("rule_id", "")),
                str(event.get("title", "")),
                str(event.get("protocol", ""))
            ]
            for column, value in enumerate(values):
                self.events_table.setItem(
                    row, column, QTableWidgetItem(value)
                )

    def closeEvent(self, event):
        self.refresh_timer.stop()
        if self.monitor is not None:
            try:
                self.stop_monitoring()
            except Exception:
                pass
        event.accept()
