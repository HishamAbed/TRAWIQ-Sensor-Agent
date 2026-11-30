
import sys

from PySide6.QtWidgets import (
    QApplication,
    QMainWindow,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QFrame,
    QMessageBox
)

from PySide6.QtCore import Qt

from capture.interfaces import discover_interfaces


class InterfaceSelector(QMainWindow):

    def __init__(self):
        super().__init__()

        self.interfaces = []

        self.setWindowTitle("TRAWIQ Sensor Agent")
        self.setMinimumSize(850, 550)

        self.setStyleSheet("""
            QMainWindow {
                background-color: #0B1220;
            }

            QLabel {
                color: #E5E7EB;
            }

            QFrame#card {
                background-color: #151F30;
                border: 1px solid #26364D;
                border-radius: 12px;
            }

            QComboBox {
                background-color: #202D40;
                color: white;
                padding: 12px;
                border: 1px solid #34465F;
                border-radius: 7px;
                min-height: 25px;
            }

            QComboBox QAbstractItemView {
                background-color: #202D40;
                color: white;
                selection-background-color: #0F766E;
            }

            QPushButton {
                background-color: #0F766E;
                color: white;
                padding: 12px 20px;
                border: none;
                border-radius: 7px;
                font-weight: bold;
            }

            QPushButton:hover {
                background-color: #11998E;
            }

            QPushButton#secondary {
                background-color: #26364D;
            }

            QPushButton#secondary:hover {
                background-color: #34465F;
            }
        """)

        self.setup_ui()
        self.load_interfaces()

    def setup_ui(self):

        central = QWidget()
        self.setCentralWidget(central)

        main_layout = QVBoxLayout(central)
        main_layout.setContentsMargins(35, 30, 35, 30)
        main_layout.setSpacing(20)

        # Header
        title = QLabel("TRAWIQ")
        title.setStyleSheet("""
            font-size: 34px;
            font-weight: bold;
            color: #14B8A6;
        """)

        subtitle = QLabel("SENSOR AGENT | NETWORK MONITORING")
        subtitle.setStyleSheet("""
            font-size: 12px;
            color: #94A3B8;
            letter-spacing: 2px;
        """)

        main_layout.addWidget(title)
        main_layout.addWidget(subtitle)

        # Status Card
        status_card = QFrame()
        status_card.setObjectName("card")

        status_layout = QVBoxLayout(status_card)

        self.status_label = QLabel(
            "● Sensor Agent Ready"
        )

        self.status_label.setStyleSheet("""
            color: #2DD4BF;
            font-size: 15px;
            font-weight: bold;
            padding: 10px;
        """)

        status_layout.addWidget(self.status_label)
        main_layout.addWidget(status_card)

        # Interface Card
        interface_card = QFrame()
        interface_card.setObjectName("card")

        interface_layout = QVBoxLayout(interface_card)
        interface_layout.setContentsMargins(22, 22, 22, 22)
        interface_layout.setSpacing(15)

        section_title = QLabel("Network Interface Selection")
        section_title.setStyleSheet("""
            font-size: 20px;
            font-weight: bold;
        """)

        description = QLabel(
            "Select the network adapter that TRAWIQ should monitor."
        )

        description.setStyleSheet(
            "color: #94A3B8; font-size: 12px;"
        )

        self.adapter_combo = QComboBox()
        self.adapter_combo.setMinimumHeight(45)

        self.details_label = QLabel(
            "Select an adapter to view its details."
        )

        self.details_label.setStyleSheet("""
            color: #CBD5E1;
            background-color: #101A2A;
            padding: 15px;
            border-radius: 8px;
        """)

        self.adapter_combo.currentIndexChanged.connect(
            self.show_adapter_details
        )

        interface_layout.addWidget(section_title)
        interface_layout.addWidget(description)
        interface_layout.addWidget(self.adapter_combo)
        interface_layout.addWidget(self.details_label)

        main_layout.addWidget(interface_card)

        # Buttons
        buttons_layout = QHBoxLayout()

        refresh_button = QPushButton("Refresh Adapters")
        refresh_button.setObjectName("secondary")
        refresh_button.clicked.connect(self.load_interfaces)

        select_button = QPushButton("Select Adapter")
        select_button.clicked.connect(self.select_adapter)

        buttons_layout.addWidget(refresh_button)
        buttons_layout.addStretch()
        buttons_layout.addWidget(select_button)

        main_layout.addLayout(buttons_layout)

        # Footer
        footer = QLabel(
            "TRAWIQ Security | Intelligent Network Protection"
        )

        footer.setAlignment(Qt.AlignmentFlag.AlignCenter)
        footer.setStyleSheet(
            "color: #64748B; padding-top: 15px;"
        )

        main_layout.addStretch()
        main_layout.addWidget(footer)

    def load_interfaces(self):

        self.adapter_combo.blockSignals(True)
        self.adapter_combo.clear()

        self.interfaces = discover_interfaces()

        for interface in self.interfaces:

            name = interface["name"]
            adapter_type = interface["type"]
            status = interface["status"]
            ipv4 = interface["ipv4"] or "No IP"

            display_name = (
                f"{name} | {adapter_type} | "
                f"{status} | {ipv4}"
            )

            self.adapter_combo.addItem(display_name)

        self.adapter_combo.blockSignals(False)

        if self.interfaces:
            self.adapter_combo.setCurrentIndex(0)
            self.show_adapter_details(0)

            self.status_label.setText(
                f"● Sensor Ready | "
                f"{len(self.interfaces)} Adapters Found"
            )

        else:
            self.details_label.setText(
                "No network adapters found."
            )

            self.status_label.setText(
                "● No Network Adapters Detected"
            )

    def show_adapter_details(self, index):

        if index < 0 or index >= len(self.interfaces):
            return

        adapter = self.interfaces[index]

        details = (
            f"Name: {adapter['name']}\n"
            f"Type: {adapter['type']}\n"
            f"Status: {adapter['status']}\n"
            f"IPv4: {adapter['ipv4'] or 'N/A'}\n"
            f"MAC: {adapter['mac'] or 'N/A'}\n"
            f"Description: "
            f"{adapter['description'] or 'N/A'}"
        )

        self.details_label.setText(details)

    def select_adapter(self):

        index = self.adapter_combo.currentIndex()

        if index < 0 or index >= len(self.interfaces):
            QMessageBox.warning(
                self,
                "TRAWIQ",
                "Please select a network adapter."
            )
            return

        selected = self.interfaces[index]

        if not selected["is_up"]:
            QMessageBox.warning(
                self,
                "TRAWIQ",
                "This adapter is currently Down. "
                "Choose an active adapter."
            )
            return

        QMessageBox.information(
            self,
            "TRAWIQ",
            f"Adapter selected successfully:\n\n"
            f"{selected['name']}\n"
            f"Type: {selected['type']}\n\n"
            f"Ready for the next monitoring stage."
        )

        self.status_label.setText(
            f"● Selected: {selected['name']}"
        )


def main():

    app = QApplication(sys.argv)

    window = InterfaceSelector()
    window.show()

    sys.exit(app.exec())


if __name__ == "__main__":
    main()
