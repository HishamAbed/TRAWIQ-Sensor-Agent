import sys

from PySide6.QtWidgets import QApplication

from desktop.window import AgentWindow


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("TRAWIQ Sensor Agent")
    window = AgentWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
