"""Quick connect to a console cable from a menu, for when the session list (and its quick connect row) is hidden:
the COM port, speed and line settings in one small dialog, with a Connect button."""
from PyQt5.QtWidgets import QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout, QHBoxLayout, QLabel, \
    QPushButton, QVBoxLayout

from ..terminal.sessions import BAUD_RATES, FLOW_CONTROLS, LINE_ENDINGS, PARITIES, SERIAL_LINE_DEFAULTS, \
    quick_serial_session
from .common import set_hint
from .session_dialog import SerialPortCombo


class SerialQuickDialog(QDialog):
    """port, baud and line (SERIAL_LINE_DEFAULTS' keys) start as given. Once accepted, session is the Session to open
    and values() what was chosen, for the quick connect row to keep."""

    def __init__(self, parent, port="", baud="9600", line=None):
        super().__init__(parent)
        self.setWindowTitle("Serial Console")
        self.session = None
        line = {**SERIAL_LINE_DEFAULTS, **(line or {})}
        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.port_combo = SerialPortCombo(port)
        self.port_combo.setMinimumContentsLength(24)
        refresh = QPushButton("Refresh")
        refresh.setToolTip("Look for COM ports again (after plugging in a USB console cable).")
        port_row = QHBoxLayout()
        port_row.addWidget(self.port_combo, 1)
        port_row.addWidget(refresh)
        self.baud_combo = self.choices([str(rate) for rate in BAUD_RATES], baud or "9600", editable=True)
        self.data_bits_combo = self.choices(["8", "7", "6", "5"], line["data_bits"])
        self.parity_combo = self.choices(PARITIES, line["parity"])
        stop = float(line["stop_bits"])
        self.stop_bits_combo = self.choices(["1", "1.5", "2"], int(stop) if stop.is_integer() else stop)
        self.flow_combo = self.choices(FLOW_CONTROLS, line["flow_control"])
        self.enter_combo = self.choices(list(LINE_ENDINGS), line["line_ending"])
        self.echo_check = QCheckBox("Show what I type (for devices that don't echo)")
        self.echo_check.setChecked(bool(line["local_echo"]))
        form.addRow("Serial port:", port_row)
        form.addRow("Speed (baud):", self.baud_combo)
        form.addRow("Data bits:", self.data_bits_combo)
        form.addRow("Parity:", self.parity_combo)
        form.addRow("Stop bits:", self.stop_bits_combo)
        form.addRow("Flow control:", self.flow_combo)
        form.addRow("Enter sends:", self.enter_combo)
        form.addRow("Local echo:", self.echo_check)
        layout.addLayout(form)
        hint = QLabel("Most switch and router consoles use 9600 baud, 8 data bits, no parity, 1 stop bit and no flow "
                      "control (9600 8N1).")
        hint.setWordWrap(True)
        layout.addWidget(hint)
        self.error_label = QLabel()
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        layout.addWidget(self.error_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Cancel)
        connect_button = buttons.addButton("Connect", QDialogButtonBox.AcceptRole)
        connect_button.setDefault(True)
        layout.addWidget(buttons)
        refresh.clicked.connect(self.refresh_ports)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        self.port_combo.setFocus()

    @staticmethod
    def choices(items, current, editable=False):
        combo = QComboBox()
        combo.setEditable(editable)
        combo.addItems(items)
        combo.setCurrentText(str(current))
        return combo

    def refresh_ports(self):
        self.port_combo.fill()

    def line(self):
        stop = float(self.stop_bits_combo.currentText())
        return {"data_bits": int(self.data_bits_combo.currentText()), "parity": self.parity_combo.currentText(),
                "stop_bits": int(stop) if stop.is_integer() else stop, "flow_control": self.flow_combo.currentText(),
                "line_ending": self.enter_combo.currentText(), "local_echo": self.echo_check.isChecked()}

    def values(self):
        """(port, baud, line) as chosen."""
        return self.port_combo.port(), self.baud_combo.currentText().strip(), self.line()

    def accept(self):
        try:
            self.session = quick_serial_session(self.port_combo.port_with_speed(),self.baud_combo.currentText(), self.line())
        except ValueError as error:
            set_hint(self.error_label, str(error), "error")
            self.error_label.setVisible(True)
            return
        super().accept()
