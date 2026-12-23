"""Hardware health: each network device's CPU, memory, temperatures, fans and power supplies, read over SNMP, with
what's wrong worked out from them. NOMAD's Monitor, the Map Watcher and the NOMAD Dashboard all use this, so the
three show the same.

What's read, from whichever of these the device answers (the first read tries them all and remembers which answered;
they're looked over again every RECHECK_SECONDS):
- Cisco: CISCO-PROCESS-MIB (CPU: 5 seconds, 1 and 5 minutes, per CPU or stack member), CISCO-ENHANCED-MEMPOOL-MIB or
  CISCO-MEMORY-POOL-MIB (the Processor pool), CISCO-ENVMON-MIB (temperatures, fans and power supplies: mostly a state,
  Normal or Warning or Critical, with a temperature's value where it gives one), CISCO-ENTITY-SENSOR-MIB (temperatures,
  fan speeds in RPM and power in watts, with the device's own thresholds; Catalyst 9000, Nexus and the like).
- ENTITY-SENSOR-MIB (RFC 3433: Palo Alto and others): temperatures, fan speeds and power, with their status.
- HOST-RESOURCES-MIB (Palo Alto, pfSense, Linux): each processor's load over the last minute, and RAM.
- UCD-SNMP-MIB (Linux and net-snmp): CPU idle, real memory (less buffers and cache), and lm-sensors' temperatures and
  fans.
- Aruba (WLSX-SYSTEMEXT-MIB, ArubaOS 8): processors' load, memory, internal temperature, fans and power supplies.

Most Cisco IOS and IOS XE gear (and IOL in a lab) only says whether each fan is working, not how fast it spins: fan
speeds show where CISCO-ENTITY-SENSOR-MIB or ENTITY-SENSOR-MIB gives them.

Transceivers (each SFP's or QSFP's digital optical monitoring: temperature, supply voltage, laser bias current, and
transmit and receive power) come from the same sensor tables, told apart by their names ("Te1/1/1 Receive Power
Sensor", "Ethernet1/49 Lane 1 Transceiver Temperature Sensor"), and are kept apart from the box's sensors: one
Transceiver per port (or lane), judged by the device's thresholds. A port with no light coming in (NO_LIGHT_DBM: nothing
plugged into its far end, or the far end shut) or its laser off (the port shut down) isn't judged on those.

How bad something is: CPU and memory against CPU_LIMITS and MEMORY_LIMITS; temperatures, fans, power supplies and
transceivers by what the device itself says (ENVMON's state, a sensor's status, CISCO-ENTITY-SENSOR-MIB's thresholds).
A CISCO-ENTITY-SENSOR-MIB threshold is judged by the device's own verdict on it (entSensorThresholdEvaluation, read
with the values), and only by comparing the value with it when the device doesn't give one. Some devices give a
threshold's relation turned around (a switch's "warning at or under 105 °C"): settled_limits puts those right, and
the device's verdict on one of them isn't trusted (it was worked out with the wrong relation).
A device's health is its worst.

The parsers take the (oid, Value) pairs a walk returns, like collect's, so they're tested without a network. Qt-free:
the services import it.
"""
import math
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from ..snmp import INTEGER, OBJECT_ID, SnmpError, Value, oid_text, parse_oid
from .collect import ARUBA, column, columns, text
from .model import NETWORK_KINDS, SNMP

# How bad something is, best first
OK, ABSENT, UNKNOWN, WARNING, CRITICAL = "ok", "absent", "unknown", "warning", "critical"
STATE_ORDER = {OK: 0, ABSENT: 0, UNKNOWN: 1, WARNING: 2, CRITICAL: 3}
STATE_TEXT = {OK: "OK", ABSENT: "Not present", UNKNOWN: "Unknown", WARNING: "Warning", CRITICAL: "Critical"}
STATE_COLORS = {OK: "success", ABSENT: "muted", UNKNOWN: "muted", WARNING: "warning", CRITICAL: "error"}
PROBLEMS = (WARNING, CRITICAL)
# Kinds of sensor
TEMPERATURE, FAN, POWER = "temperature", "fan", "power"
KIND_TEXT = {TEMPERATURE: "Temperature", FAN: "Fan", POWER: "Power supply"}
# CPU and memory: (amber at, red at) percent
CPU_LIMITS = (80.0, 95.0)
MEMORY_LIMITS = (90.0, 97.0)
RECHECK_SECONDS = 6 * 3600  # Which MIBs a device answers, its sensors and their thresholds: read again this often
HISTORY_SENSORS = 16  # At most this many of a device's temperatures (and as many fans) are kept for graphs
HISTORY_OPTICS = 64  # At most this many of a device's transceivers' light levels are kept for graphs
WORKERS = 16
GET_BATCH = 12  # OIDs a GET

# ----------------------------------------------------------------- Where it's read from

ENT_PHYSICAL_NAME = "1.3.6.1.2.1.47.1.1.1.1.7"  # entPhysicalName (index entPhysicalIndex)
ENT_PHYSICAL_DESCR = "1.3.6.1.2.1.47.1.1.1.1.2"
# CISCO-PROCESS-MIB cpmCPUTotalEntry (index cpmCPUTotalIndex)
CPU_ENTRY = "1.3.6.1.4.1.9.9.109.1.1.1.1"
CPU_PHYSICAL = 2  # cpmCPUTotalPhysicalIndex
CPU_OLD = (3, 4, 5)  # cpmCPUTotal5sec, 1min, 5min (before 12.0(3)T)
CPU_REV = (6, 7, 8)  # cpmCPUTotal5secRev, 1minRev, 5minRev
CPU_MEMORY = (12, 13)  # cpmCPUMemoryUsed, cpmCPUMemoryFree (KB)
CPU_MEMORY_HC = (17, 19)  # cpmCPUMemoryHCUsed, cpmCPUMemoryHCFree (KB)
# CISCO-MEMORY-POOL-MIB ciscoMemoryPoolEntry (index the pool's type: 1 is Processor)
POOL_ENTRY = "1.3.6.1.4.1.9.9.48.1.1.1"
POOL_NAME, POOL_USED, POOL_FREE = 2, 5, 6
# CISCO-ENHANCED-MEMPOOL-MIB cempMemPoolEntry (index entPhysicalIndex, cempMemPoolIndex)
CEMP_ENTRY = "1.3.6.1.4.1.9.9.221.1.1.1.1"
CEMP_NAME, CEMP_USED, CEMP_FREE, CEMP_HC_USED, CEMP_HC_FREE = 3, 7, 8, 18, 20
# CISCO-ENVMON-MIB
ENVMON = "1.3.6.1.4.1.9.9.13.1"
ENVMON_TEMPERATURE = f"{ENVMON}.3.1"  # descr 2, value 3 (°C), threshold 4, state 6
ENVMON_FAN = f"{ENVMON}.4.1"  # descr 2, state 3
ENVMON_SUPPLY = f"{ENVMON}.5.1"  # descr 2, state 3
ENVMON_STATES = {1: (OK, ""), 2: (WARNING, "warning"), 3: (CRITICAL, "critical"), 4: (CRITICAL, "shut down"),
                 5: (ABSENT, "not present"), 6: (CRITICAL, "not functioning")}
# CISCO-ENTITY-SENSOR-MIB entSensorValueEntry and ENTITY-SENSOR-MIB entPhySensorEntry (index entPhysicalIndex): type 1,
# scale 2, precision 3, value 4, status 5
CISCO_SENSOR_ENTRY = "1.3.6.1.4.1.9.9.91.1.1.1.1"
SENSOR_ENTRY = "1.3.6.1.2.1.99.1.1.1"
SENSOR_TYPE, SENSOR_SCALE, SENSOR_PRECISION, SENSOR_VALUE, SENSOR_STATUS = 1, 2, 3, 4, 5
SENSOR_DETAILS = (SENSOR_SCALE, SENSOR_PRECISION, SENSOR_VALUE, SENSOR_STATUS)
WATTS, CELSIUS, RPM = 6, 8, 10  # Sensor types kept
VOLTS_DC, AMPERES, DBM = 4, 5, 14  # And a transceiver's (dBm is CISCO-ENTITY-SENSOR-MIB's alone)
SENSOR_KINDS = {CELSIUS: TEMPERATURE, RPM: FAN, WATTS: POWER}
OPTIC_TYPES = {CELSIUS, VOLTS_DC, AMPERES, DBM, WATTS}
KEPT_TYPES = set(SENSOR_KINDS) | OPTIC_TYPES
SENSOR_UNITS = {CELSIUS: "°C", RPM: "RPM", WATTS: "W"}
SENSOR_STATUS_STATES = {1: OK, 2: UNKNOWN, 3: CRITICAL}  # ok, unavailable, nonoperational
# CISCO-ENTITY-SENSOR-MIB entSensorThresholdEntry (index entPhysicalIndex, entSensorThresholdIndex)
THRESHOLD_ENTRY = "1.3.6.1.4.1.9.9.91.1.2.1.1"
THRESHOLD_SEVERITY, THRESHOLD_RELATION, THRESHOLD_VALUE, THRESHOLD_EVALUATION = 2, 3, 4, 5
TRUTH_VALUES = {1: True, 2: False}  # entSensorThresholdEvaluation: is the threshold crossed now
SEVERITY_STATES = {10: WARNING, 20: CRITICAL, 30: CRITICAL}  # minor, major, critical (other: none)
RELATIONS = {1: lambda value, limit: value < limit, 2: lambda value, limit: value <= limit,
             3: lambda value, limit: value > limit, 4: lambda value, limit: value >= limit,
             5: lambda value, limit: value == limit, 6: lambda value, limit: value != limit}
RELATION_TEXT = {1: "under", 2: "at or under", 3: "over", 4: "at or over", 5: "at", 6: "not at"}
LOW_RELATIONS, HIGH_RELATIONS = (1, 2), (3, 4)
TURNED_AROUND = {1: 3, 2: 4}  # A low-side relation the device gave for a high-side limit
# A temperature limit this hot or more is a high-side one, whatever relation the device gives it: no device warns of
# being cool at this
LOWEST_HIGH_TEMPERATURE = 50.0
# HOST-RESOURCES-MIB
HR_PROCESSOR_LOAD = "1.3.6.1.2.1.25.3.3.1.2"  # hrProcessorLoad (index hrDeviceIndex): % over the last minute
HR_DEVICE_DESCR = "1.3.6.1.2.1.25.3.2.1.3"
HR_STORAGE_ENTRY = "1.3.6.1.2.1.25.2.3.1"
HR_STORAGE_TYPE, HR_STORAGE_DESCR, HR_STORAGE_UNITS, HR_STORAGE_SIZE, HR_STORAGE_USED = 2, 3, 4, 5, 6
HR_STORAGE_RAM = "1.3.6.1.2.1.25.2.1.2"
# UCD-SNMP-MIB
UCD_CPU_IDLE = "1.3.6.1.4.1.2021.11.11.0"  # ssCpuIdle
UCD_MEMORY = {"total": "1.3.6.1.4.1.2021.4.5.0", "free": "1.3.6.1.4.1.2021.4.6.0",
              "buffers": "1.3.6.1.4.1.2021.4.14.0", "cached": "1.3.6.1.4.1.2021.4.15.0"}  # KB
LM_TEMPERATURE = "1.3.6.1.4.1.2021.13.16.2.1"  # lmTempSensorsEntry: device 2, value 3 (thousandths of °C)
LM_FAN = "1.3.6.1.4.1.2021.13.16.3.1"  # lmFanSensorsEntry: device 2, value 3 (RPM)
# Aruba WLSX-SYSTEMEXT-MIB
ARUBA_SYSTEM = f"{ARUBA}.2.2.1.2.1"
ARUBA_TEMPERATURE = f"{ARUBA_SYSTEM}.10.0"  # wlsxSysXInternalTemperature: text such as "38.50 degrees Celsius"
ARUBA_PROCESSOR = f"{ARUBA_SYSTEM}.13.1"  # descr 2, load 3
ARUBA_MEMORY = f"{ARUBA_SYSTEM}.15.1"  # size 2, used 3 (KB)
ARUBA_FAN = f"{ARUBA_SYSTEM}.17.1"  # status 2: 1 active, 2 inactive
ARUBA_SUPPLY = f"{ARUBA_SYSTEM}.18.1"  # status 2: 1 active, 2 inactive
ARUBA_STATES = {1: OK, 2: CRITICAL}

# Which MIBs a device answered
CISCO_CPU, CISCO_POOL, CISCO_CEMP, CISCO_ENVMON, CISCO_SENSORS = "cpm", "pool", "cemp", "envmon", "cisco-sensors"
SENSORS, HR_CPU, HR_RAM, UCD, LM, ARUBA_HEALTH = "sensors", "hr-cpu", "hr-ram", "ucd", "lm", "aruba"
ALL_SOURCES = (CISCO_CPU, CISCO_POOL, CISCO_CEMP, CISCO_ENVMON, CISCO_SENSORS, SENSORS, HR_CPU, HR_RAM, UCD, LM,
               ARUBA_HEALTH)

# A sensor of a port's transceiver ("Te1/1/1 Module Temperature Sensor", "GigabitEthernet1/0/49 Lane 1 Transceiver
# Temperature"): the port's, not the box's
TRANSCEIVER = re.compile(r"\b(?:[A-Za-z-]*Ethernet|Gi|Te|Tw|Twe|Fo|Fi|Hu|Ap|Et|xe|ge)\s?\d+(?:/\d+)+|transceiver|"
                         r"\blane\s?\d|\bsfp|\bqsfp|\bxcvr", re.IGNORECASE)
# The port a transceiver's sensor names first ("Te1/1/1", "Ethernet1/49", "xe-0/0/1")
PORT_NAME = re.compile(r"(?:[A-Za-z-]*Ethernet|Gi|Te|Tw|Twe|Fo|Fi|Hu|Ap|Eth|Et|xe|ge)[-\s]?\d+(?:/\d+)+",
                       re.IGNORECASE)
# Where the measurement starts in a sensor's name that doesn't begin with a port ("subslot 0/0 transceiver 0
# Temperature Sensor")
MEASURE_START = re.compile(r"\s+(?:module\s+)?(?:temperature|temp|supply|voltage|vcc|bias|transmit|receive|tx|rx|"
                           r"optical)\b", re.IGNORECASE)
TX_WORDS = re.compile(r"transmit|\btx\b|output", re.IGNORECASE)
RX_WORDS = re.compile(r"receive|\brx\b|input", re.IGNORECASE)
# A transceiver's measurements
OPT_TEMP, OPT_VOLTAGE, OPT_BIAS, OPT_TX, OPT_RX = "temp", "voltage", "bias", "tx", "rx"
OPTIC_MEASURES = (OPT_RX, OPT_TX, OPT_TEMP, OPT_VOLTAGE, OPT_BIAS)
OPTIC_TEXT = {OPT_TEMP: "Temperature", OPT_VOLTAGE: "Voltage", OPT_BIAS: "Bias current", OPT_TX: "Tx power",
              OPT_RX: "Rx power"}
OPTIC_WORDS = {OPT_TEMP: "temperature", OPT_VOLTAGE: "voltage", OPT_BIAS: "bias current", OPT_TX: "Tx power",
               OPT_RX: "Rx power"}  # In a sentence
OPTIC_UNITS = {OPT_TEMP: "°C", OPT_VOLTAGE: "V", OPT_BIAS: "mA", OPT_TX: "dBm", OPT_RX: "dBm"}
OPTIC_DIGITS = {OPT_TEMP: 1, OPT_VOLTAGE: 2, OPT_BIAS: 1, OPT_TX: 1, OPT_RX: 1}
NO_LIGHT_DBM = -30.0  # At or under this, there's no light at all (Cisco says -40 dBm): not judged
NO_LIGHT, LASER_OFF = "no light", "laser off"
OPTIC = "optic"  # Reading.items()' prefix of a transceiver's measurement: "optic:<port>:<measure>"


# ----------------------------------------------------------------- What's read

@dataclass
class Sensor:
    kind: str  # TEMPERATURE, FAN or POWER
    name: str
    state: str = OK
    value: float = None  # °C, RPM or W (None: only a state)
    unit: str = ""
    note: str = ""  # Why it's in its state, or its limits ("warning over 56 °C")

    def to_json(self):
        found = {"kind": self.kind, "name": self.name, "state": self.state}
        if self.value is not None:
            found["value"] = round(self.value, 2)
            found["unit"] = self.unit
        if self.note:
            found["note"] = self.note
        return found

    @classmethod
    def from_json(cls, item):
        value = item.get("value")
        return cls(str(item.get("kind") or ""), str(item.get("name") or ""), str(item.get("state") or UNKNOWN),
                   float(value) if isinstance(value, (int, float)) else None, str(item.get("unit") or ""),
                   str(item.get("note") or ""))

    def value_text(self):
        if self.value is None:
            return ""
        if self.unit == "°C":
            return f"{self.value:.0f} °C" if self.value == int(self.value) else f"{self.value:.1f} °C"
        return f"{self.value:,.0f} {self.unit}"


@dataclass
class OpticValue:
    """One of a transceiver's measurements: its value (°C, V, mA or dBm), state, why (NO_LIGHT, LASER_OFF,
    "unavailable", or the limit it's past), and the device's limits: (warning, critical) under and over."""
    value: float = None
    state: str = OK
    why: str = ""
    low: tuple = (None, None)
    high: tuple = (None, None)

    def to_json(self):
        found = {"s": self.state}
        if self.value is not None:
            found["v"] = round(self.value, 2)
        if self.why:
            found["w"] = self.why
        limits = [*self.low, *self.high]
        if any(limit is not None for limit in limits):
            found["l"] = limits
        return found

    @classmethod
    def from_json(cls, item):
        if not isinstance(item, dict):
            return None

        def number(value):
            return float(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None
        limits = [number(value) for value in item.get("l")[:4]] if isinstance(item.get("l"), list) else []
        limits += [None] * (4 - len(limits))
        return cls(number(item.get("v")), str(item.get("s") or UNKNOWN), str(item.get("w") or ""),
                   (limits[0], limits[1]), (limits[2], limits[3]))

    def limits_text(self, measure):
        parts = []
        for words, (warning, critical) in (("under", self.low), ("over", self.high)):
            if warning is not None:
                parts.append(f"warning {words} {optic_text(warning, measure)}")
            if critical is not None:
                parts.append(f"critical {words} {optic_text(critical, measure)}")
        return ", ".join(parts)


def optic_text(value, measure):
    if value is None:
        return ""
    return f"{value:.{OPTIC_DIGITS.get(measure, 1)}f} {OPTIC_UNITS.get(measure, '')}".strip()


def natural_key(text_):
    return [int(part) if part.isdigit() else part.lower() for part in re.split(r"(\d+)", text_)]


@dataclass
class Transceiver:
    """A port's transceiver (or one lane of it): {measure: OpticValue}."""
    port: str  # As the device names it: "Te1/1/1", "Ethernet1/49"
    lane: str = ""  # A QSFP's lane ("1"), when its sensors are per lane
    values: dict = field(default_factory=dict)

    @property
    def label(self):
        return f"{self.port} lane {self.lane}" if self.lane else self.port

    def state(self):
        """Its worst measurement (OK when it's dark: nothing judged)."""
        states = [value.state for value in self.values.values() if value.state in PROBLEMS]
        return worst(states) if states else OK

    @property
    def dark(self):
        """No light coming in."""
        rx = self.values.get(OPT_RX)
        return rx is not None and rx.why == NO_LIGHT

    def to_json(self):
        found = {"port": self.port}
        if self.lane:
            found["lane"] = self.lane
        found.update({measure: value.to_json() for measure, value in self.values.items()})
        return found

    @classmethod
    def from_json(cls, item):
        if not isinstance(item, dict) or not item.get("port"):
            return None
        values = {}
        for measure in OPTIC_MEASURES:
            value = OpticValue.from_json(item.get(measure))
            if value is not None:
                values[measure] = value
        return cls(str(item["port"]), str(item.get("lane") or ""), values)


@dataclass
class Cpu:
    name: str
    five_seconds: float = None
    one_minute: float = None
    five_minutes: float = None

    @property
    def figure(self):
        """The one shown and judged: the 5-minute average where there is one, else the 1-minute."""
        for value in (self.five_minutes, self.one_minute, self.five_seconds):
            if value is not None:
                return value
        return None

    def to_json(self):
        return {"name": self.name, "five_seconds": self.five_seconds, "one_minute": self.one_minute,
                "five_minutes": self.five_minutes}

    @classmethod
    def from_json(cls, item):
        def number(name):
            value = item.get(name)
            return float(value) if isinstance(value, (int, float)) else None
        return cls(str(item.get("name") or ""), number("five_seconds"), number("one_minute"), number("five_minutes"))


@dataclass
class Pool:
    name: str
    used: float  # Bytes
    total: float

    @property
    def percent(self):
        return 100.0 * self.used / self.total if self.total > 0 else None

    def to_json(self):
        return {"name": self.name, "used": self.used, "total": self.total}

    @classmethod
    def from_json(cls, item):
        return cls(str(item.get("name") or ""), float(item.get("used") or 0), float(item.get("total") or 0))


@dataclass
class Reading:
    """One device's hardware as read at one time."""
    at: float = 0.0
    cpus: list = field(default_factory=list)  # [Cpu]
    pools: list = field(default_factory=list)  # [Pool]: the memory judged (Processor, RAM)
    sensors: list = field(default_factory=list)  # [Sensor]
    cpu_limits: tuple = CPU_LIMITS
    memory_limits: tuple = MEMORY_LIMITS
    optics: list = field(default_factory=list)  # [Transceiver], in port order

    @property
    def cpu(self):
        """The busiest CPU's figure (Cpu.figure), or None."""
        return max([cpu.figure for cpu in self.cpus if cpu.figure is not None], default=None)

    @property
    def memory(self):
        """The fullest pool's percent, or None."""
        return max([pool.percent for pool in self.pools if pool.percent is not None], default=None)

    @property
    def empty(self):
        return not self.cpus and not self.pools and not self.sensors and not self.optics

    def cpu_state(self):
        return level(self.cpu, self.cpu_limits)

    def memory_state(self):
        return level(self.memory, self.memory_limits)

    def of_kind(self, kind):
        return [sensor for sensor in self.sensors if sensor.kind == kind]

    def hottest(self):
        """The temperature sensor with the highest value, or None."""
        found = [sensor for sensor in self.of_kind(TEMPERATURE) if sensor.value is not None]
        return max(found, key=lambda sensor: sensor.value, default=None)

    def state(self):
        """The device's health: its worst."""
        states = [self.cpu_state(), self.memory_state()] + [sensor.state for sensor in self.sensors] + \
            [optic.state() for optic in self.optics]
        known = [state for state in states if state is not None]
        return worst(known) if known else UNKNOWN

    def items(self):
        """{item: (state, what it is, its value as text)} of what's judged: "cpu", "memory", each sensor as
        "<kind>:<name>", and each transceiver's measurements as "optic:<port>:<measure>" (one that's dark or off: its
        why as the value)."""
        found = {}
        if self.cpu is not None:
            found["cpu"] = (self.cpu_state(), "CPU", f"{self.cpu:.0f}%")
        if self.memory is not None:
            found["memory"] = (self.memory_state(), "Memory", f"{self.memory:.0f}%")
        for sensor in self.sensors:
            found.setdefault(f"{sensor.kind}:{sensor.name}", (sensor.state, sensor.name,
                                                             sensor.value_text() or sensor.note))
        for optic in self.optics:
            for measure, value in optic.values.items():
                shown = value.why if value.state == ABSENT else optic_text(value.value, measure)
                found.setdefault(f"{OPTIC}:{optic.label}:{measure}", (value.state, optic.label, shown))
        return found

    def problems(self):
        """[(state, text)] of what's at WARNING or CRITICAL, worst first."""
        found = []
        for item, (state, name, value) in self.items().items():
            if state in PROBLEMS:
                found.append((state, problem_text(item, name, state, value, self)))
        found.sort(key=lambda item: -STATE_ORDER[item[0]])
        return found

    def kind_summary(self, kind):
        """What a column says of a kind of sensor: "4 OK", "1 of 4 critical"..."""
        sensors = [sensor for sensor in self.of_kind(kind) if sensor.state != ABSENT]
        if not sensors:
            return ""
        bad = [sensor for sensor in sensors if sensor.state in PROBLEMS]
        if not bad:
            speeds = [sensor.value for sensor in sensors if sensor.value is not None and sensor.unit == "RPM"]
            text_ = f"{len(sensors)} OK"
            if kind == FAN and speeds:
                text_ += f" ({min(speeds):,.0f}-{max(speeds):,.0f} RPM)" if len(set(speeds)) > 1 else \
                    f" ({speeds[0]:,.0f} RPM)"
            return text_
        state = worst([sensor.state for sensor in bad])
        return f"{len(bad)} of {len(sensors)} {STATE_TEXT[state].lower()}"

    def kind_state(self, kind):
        states = [sensor.state for sensor in self.of_kind(kind) if sensor.state != ABSENT]
        return worst(states) if states else None

    def optics_summary(self):
        """What the Transceivers column says: "4 OK", "4 OK, 2 no light", "1 of 6 warning"."""
        if not self.optics:
            return ""
        bad = [optic for optic in self.optics if optic.state() in PROBLEMS]
        if bad:
            return f"{len(bad)} of {len(self.optics)} {STATE_TEXT[worst([optic.state() for optic in bad])].lower()}"
        dark = sum(1 for optic in self.optics if optic.dark)
        lit = len(self.optics) - dark
        return ", ".join(part for part in (f"{lit} OK" if lit else "", f"{dark} {NO_LIGHT}" if dark else "") if part)

    def optics_state(self):
        return worst([optic.state() for optic in self.optics]) if self.optics else None

    def optic(self, label):
        return next((optic for optic in self.optics if optic.label == label), None)

    def to_json(self):
        found = {"at": self.at, "cpus": [cpu.to_json() for cpu in self.cpus],
                 "pools": [pool.to_json() for pool in self.pools],
                 "sensors": [sensor.to_json() for sensor in self.sensors],
                 "cpu_limits": list(self.cpu_limits), "memory_limits": list(self.memory_limits)}
        if self.optics:
            found["optics"] = [optic.to_json() for optic in self.optics]
        return found

    @classmethod
    def from_json(cls, item):
        if not isinstance(item, dict):
            return None
        try:
            cpu_limits = tuple(float(value) for value in item.get("cpu_limits") or CPU_LIMITS)[:2]
            memory_limits = tuple(float(value) for value in item.get("memory_limits") or MEMORY_LIMITS)[:2]
            optics = [Transceiver.from_json(optic) for optic in item.get("optics") or []]
            return cls(float(item.get("at") or 0), [Cpu.from_json(cpu) for cpu in item.get("cpus") or []
                                                     if isinstance(cpu, dict)],
                       [Pool.from_json(pool) for pool in item.get("pools") or [] if isinstance(pool, dict)],
                       [Sensor.from_json(sensor) for sensor in item.get("sensors") or [] if isinstance(sensor, dict)],
                       cpu_limits if len(cpu_limits) == 2 else CPU_LIMITS,
                       memory_limits if len(memory_limits) == 2 else MEMORY_LIMITS,
                       [optic for optic in optics if optic is not None])
        except (TypeError, ValueError, AttributeError):
            return None


def worst(states):
    return max(states, key=lambda state: STATE_ORDER.get(state, 1)) if states else OK


def level(value, limits):
    """OK, WARNING or CRITICAL for a percent against (amber at, red at), or None when there's no value."""
    if value is None:
        return None
    if value >= limits[1]:
        return CRITICAL
    if value >= limits[0]:
        return WARNING
    return OK


def item_label(item, name):
    """What an item is called in a sentence: "CPU", "Memory", a sensor's name ("Fan 2" for a fan named "2")."""
    if item in ("cpu", "memory"):
        return name
    kind = item.split(":", 1)[0]
    if kind == OPTIC:
        measure = item.rsplit(":", 1)[1]
        return f"{name} {OPTIC_WORDS.get(measure, measure)}"
    word = KIND_TEXT.get(kind, kind).lower().split()[0]
    return name if kind == TEMPERATURE or word in name.lower() else f"{KIND_TEXT.get(kind, kind)} {name}"


def problem_text(item, name, state, value, reading):
    if item == "cpu":
        return f"CPU at {value} ({STATE_TEXT[state].lower()} at {reading.cpu_limits[state == CRITICAL]:.0f}%)"
    if item == "memory":
        return f"memory {value} used ({STATE_TEXT[state].lower()} at {reading.memory_limits[state == CRITICAL]:.0f}%)"
    if item.startswith(f"{OPTIC}:"):
        measure = item.rsplit(":", 1)[1]
        optic = reading.optic(name)
        found = optic.values.get(measure) if optic is not None else None
        detail = ", ".join(part for part in (value, found.why if found else "") if part)
        return f"{item_label(item, name)} {STATE_TEXT[state].lower()}" + (f" ({detail})" if detail else "")
    sensor = next((sensor for sensor in reading.sensors if f"{sensor.kind}:{sensor.name}" == item), None)
    what = item_label(item, name)
    detail = ", ".join(part for part in (sensor.value_text() if sensor else "", sensor.note if sensor else "") if part)
    return f"{what} {STATE_TEXT[state].lower()}" + (f" ({detail})" if detail else "")


# ----------------------------------------------------------------- Parsing what was walked

def _number(value):
    if value is None or value.is_exception or not isinstance(value.value, int):
        return None
    return value.value


def _percent(value):
    found = _number(value)
    return float(found) if found is not None and 0 <= found <= 100 else None


def cisco_cpus(rows, names=None):
    """[Cpu] from cpmCPUTotalTable's rows, named for their physical entity (a stack member, a supervisor) when
    there's more than one."""
    names = names or {}
    table = [(index, row) for index, row in sorted(columns(rows, CPU_ENTRY).items()) if len(index) == 1]
    found = []
    for number_, (index, row) in enumerate(table, 1):
        values = []
        for new, old in zip(CPU_REV, CPU_OLD):
            value = _percent(row.get(new))
            values.append(value if value is not None else _percent(row.get(old)))
        if all(value is None for value in values):
            continue
        physical = _number(row.get(CPU_PHYSICAL))
        name = names.get(physical) or (f"CPU {number_}" if len(table) > 1 else "CPU")
        found.append(Cpu(name, *values))
    return found


def cisco_cpu_memory(rows, names=None):
    """[Pool] from cpmCPUTotalTable's memory columns (IOS XE's whole-system memory), when there are no pools."""
    names = names or {}
    found = []
    table = [(index, row) for index, row in sorted(columns(rows, CPU_ENTRY).items()) if len(index) == 1]
    for number_, (index, row) in enumerate(table, 1):
        used, free = (_number(row.get(column_)) for column_ in CPU_MEMORY_HC)
        if not used:
            used, free = (_number(row.get(column_)) for column_ in CPU_MEMORY)
        if used is None or free is None or used + free <= 0:
            continue
        physical = _number(row.get(CPU_PHYSICAL))
        name = names.get(physical) or (f"Memory {number_}" if len(table) > 1 else "Memory")
        found.append(Pool(name, used * 1024.0, (used + free) * 1024.0))
    return found


def processor_pools(pools):
    """The pools judged: those named Processor (one per stack member or supervisor), else the first."""
    chosen = [pool for pool in pools if pool.name.lower().startswith("processor")]
    return chosen or pools[:1]


def cisco_pools(rows):
    """[Pool] from ciscoMemoryPoolTable's rows."""
    found = []
    for index, row in sorted(columns(rows, POOL_ENTRY).items()):
        used, free = _number(row.get(POOL_USED)), _number(row.get(POOL_FREE))
        if used is None or free is None or used + free <= 0:
            continue
        found.append(Pool(text(row.get(POOL_NAME)) or f"Pool {index[-1]}", float(used), float(used + free)))
    return processor_pools(found)


def cemp_pools(rows, names=None):
    """[Pool] from cempMemPoolTable's rows (each pool of each physical entity: named for the entity when there's
    more than one)."""
    names = names or {}
    table = columns(rows, CEMP_ENTRY)
    entities = {index[0] for index in table if len(index) == 2}
    found = []
    for index, row in sorted(table.items()):
        if len(index) != 2:
            continue
        used, free = _number(row.get(CEMP_HC_USED)), _number(row.get(CEMP_HC_FREE))
        if not used and not free:
            used, free = _number(row.get(CEMP_USED)), _number(row.get(CEMP_FREE))
        if used is None or free is None or used + free <= 0:
            continue
        name = text(row.get(CEMP_NAME)) or f"Pool {index[1]}"
        if len(entities) > 1 and names.get(index[0]):
            name = f"{name} ({names[index[0]]})"
        found.append(Pool(name, float(used), float(used + free)))
    return processor_pools(found)


def envmon(rows):
    """[Sensor] from CISCO-ENVMON-MIB's temperature, fan and power supply tables."""
    found = []
    for entry, kind in ((ENVMON_TEMPERATURE, TEMPERATURE), (ENVMON_FAN, FAN), (ENVMON_SUPPLY, POWER)):
        state_column = 6 if kind == TEMPERATURE else 3
        for index, row in sorted(columns(rows, entry).items()):
            name = text(row.get(2)) or f"{KIND_TEXT[kind]} {index[-1]}"
            state, why = ENVMON_STATES.get(_number(row.get(state_column)), (UNKNOWN, ""))
            sensor = Sensor(kind, name, state, note=why if state != OK else "")
            if kind == TEMPERATURE:
                value, threshold = _number(row.get(3)), _number(row.get(4))
                if value is not None and -50 < value < 200:
                    sensor.value, sensor.unit = float(value), "°C"
                if threshold and 0 < threshold < 200:
                    limit = f"shuts down at {threshold} °C"
                    sensor.note = f"{sensor.note}, {limit}" if sensor.note else limit
            found.append(sensor)
    return found


def sensor_value(raw, scale, precision):
    """A sensor's value in its unit, from its raw value, scale (9: units, 10: kilo, 8: milli...) and precision."""
    return raw * 10.0 ** ((int(scale or 9) - 9) * 3 - int(precision or 0))


def sensor_types(rows, entry):
    """{entPhysicalIndex: type} of the sensors kept (temperatures, fans, power, and a transceiver's voltage, current
    and light), from a walk of the type column."""
    return {index[0]: value.value for index, value in column(rows, f"{entry}.{SENSOR_TYPE}").items()
            if len(index) == 1 and isinstance(value.value, int) and value.value in KEPT_TYPES}


def unit_text(value, unit):
    return f"{value:.0f} {unit}" if unit != "°C" else f"{value:g} °C"


@dataclass(frozen=True)
class Limit:
    """One of a sensor's CISCO-ENTITY-SENSOR-MIB thresholds: WARNING or CRITICAL, its relation (RELATIONS), its raw
    value (the sensor's scale and precision), its entSensorThresholdIndex, and whether settled_limits turned its
    relation around."""
    severity: str
    relation: int
    value: int
    number: int = 0
    turned: bool = False


def settled_limits(limits, kind_type, scale, precision):
    """These [Limit] with any relation the device gave turned around put right: a low-side limit above every one of
    the sensor's high-side limits, or a temperature's low-side limit of LOWEST_HIGH_TEMPERATURE °C or more, is a
    high-side one."""
    limits = [limit for limit in limits or [] if limit.relation in RELATIONS and limit.severity in PROBLEMS]
    highs = [limit.value for limit in limits if limit.relation in HIGH_RELATIONS]
    found = []
    for limit in limits:
        if limit.relation in LOW_RELATIONS and (
                (highs and limit.value > max(highs))
                or (kind_type == CELSIUS
                    and sensor_value(limit.value, scale, precision) >= LOWEST_HIGH_TEMPERATURE)):
            limit = Limit(limit.severity, TURNED_AROUND[limit.relation], limit.value, limit.number, True)
        found.append(limit)
    return found


def limit_crossed(raw, limit, index, verdicts):
    """Whether a sensor's raw value is past this Limit of it: the device's own verdict (verdicts {(entPhysicalIndex,
    entSensorThresholdIndex): crossed}) when it gives one and the relation wasn't turned around, else by comparing."""
    verdict = (verdicts or {}).get((index, limit.number))
    if verdict is not None and not limit.turned:
        return verdict
    return RELATIONS[limit.relation](raw, limit.value)


def threshold_verdicts(rows):
    """{(entPhysicalIndex, entSensorThresholdIndex): crossed} from entSensorThresholdEvaluation's rows."""
    found = {}
    for index, row in columns(rows, THRESHOLD_ENTRY).items():
        verdict = TRUTH_VALUES.get(_number(row.get(THRESHOLD_EVALUATION)))
        if len(index) == 2 and verdict is not None:
            found[index] = verdict
    return found


def entity_sensors(types, rows, entry, names=None, thresholds=None, verdicts=None):
    """[Sensor] from ENTITY-SENSOR-MIB's (or CISCO-ENTITY-SENSOR-MIB's) table: types {index: type} (sensor_types),
    rows its other columns for those, names {index: entPhysicalName}, thresholds {index: [Limit]} and verdicts (as
    limit_crossed's) CISCO-ENTITY-SENSOR-MIB's. A transceiver's sensors are left out."""
    names, thresholds = names or {}, thresholds or {}
    table = columns(rows, entry)
    found = []
    for index, kind_type in sorted(types.items()):
        if kind_type not in SENSOR_KINDS:
            continue
        row = table.get((index,), {})
        name = names.get(index) or f"{KIND_TEXT[SENSOR_KINDS[kind_type]]} {index}"
        if TRANSCEIVER.search(name):
            continue
        raw, scale, precision = (_number(row.get(column_)) for column_ in (SENSOR_VALUE, SENSOR_SCALE,
                                                                             SENSOR_PRECISION))
        state = SENSOR_STATUS_STATES.get(_number(row.get(SENSOR_STATUS)), UNKNOWN)
        unit = SENSOR_UNITS[kind_type]
        sensor = Sensor(SENSOR_KINDS[kind_type], name, state, unit=unit)
        if raw is not None and state != UNKNOWN:
            sensor.value = sensor_value(raw, scale, precision)
        if state == CRITICAL:
            sensor.note = "not working"
        elif state == UNKNOWN:
            sensor.note = "unavailable"
        limits, crossed = [], []
        for limit in settled_limits(thresholds.get(index), kind_type, scale, precision):
            severity, relation = limit.severity, limit.relation
            shown = sensor_value(limit.value, scale, precision)
            limits.append(f"{STATE_TEXT[severity].lower()} {RELATION_TEXT[relation]} {unit_text(shown, unit)}")
            if raw is not None and state == OK and limit_crossed(raw, limit, index, verdicts):
                crossed.append((STATE_ORDER[severity], severity, f"{RELATION_TEXT[relation]} {unit_text(shown, unit)}"))
        if crossed:
            _, sensor.state, sensor.note = max(crossed)  # The worst limit it's past
        elif limits and state == OK:
            sensor.note = ", ".join(sorted(set(limits), key=limits.index))
        found.append(sensor)
    return found


def sensor_thresholds(rows):
    """{entPhysicalIndex: [Limit]} from entSensorThresholdTable's rows."""
    found = {}
    for index, row in sorted(columns(rows, THRESHOLD_ENTRY).items()):
        if len(index) != 2:
            continue
        severity = SEVERITY_STATES.get(_number(row.get(THRESHOLD_SEVERITY)))
        relation, value = _number(row.get(THRESHOLD_RELATION)), _number(row.get(THRESHOLD_VALUE))
        if severity is None or relation is None or value is None:
            continue
        found.setdefault(index[0], []).append(Limit(severity, relation, value, index[1]))
    return found


def optic_measure(kind_type, name):
    """Which of a transceiver's measurements a sensor is (None: not one kept)."""
    if kind_type == CELSIUS:
        return OPT_TEMP
    if kind_type == VOLTS_DC:
        return OPT_VOLTAGE
    if kind_type == AMPERES:
        return OPT_BIAS
    if kind_type in (DBM, WATTS):
        return OPT_TX if TX_WORDS.search(name) else OPT_RX if RX_WORDS.search(name) else None
    return None


def optic_port(name):
    """(port, lane) a transceiver's sensor is of, from its name: "Te1/1/1 Receive Power Sensor" -> ("Te1/1/1", ""),
    "Ethernet1/49 Lane 2 Transceiver Bias Current Sensor" -> ("Ethernet1/49", "2")."""
    name = name.strip()
    match = PORT_NAME.match(name)
    if match:
        port = re.sub(r"\s+", "", match.group())
    else:
        port = MEASURE_START.split(name, 1)[0].strip(" -")
    lane = re.search(r"\blane\s?(\d+)", name, re.IGNORECASE)
    return port, lane.group(1) if lane else ""


def is_optic(kind_type, name):
    return kind_type in OPTIC_TYPES and bool(TRANSCEIVER.search(name)) and optic_measure(kind_type, name) is not None


def optic_reading(measure, kind_type, raw, scale, precision, status, limits, index=None, verdicts=None):
    """An OpticValue from a sensor's raw value, scale, precision and status, its thresholds [Limit], and the device's
    verdicts on them (as limit_crossed's, index its entPhysicalIndex)."""
    def convert(number_):
        value = sensor_value(number_, scale, precision)
        if kind_type == AMPERES:
            value *= 1000.0  # mA
        elif kind_type == WATTS:  # Light as watts: in dBm, as Cisco gives it
            value = 10.0 * math.log10(value * 1000.0) if value > 0 else -40.0
        return round(value, 4)

    found = OpticValue()
    if raw is None or status == UNKNOWN:
        found.state, found.why = ABSENT, "unavailable"
        return found
    found.value = convert(raw)
    if status == CRITICAL:
        found.state, found.why = CRITICAL, "not working"
    low, high = [None, None], [None, None]
    crossed = None
    for limit in settled_limits(limits, kind_type, scale, precision):
        severity, relation = limit.severity, limit.relation
        shown = round(convert(limit.value), 2)
        side = low if relation in LOW_RELATIONS else high if relation in HIGH_RELATIONS else None
        if side is not None and side[severity == CRITICAL] is None:
            side[severity == CRITICAL] = shown
        if status == OK and limit_crossed(raw, limit, index, verdicts):
            if crossed is None or STATE_ORDER[severity] > STATE_ORDER[crossed[0]]:
                crossed = (severity, f"{RELATION_TEXT[relation]} {optic_text(shown, measure)}")
    found.low, found.high = tuple(low), tuple(high)
    if crossed is not None:
        found.state, found.why = crossed
    return found


def settle_dark(optic):
    """No light in (NO_LIGHT_DBM or less): the receive power isn't judged. Laser off (the port shut down): nor are the
    transmit power and bias current."""
    rx, tx, bias = (optic.values.get(measure) for measure in (OPT_RX, OPT_TX, OPT_BIAS))
    if rx is not None and rx.value is not None and rx.value <= NO_LIGHT_DBM:
        rx.state, rx.why = ABSENT, NO_LIGHT
    if tx is not None and tx.value is not None and tx.value <= NO_LIGHT_DBM:
        for value in (tx, bias):
            if value is not None:
                value.state, value.why = ABSENT, LASER_OFF


def transceivers(types, rows, entry, names=None, thresholds=None, verdicts=None):
    """[Transceiver] from ENTITY-SENSOR-MIB's (or CISCO-ENTITY-SENSOR-MIB's) table: types {index: type} of the
    transceivers' sensors, rows its columns for those, names {index: entPhysicalName}, thresholds and verdicts as
    entity_sensors'."""
    names, thresholds = names or {}, thresholds or {}
    table = columns(rows, entry)
    found = {}
    for index, kind_type in sorted(types.items()):
        name = names.get(index, "")
        measure = optic_measure(kind_type, name)
        if measure is None:
            continue
        row = table.get((index,), {})
        port, lane = optic_port(name)
        optic = found.setdefault((port, lane), Transceiver(port, lane))
        if measure in optic.values:
            continue
        status = SENSOR_STATUS_STATES.get(_number(row.get(SENSOR_STATUS)), UNKNOWN)
        optic.values[measure] = optic_reading(measure, kind_type, _number(row.get(SENSOR_VALUE)),
                                              _number(row.get(SENSOR_SCALE)), _number(row.get(SENSOR_PRECISION)),
                                              status, thresholds.get(index), index, verdicts)
    for optic in found.values():
        settle_dark(optic)
    return sorted(found.values(), key=lambda optic: natural_key(optic.label))


def host_cpus(rows, names=None):
    """[Cpu] from hrProcessorLoad (each processor's load over the last minute), named by hrDeviceDescr when they
    differ (a Palo Alto's management and data planes)."""
    names = names or {}
    loads = {index[0]: _percent(value) for index, value in column(rows, HR_PROCESSOR_LOAD).items() if len(index) == 1}
    loads = {index: value for index, value in loads.items() if value is not None}
    distinct = len({names.get(index) for index in loads}) == len(loads) and all(names.get(index) for index in loads)
    found = []
    for number_, (index, value) in enumerate(sorted(loads.items()), 1):
        name = names[index] if distinct else (f"CPU {number_}" if len(loads) > 1 else "CPU")
        found.append(Cpu(name, one_minute=value))
    return found


def ram_indexes(type_rows):
    """The rows of hrStorageTable that are RAM, from its walked type column."""
    return [index[0] for index, value in column(type_rows, f"{HR_STORAGE_ENTRY}.{HR_STORAGE_TYPE}").items()
            if len(index) == 1 and value.tag == OBJECT_ID and oid_text(value.value) == HR_STORAGE_RAM]


def host_ram(rows):
    """[Pool] of hrStorageTable's RAM rows (asked for by GET)."""
    found = []
    for index, row in sorted(columns(rows, HR_STORAGE_ENTRY).items()):
        units, size, used = (_number(row.get(column_)) for column_ in (HR_STORAGE_UNITS, HR_STORAGE_SIZE,
                                                                         HR_STORAGE_USED))
        if not units or not size or used is None:
            continue
        found.append(Pool(text(row.get(HR_STORAGE_DESCR)) or "RAM", float(used) * units, float(size) * units))
    return found[:1] if len(found) > 1 and any(pool.name.lower().startswith("physical") for pool in found[:1]) \
        else found


def ucd_values(rows):
    """(CPU busy %, Pool or None) from UCD-SNMP-MIB's ssCpuIdle and memory scalars."""
    values = {oid_text(oid): _number(value) for oid, value in rows}
    idle = values.get(UCD_CPU_IDLE)
    cpu = 100.0 - idle if idle is not None and 0 <= idle <= 100 else None
    total, free = values.get(UCD_MEMORY["total"]), values.get(UCD_MEMORY["free"])
    pool = None
    if total and free is not None:
        used = total - free - (values.get(UCD_MEMORY["buffers"]) or 0) - (values.get(UCD_MEMORY["cached"]) or 0)
        pool = Pool("Real memory", max(0.0, float(used)) * 1024, float(total) * 1024)
    return cpu, pool


def lm_sensors(rows):
    """[Sensor] of lm-sensors' temperatures and fans (LM-SENSORS-MIB)."""
    found = []
    for entry, kind in ((LM_TEMPERATURE, TEMPERATURE), (LM_FAN, FAN)):
        for index, row in sorted(columns(rows, entry).items()):
            value = _number(row.get(3))
            if value is None:
                continue
            name = text(row.get(2)) or f"{KIND_TEXT[kind]} {index[-1]}"
            if kind == TEMPERATURE:
                found.append(Sensor(TEMPERATURE, name, OK, value / 1000.0, "°C"))
            else:
                found.append(Sensor(FAN, name, OK if value > 0 else WARNING, float(value), "RPM",
                                    "" if value > 0 else "not spinning"))
    return found


def aruba_health(rows):
    """([Cpu], [Pool], [Sensor]) from an ArubaOS controller's WLSX-SYSTEMEXT-MIB."""
    cpus = []
    for number_, (index, row) in enumerate(sorted(columns(rows, ARUBA_PROCESSOR).items()), 1):
        load = _percent(row.get(3))
        if load is not None:
            cpus.append(Cpu(text(row.get(2)) or f"CPU {number_}", one_minute=load))
    pools = []
    for index, row in sorted(columns(rows, ARUBA_MEMORY).items()):
        size, used = _number(row.get(2)), _number(row.get(3))
        if size and used is not None:
            pools.append(Pool("Memory", float(used) * 1024, float(size) * 1024))
    sensors = []
    for entry, kind in ((ARUBA_FAN, FAN), (ARUBA_SUPPLY, POWER)):
        for index, row in sorted(columns(rows, entry).items()):
            state = ARUBA_STATES.get(_number(row.get(2)), UNKNOWN)
            sensors.append(Sensor(kind, f"{KIND_TEXT[kind]} {index[-1]}", state,
                                  note="inactive" if state == CRITICAL else ""))
    for oid, value in rows:
        if oid_text(oid) == ARUBA_TEMPERATURE:
            match = re.search(r"-?\d+(?:\.\d+)?", text(value))
            if match:
                sensors.append(Sensor(TEMPERATURE, "Internal temperature", OK, float(match.group()), "°C"))
    return cpus, pools, sensors


def normal_name(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())


def merge_sensors(envmon_sensors, entity):
    """One list from CISCO-ENVMON-MIB's sensors and ENTITY-SENSOR's: the entity sensors' temperatures replace
    ENVMON's (they have values and thresholds); a fan speed or power reading goes on the ENVMON fan or supply whose
    name it starts with (kept as its own otherwise)."""
    entity_temperatures = [sensor for sensor in entity if sensor.kind == TEMPERATURE]
    found = [sensor for sensor in envmon_sensors if not (entity_temperatures and sensor.kind == TEMPERATURE)]
    found += entity_temperatures
    for sensor in entity:
        if sensor.kind == TEMPERATURE:
            continue
        key = normal_name(sensor.name)
        match = next((other for other in found if other.kind == sensor.kind and other.value is None
                      and normal_name(other.name) and key.startswith(normal_name(other.name))), None)
        if match is not None:
            match.value, match.unit = sensor.value, sensor.unit
            if STATE_ORDER[sensor.state] > STATE_ORDER[match.state]:
                match.state = sensor.state
                match.note = sensor.note
            elif sensor.note and not match.note:
                match.note = sensor.note
        else:
            found.append(sensor)
    return found


# ----------------------------------------------------------------- Reading a device

@dataclass
class DeviceCache:
    """What's worth remembering about a device between reads: which MIBs answered, its entities' names, its RAM
    rows, its sensors' types and thresholds. Read again every RECHECK_SECONDS."""
    sources: set = None  # None: not looked yet
    names: dict = field(default_factory=dict)  # entPhysicalIndex -> name
    hr_names: dict = field(default_factory=dict)  # hrDeviceIndex -> description
    ram: list = field(default_factory=list)  # hrStorageIndex of RAM
    types: dict = field(default_factory=dict)  # Source -> {index: sensor type}
    thresholds: dict = field(default_factory=dict)
    scales: dict = field(default_factory=dict)  # Source -> {index: (scale, precision)} of its sensors
    checked: float = 0.0


def walk(client, root):
    return list(client.walk(parse_oid(root)))


def get(client, oids):
    found = []
    for start in range(0, len(oids), GET_BATCH):
        found += [(oid, value) for oid, value in client.get(oids[start:start + GET_BATCH]) if not value.is_exception]
    return found


def scale_rows(entry, scales, indexes):
    """(oid, Value) pairs of these sensors' remembered scale and precision, as a GET would give them."""
    found = []
    for index in indexes:
        scale, precision = scales.get(index, (None, None))
        for column_, value in ((SENSOR_SCALE, scale), (SENSOR_PRECISION, precision)):
            if value is not None:
                found.append((parse_oid(f"{entry}.{column_}.{index}"), Value(INTEGER, value)))
    return found


def entity_names(client, indexes):
    """{entPhysicalIndex: entPhysicalName (or its description)} of these entities."""
    indexes = sorted(set(index for index in indexes if isinstance(index, int) and index > 0))
    if not indexes:
        return {}
    rows = get(client, [parse_oid(f"{ENT_PHYSICAL_NAME}.{index}") for index in indexes])
    names = {index[0]: text(value) for index, value in column(rows, ENT_PHYSICAL_NAME).items() if text(value)}
    missing = [index for index in indexes if index not in names]
    if missing:
        rows = get(client, [parse_oid(f"{ENT_PHYSICAL_DESCR}.{index}") for index in missing])
        names.update({index[0]: text(value) for index, value in column(rows, ENT_PHYSICAL_DESCR).items()
                      if text(value)})
    return names


def read_device(client, cache, clock=time.time, cpu_limits=CPU_LIMITS, memory_limits=MEMORY_LIMITS):
    """A device's Reading, with what's remembered of it in cache (a DeviceCache, updated). Raises SnmpError (or
    OSError) when the device doesn't answer at all."""
    now = clock()
    fresh = cache.sources is None or now - cache.checked > RECHECK_SECONDS
    if fresh:
        cache.sources, cache.names, cache.hr_names, cache.ram, cache.types, cache.thresholds, cache.scales = \
            set(ALL_SOURCES), {}, {}, [], {}, {}, {}
        cache.checked = now
    answered, reading = set(), Reading(cpu_limits=cpu_limits, memory_limits=memory_limits)
    sources = cache.sources
    names = cache.names
    cpu_rows = []
    pools, envmon_sensors, entity, extra, optics = [], [], [], [], []
    errors = 0

    def attempt(source, work):
        nonlocal errors
        if source not in sources:
            return
        try:
            if work():
                answered.add(source)
        except SnmpError as error:
            if str(error).startswith("No answer"):
                raise  # It isn't answering at all: asking for the rest would only time out again and again
            errors += 1  # Refused (v1's noSuchName, say): the next MIB may still answer

    def read_cpu():
        rows = walk(client, CPU_ENTRY)  # The whole entry: one or two requests a CPU
        cpu_rows.extend(rows)
        physical = [_number(value) for index, value in column(rows, f"{CPU_ENTRY}.{CPU_PHYSICAL}").items()]
        wanted = [index for index in physical if index and index not in names]
        if wanted and len(physical) > 1:
            names.update(entity_names(client, wanted))
        cpus = cisco_cpus(rows, names if len(physical) > 1 else {})
        reading.cpus.extend(cpus)
        return bool(cpus)

    def read_cemp():
        rows = []
        for column_ in (CEMP_NAME, CEMP_USED, CEMP_FREE, CEMP_HC_USED, CEMP_HC_FREE):
            rows += walk(client, f"{CEMP_ENTRY}.{column_}")
        entities = {index[0] for index in columns(rows, CEMP_ENTRY) if len(index) == 2}
        wanted = [index for index in entities if index not in names]
        if wanted and len(entities) > 1:
            names.update(entity_names(client, wanted))
        found = cemp_pools(rows, names)
        pools.extend(found)
        return bool(found)

    def read_pool():
        if pools:  # The enhanced pools answered: the same memory
            return False
        rows = []
        for column_ in (POOL_NAME, POOL_USED, POOL_FREE):
            rows += walk(client, f"{POOL_ENTRY}.{column_}")
        found = cisco_pools(rows)
        pools.extend(found)
        return bool(found)

    def read_envmon():
        found = envmon(walk(client, ENVMON))
        envmon_sensors.extend(found)
        return bool(found)

    def read_sensors(source, entry):
        def work():
            types = cache.types.get(source)
            if types is None:
                types = sensor_types(walk(client, f"{entry}.{SENSOR_TYPE}"), entry)
                cache.types[source] = types
                wanted = [index for index in types if index not in names]
                names.update(entity_names(client, wanted))
                if source == CISCO_SENSORS and types:
                    rows = []
                    for column_ in (THRESHOLD_SEVERITY, THRESHOLD_RELATION, THRESHOLD_VALUE):
                        rows += walk(client, f"{THRESHOLD_ENTRY}.{column_}")
                    cache.thresholds = {index: limits for index, limits in sensor_thresholds(rows).items()
                                        if index in types}
            box = {index: kind_type for index, kind_type in types.items() if kind_type in SENSOR_KINDS
                   and not TRANSCEIVER.search(names.get(index, ""))}
            ports = {index: kind_type for index, kind_type in types.items()
                     if is_optic(kind_type, names.get(index, ""))}
            kept = sorted(set(box) | set(ports))
            if not kept:
                return False
            scales = cache.scales.get(source) or {}
            limits = cache.thresholds if source == CISCO_SENSORS else {}
            # The device's verdict on each threshold, asked with the values (it changes as they do)
            asked_verdicts = [parse_oid(f"{THRESHOLD_ENTRY}.{THRESHOLD_EVALUATION}.{index}.{limit.number}")
                              for index in kept for limit in limits.get(index, [])]
            if all(index in scales for index in kept):  # Scale and precision don't change: only the rest is asked
                rows = get(client, [parse_oid(f"{entry}.{column_}.{index}") for index in kept
                                    for column_ in (SENSOR_VALUE, SENSOR_STATUS)] + asked_verdicts)
                rows += scale_rows(entry, scales, kept)
            else:
                rows = get(client, [parse_oid(f"{entry}.{column_}.{index}") for index in kept
                                    for column_ in SENSOR_DETAILS] + asked_verdicts)
                cache.scales[source] = {index[0]: (row[SENSOR_SCALE].value, row[SENSOR_PRECISION].value)
                                        for index, row in columns(rows, entry).items() if len(index) == 1
                                        and _number(row.get(SENSOR_SCALE)) is not None
                                        and _number(row.get(SENSOR_PRECISION)) is not None}
            verdicts = threshold_verdicts(rows) if asked_verdicts else {}
            found = entity_sensors(box, rows, entry, names, limits, verdicts)
            found_optics = transceivers(ports, rows, entry, names, limits, verdicts)
            entity.extend(found)
            optics.extend(found_optics)
            return bool(found or found_optics)
        return work

    def read_hr_cpu():
        rows = walk(client, HR_PROCESSOR_LOAD)
        indexes = [index[0] for index in column(rows, HR_PROCESSOR_LOAD) if len(index) == 1]
        if len(indexes) > 1 and not cache.hr_names:
            found = get(client, [parse_oid(f"{HR_DEVICE_DESCR}.{index}") for index in indexes])
            cache.hr_names = {index[0]: text(value) for index, value in column(found, HR_DEVICE_DESCR).items()}
        cpus = host_cpus(rows, cache.hr_names)
        if cpus and not reading.cpus:
            reading.cpus.extend(cpus)
        return bool(cpus)

    def read_hr_ram():
        if not cache.ram:
            cache.ram = ram_indexes(walk(client, f"{HR_STORAGE_ENTRY}.{HR_STORAGE_TYPE}"))
        if not cache.ram:
            return False
        rows = get(client, [parse_oid(f"{HR_STORAGE_ENTRY}.{column_}.{index}") for index in cache.ram
                            for column_ in (HR_STORAGE_DESCR, HR_STORAGE_UNITS, HR_STORAGE_SIZE, HR_STORAGE_USED)])
        found = host_ram(rows)
        if found and not pools:
            pools.extend(found)
        return bool(found)

    def read_ucd():
        rows = get(client, [parse_oid(UCD_CPU_IDLE)] + [parse_oid(value) for value in UCD_MEMORY.values()])
        cpu, pool = ucd_values(rows)
        if cpu is not None and not reading.cpus:
            reading.cpus.append(Cpu("CPU", one_minute=cpu))
        if pool is not None:
            pools[:] = [pool]  # Less buffers and cache: truer than hrStorage's RAM
        return cpu is not None or pool is not None

    def read_lm():
        rows = walk(client, LM_TEMPERATURE) + walk(client, LM_FAN)
        found = lm_sensors(rows)
        extra.extend(found)
        return bool(found)

    def read_aruba():
        rows = []
        for root in (ARUBA_PROCESSOR, ARUBA_MEMORY, ARUBA_FAN, ARUBA_SUPPLY):
            rows += walk(client, root)
        rows += get(client, [parse_oid(ARUBA_TEMPERATURE)])
        cpus, found_pools, sensors = aruba_health(rows)
        if cpus and not reading.cpus:
            reading.cpus.extend(cpus)
        if found_pools and not pools:
            pools.extend(found_pools)
        extra.extend(sensors)
        return bool(cpus or found_pools or sensors)

    try:
        attempt(CISCO_CPU, read_cpu)
        attempt(CISCO_CEMP, read_cemp)
        attempt(CISCO_POOL, read_pool)
        attempt(CISCO_ENVMON, read_envmon)
        attempt(CISCO_SENSORS, read_sensors(CISCO_SENSORS, CISCO_SENSOR_ENTRY))
        if not entity and not optics:  # Cisco's own sensors answered: ENTITY-SENSOR-MIB has the same ones
            attempt(SENSORS, read_sensors(SENSORS, SENSOR_ENTRY))
        attempt(HR_CPU, read_hr_cpu)
        attempt(HR_RAM, read_hr_ram)
        attempt(UCD, read_ucd)
        attempt(LM, read_lm)
        attempt(ARUBA_HEALTH, read_aruba)
    except SnmpError:
        if fresh:
            cache.sources = None  # Not answering: look over everything next time
        raise
    if not pools and cpu_rows:
        pools.extend(cisco_cpu_memory(cpu_rows, names))
    if fresh:
        if not answered and errors:
            cache.sources = None  # Not answering: look over everything next time
            raise SnmpError("The device didn't answer.")
        cache.sources = answered
    reading.pools = pools
    reading.sensors = merge_sensors(envmon_sensors, entity) + extra
    reading.optics = optics
    reading.at = clock()
    return reading


def targets_of(network_map):
    """The keys of the map's devices whose hardware is read: the network devices that answer SNMP."""
    return [key for key, device in network_map.devices.items()
            if device.source == SNMP and device.mgmt_ip and device.kind in NETWORK_KINDS]


def poll(targets, caches, client_factory, workers=WORKERS, clock=time.time, cpu_limits=CPU_LIMITS,
         memory_limits=MEMORY_LIMITS):
    """Read every target's hardware: targets [(device key, address, credential, version, timeout)]; caches {device
    key: DeviceCache} (added to). Returns {device key: Reading}, leaving out devices that didn't answer or have
    nothing to say."""
    def read(target):
        key, address, credential, version, timeout = target[:5]
        cache = caches.setdefault(key, DeviceCache())
        try:
            client = client_factory(address, credential, version, timeout=timeout, retries=0)
            return key, read_device(client, cache, clock, cpu_limits, memory_limits)
        except (SnmpError, OSError, ValueError):
            return key, None

    if not targets:
        return {}
    found = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as executor:
        for key, reading in executor.map(read, targets):
            if reading is not None and not reading.empty:
                found[key] = reading
    return found


# ----------------------------------------------------------------- Changes, for the logs

def device_name(label, address):
    return f"{label} ({address})" if address and address != label else label


def changes(label, address, before, after):
    """What to log when a device's hardware goes from one Reading to the next (before None: the first reading, where
    only what's wrong is said): [(state, text)]."""
    if after is None:
        return []
    name = device_name(label, address)
    old = before.items() if before is not None else {}
    new = after.items()
    found = []
    for item, (state, what, value) in new.items():
        was = old.get(item, (None,))[0]
        if state == was or (state not in PROBLEMS and was not in PROBLEMS):
            continue
        if state in PROBLEMS:
            text_ = problem_text(item, what, state, value, after)
            text_ = text_[0].upper() + text_[1:]
            found.append((state, f"{name}: {text_}" + (f", was {STATE_TEXT[was].lower()}" if was in PROBLEMS
                                                       else "")))
        elif state == ABSENT and item.startswith(f"{OPTIC}:"):  # Dark now, or its laser off: not judged
            found.append((OK, f"{name}: {item_label(item, what)} no longer {STATE_TEXT[was].lower()}"
                          + (f" ({value})" if value else "")))
        else:
            found.append((OK, f"{name}: {item_label(item, what)} back to normal"
                          + (f" ({value})" if value else "")))
    if before is not None:
        for item, (state, what, _value) in old.items():
            if item not in new and state in PROBLEMS and item.split(":", 1)[0] in (FAN, POWER, OPTIC):
                found.append((OK, f"{name}: {item_label(item, what)} no longer reported"))
    return found


# ----------------------------------------------------------------- Shared as JSON

def summary_of(readings):
    """{device key: Reading.to_json()} to share (the Map Watcher's summary, status.db)."""
    return {key: reading.to_json() for key, reading in readings.items()}


def from_summary(items):
    """{device key: Reading} from summary_of's JSON (anything that isn't one left out)."""
    found = {}
    for key, item in (items or {}).items() if isinstance(items, dict) else ():
        reading = Reading.from_json(item)
        if reading is not None:
            found[str(key)] = reading
    return found


# ----------------------------------------------------------------- Graphed

CPU_METRIC, MEMORY_METRIC = "cpu", "memory"
METRIC_KINDS = {TEMPERATURE: "temp", FAN: "fan", POWER: "power"}
METRIC_UNITS = {CPU_METRIC: "%", MEMORY_METRIC: "%", "temp": "°C", "fan": "RPM", "power": "W", OPT_RX: "dBm",
                OPT_TX: "dBm"}
LIGHT = "light"  # The graph of transceivers' light: one's Rx and Tx power, or every one's Rx
# The graphs of a device's hardware, as NOMAD's Hardware tab and the dashboard offer them: (code, name, unit)
GRAPHS = [("load", "CPU and Memory", "%"), ("temp", "Temperatures", "°C"), ("fan", "Fan Speeds", "RPM"),
          ("power", "Power", "W"), (LIGHT, "Transceiver Light", "dBm")]
GRAPH_UNITS = {code: unit for code, _name, unit in GRAPHS}


def metrics(reading):
    """[(metric, value)] of a reading to keep for graphs: "cpu", "memory", and "temp:<name>", "fan:<name>" and
    "power:<name>" for the sensors with values (at most HISTORY_SENSORS of each)."""
    found = []
    if reading.cpu is not None:
        found.append((CPU_METRIC, round(reading.cpu, 2)))
    if reading.memory is not None:
        found.append((MEMORY_METRIC, round(reading.memory, 2)))
    for kind, prefix in METRIC_KINDS.items():
        seen = set()
        for sensor in reading.of_kind(kind):
            if sensor.value is None or not math.isfinite(sensor.value) or sensor.name in seen:
                continue
            seen.add(sensor.name)
            if len(seen) > HISTORY_SENSORS:
                break
            found.append((f"{prefix}:{sensor.name}", round(sensor.value, 2)))
    for optic in reading.optics[:HISTORY_OPTICS]:
        for measure in (OPT_RX, OPT_TX):
            value = optic.values.get(measure)
            if value is not None and value.value is not None and value.state != ABSENT and math.isfinite(value.value):
                found.append((f"{measure}:{optic.label}", round(value.value, 2)))
    return found


def graph_metrics(reading, graph, port=""):
    """The metrics a graph draws of a device: "load" its CPU and memory; "temp", "fan" or "power" its sensors'; LIGHT
    a transceiver's Rx and Tx power (port: its label), or with no port every transceiver's Rx (at most
    HISTORY_SENSORS)."""
    if graph == "load":
        return [CPU_METRIC, MEMORY_METRIC]
    if reading is None:
        return []
    if graph == LIGHT:
        if port:
            return [f"{OPT_RX}:{port}", f"{OPT_TX}:{port}"] if reading.optic(port) is not None else []
        return [f"{OPT_RX}:{optic.label}" for optic in reading.optics[:HISTORY_OPTICS]
                if OPT_RX in optic.values][:HISTORY_SENSORS]
    return [metric for metric, _ in metrics(reading) if metric.startswith(f"{graph}:")]


def graph_series_name(metric, port=""):
    """A series' name on a graph: "Rx" and "Tx" on one transceiver's graph, else metric_name's."""
    if port and metric.split(":", 1)[0] in (OPT_RX, OPT_TX):
        return "Rx" if metric.startswith(f"{OPT_RX}:") else "Tx"
    return metric_name(metric)


def port_context(network_map, device_key):
    """{port_key(port): (description, what it connects to)} of a device's ports on the map, for its transceivers."""
    from .model import port_key
    device = network_map.devices.get(device_key) if network_map is not None else None
    if device is None:
        return {}
    found = {port_key(port): [description or "", ""] for port, description in (device.port_descriptions or {}).items()}
    for link in network_map.links:
        if device_key not in (link.a, link.b) or link.a == link.b:
            continue
        other = network_map.devices.get(link.other(device_key))
        if other is None:
            continue
        entry = found.setdefault(port_key(link.port_on(device_key)), ["", ""])
        entry[1] = f"{other.label} {link.port_on(other.key)}".strip()
    return {key: tuple(value) for key, value in found.items()}


def optic_context(context, optic):
    """(description, connects to) of a transceiver's port, from port_context's."""
    from .model import port_key
    return context.get(port_key(optic.port), ("", ""))


def metric_unit(metric):
    return METRIC_UNITS.get(metric.split(":", 1)[0], "")


def metric_name(metric):
    """What a metric is called on a graph: "CPU", "Memory", or the sensor's name."""
    if metric == CPU_METRIC:
        return "CPU"
    if metric == MEMORY_METRIC:
        return "Memory"
    return metric.split(":", 1)[1] if ":" in metric else metric
