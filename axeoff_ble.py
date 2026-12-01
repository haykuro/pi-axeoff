#!/usr/bin/env python3
"""axeoff_ble: passive BLE scanner for Linux / Raspberry Pi. Standard library only.

Talks straight to the Bluetooth controller over a raw HCI socket:

  * passive scan only (no SCAN_REQ): the radio never transmits
  * duplicate filtering off, so RSSI keeps updating while a device is in range
  * legacy LE scan commands, falling back to the extended (BT 5) ones when the
    kernel already put the controller in extended mode

Detects Axon gear by default (OUI 00:25:DF, company ID 0x034D, 16-bit service
UUIDs 0xFC81 / 0xFE6B / 0xFE6C). Extra MAC prefixes, company IDs and UUIDs can
be added on the command line.

Needs root (or CAP_NET_RAW) and a powered-on adapter:

    sudo python3 axeoff_ble.py              # Axon detections
    sudo python3 axeoff_ble.py --json       # one JSON object per line
    sudo python3 axeoff_ble.py --all        # print every advert too

Written from the Bluetooth Core Specification (HCI, Vol 4 Part E; AD types,
Supplement Part A). It shares no code with the rest of this repository.
"""
from __future__ import annotations

import argparse
import json
import signal
import select
import socket
import struct
import sys
import time
from dataclasses import dataclass, field

# --- HCI constants ------------------------------------------------------------

AF_BLUETOOTH = getattr(socket, "AF_BLUETOOTH", 31)
BTPROTO_HCI = getattr(socket, "BTPROTO_HCI", 1)
SOL_HCI = getattr(socket, "SOL_HCI", 0)
HCI_FILTER = getattr(socket, "HCI_FILTER", 2)

HCI_COMMAND_PKT = 0x01
HCI_EVENT_PKT = 0x04

EVT_CMD_COMPLETE = 0x0E
EVT_CMD_STATUS = 0x0F
EVT_LE_META = 0x3E
LE_ADV_REPORT = 0x02
LE_EXT_ADV_REPORT = 0x0D


def _op(ogf: int, ocf: int) -> int:
    return (ogf << 10) | ocf


OP_LE_SET_SCAN_PARAMS = _op(0x08, 0x000B)
OP_LE_SET_SCAN_ENABLE = _op(0x08, 0x000C)
OP_LE_SET_EXT_SCAN_PARAMS = _op(0x08, 0x0041)
OP_LE_SET_EXT_SCAN_ENABLE = _op(0x08, 0x0042)

STATUS_OK = 0x00
STATUS_UNKNOWN_COMMAND = 0x01
STATUS_COMMAND_DISALLOWED = 0x0C

ADDR_TYPES = {0: "public", 1: "random", 2: "public-id", 3: "random-id", 0xFF: "anon"}

# AD types (Assigned Numbers, "Common Data Types")
AD_FLAGS = 0x01
AD_UUID16 = (0x02, 0x03)
AD_UUID32 = (0x04, 0x05)
AD_UUID128 = (0x06, 0x07)
AD_NAME = (0x08, 0x09)
AD_TX_POWER = 0x0A
AD_SVC_DATA16 = 0x16
AD_SVC_DATA32 = 0x20
AD_SVC_DATA128 = 0x21
AD_MANUFACTURER = 0xFF

BASE_UUID_SUFFIX = "-0000-1000-8000-00805f9b34fb"


# --- Parsing ------------------------------------------------------------------

def fmt_addr(raw: bytes) -> str:
    """HCI carries addresses little-endian; print them the usual way round."""
    return ":".join(f"{b:02X}" for b in reversed(raw))


def fmt_uuid128(raw: bytes) -> str:
    h = bytes(reversed(raw)).hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


@dataclass
class Advert:
    addr: str
    addr_type: int
    rssi: int | None
    data: bytes
    scan_rsp: bool = False
    extended: bool = False

    @property
    def addr_type_name(self) -> str:
        return ADDR_TYPES.get(self.addr_type, f"0x{self.addr_type:02X}")


@dataclass
class AdFields:
    flags: int | None = None
    name: str | None = None
    tx_power: int | None = None
    uuid16: set[int] = field(default_factory=set)
    uuid32: set[int] = field(default_factory=set)
    uuid128: set[str] = field(default_factory=set)
    manufacturer: list[tuple[int, bytes]] = field(default_factory=list)
    service_data: dict[str, bytes] = field(default_factory=dict)

    @property
    def company_ids(self) -> set[int]:
        return {cid for cid, _ in self.manufacturer}


def _add_uuid128(f: AdFields, raw: bytes) -> str:
    u = fmt_uuid128(raw)
    f.uuid128.add(u)
    # A 128-bit UUID built on the Bluetooth base UUID is really a 16-bit one.
    if u.startswith("0000") and u.endswith(BASE_UUID_SUFFIX):
        f.uuid16.add(int(u[4:8], 16))
    return u


def parse_ad(data: bytes) -> AdFields:
    """Parse advertising / scan-response data into its AD structures."""
    f = AdFields()
    i = 0
    while i < len(data):
        ln = data[i]
        if ln == 0:  # zero-length structure: rest is padding
            break
        if i + 1 + ln > len(data):  # truncated structure
            break
        t, v = data[i + 1], data[i + 2:i + 1 + ln]
        i += 1 + ln
        if t == AD_FLAGS and v:
            f.flags = v[0]
        elif t in AD_NAME:
            f.name = v.decode("utf-8", "replace")
        elif t == AD_TX_POWER and v:
            f.tx_power = struct.unpack("b", v[:1])[0]
        elif t in AD_UUID16:
            for j in range(0, len(v) - 1, 2):
                f.uuid16.add(struct.unpack_from("<H", v, j)[0])
        elif t in AD_UUID32:
            for j in range(0, len(v) - 3, 4):
                f.uuid32.add(struct.unpack_from("<I", v, j)[0])
        elif t in AD_UUID128:
            for j in range(0, len(v) - 15, 16):
                _add_uuid128(f, v[j:j + 16])
        elif t == AD_SVC_DATA16 and len(v) >= 2:
            u = struct.unpack_from("<H", v)[0]
            f.uuid16.add(u)
            f.service_data[f"0x{u:04X}"] = bytes(v[2:])
        elif t == AD_SVC_DATA32 and len(v) >= 4:
            u = struct.unpack_from("<I", v)[0]
            f.uuid32.add(u)
            f.service_data[f"0x{u:08X}"] = bytes(v[4:])
        elif t == AD_SVC_DATA128 and len(v) >= 16:
            f.service_data[_add_uuid128(f, v[:16])] = bytes(v[16:])
        elif t == AD_MANUFACTURER and len(v) >= 2:
            f.manufacturer.append((struct.unpack_from("<H", v)[0], bytes(v[2:])))
    return f


def _rssi(v: int) -> int | None:
    return None if v == 127 else v  # 127 = "not available"


def _parse_legacy_reports(b: bytes) -> list[Advert]:
    # Num_Reports, then per report: Event_Type, Address_Type, Address[6],
    # Data_Length, Data, RSSI. Parsed sequentially, as Linux does.
    out: list[Advert] = []
    if not b:
        return out
    i = 1
    for _ in range(b[0]):
        if i + 9 > len(b):
            break
        etype, atype = b[i], b[i + 1]
        addr = fmt_addr(b[i + 2:i + 8])
        dlen = b[i + 8]
        i += 9
        if i + dlen + 1 > len(b):
            break
        data = bytes(b[i:i + dlen])
        rssi = struct.unpack_from("b", b, i + dlen)[0]
        i += dlen + 1
        out.append(Advert(addr, atype, _rssi(rssi), data, scan_rsp=(etype == 0x04)))
    return out


# Event_Type(2) Address_Type(1) Address(6) Primary_PHY(1) Secondary_PHY(1)
# Advertising_SID(1) TX_Power(1) RSSI(1) Periodic_Adv_Interval(2)
# Direct_Address_Type(1) Direct_Address(6) Data_Length(1)
_EXT_REPORT = struct.Struct("<HB6sBBBbbHB6sB")


def _parse_ext_reports(b: bytes) -> list[Advert]:
    out: list[Advert] = []
    if not b:
        return out
    i = 1
    for _ in range(b[0]):
        if i + _EXT_REPORT.size > len(b):
            break
        (etype, atype, raw_addr, _pphy, _sphy, _sid, _txp, rssi,
         _pai, _dat, _daddr, dlen) = _EXT_REPORT.unpack_from(b, i)
        i += _EXT_REPORT.size
        if i + dlen > len(b):
            break
        data = bytes(b[i:i + dlen])
        i += dlen
        # Bits 5-6 of Event_Type flag fragmented data; fragments are reported
        # as-is (all signatures here fit in a single legacy-sized advert).
        out.append(Advert(fmt_addr(raw_addr), atype, _rssi(rssi), data,
                          scan_rsp=bool(etype & 0x08), extended=True))
    return out


def parse_event(pkt: bytes) -> list[Advert]:
    """Turn one HCI event packet (leading 0x04 included) into adverts."""
    if len(pkt) < 4 or pkt[0] != HCI_EVENT_PKT or pkt[1] != EVT_LE_META:
        return []
    body = pkt[3:3 + pkt[2]]
    if not body:
        return []
    if body[0] == LE_ADV_REPORT:
        return _parse_legacy_reports(body[1:])
    if body[0] == LE_EXT_ADV_REPORT:
        return _parse_ext_reports(body[1:])
    return []


def command_result(pkt: bytes) -> tuple[int, int] | None:
    """(opcode, status) for a Command Complete / Command Status event."""
    if len(pkt) < 3 or pkt[0] != HCI_EVENT_PKT:
        return None
    body = pkt[3:3 + pkt[2]]
    if pkt[1] == EVT_CMD_COMPLETE and len(body) >= 4:
        return struct.unpack_from("<H", body, 1)[0], body[3]
    if pkt[1] == EVT_CMD_STATUS and len(body) >= 4:
        return struct.unpack_from("<H", body, 2)[0], body[0]
    return None


def hci_filter() -> bytes:
    """struct hci_ufilter: event packets only, every event code.

    The struct is { u32 type_mask; u32 event_mask[2]; u16 opcode; } plus 2
    bytes of tail padding = 16 bytes. Newer kernels reject anything shorter
    with EINVAL, so the padding must be sent too.
    """
    return struct.pack("<IIIH2x", 1 << HCI_EVENT_PKT, 0xFFFFFFFF, 0xFFFFFFFF, 0)


def command_packet(opcode: int, params: bytes = b"") -> bytes:
    return struct.pack("<BHB", HCI_COMMAND_PKT, opcode, len(params)) + params


# --- Matching -----------------------------------------------------------------

@dataclass
class Rule:
    name: str
    mac_prefixes: list[str] = field(default_factory=list)
    company_ids: set[int] = field(default_factory=set)
    uuid16: set[int] = field(default_factory=set)
    oui_public_only: bool = False

    def match(self, adv: Advert, f: AdFields) -> list[str]:
        reasons: list[str] = []
        if not (self.oui_public_only and adv.addr_type not in (0, 2)):
            for p in self.mac_prefixes:
                if adv.addr.startswith(p):
                    reasons.append(f"mac {p}")
        for cid in sorted(self.company_ids & f.company_ids):
            reasons.append(f"cid 0x{cid:04X}")
        for u in sorted(self.uuid16 & f.uuid16):
            reasons.append(f"uuid 0x{u:04X}")
        return reasons


def axon_rule() -> Rule:
    return Rule("axon", ["00:25:DF"], {0x034D}, {0xFC81, 0xFE6B, 0xFE6C})


def _norm_prefix(s: str) -> str:
    h = s.replace(":", "").replace("-", "").upper()
    if not h or len(h) % 2 or len(h) > 12:
        raise argparse.ArgumentTypeError(f"bad MAC prefix: {s}")
    int(h, 16)
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def _hex16(s: str) -> int:
    v = int(s, 16)
    if not 0 <= v <= 0xFFFF:
        raise argparse.ArgumentTypeError(f"not a 16-bit value: {s}")
    return v


# --- Tracking -----------------------------------------------------------------

@dataclass
class Target:
    addr: str
    addr_type: str
    first_seen: float
    last_seen: float
    rssi: int | None
    best_rssi: int | None
    rules: set[str] = field(default_factory=set)
    reasons: set[str] = field(default_factory=set)
    name: str | None = None
    count: int = 0
    last_report: float = 0.0


class Tracker:
    """Keeps matched devices; reports new ones, periodic updates and losses."""

    def __init__(self, lost_after: float = 8.0, report_every: float = 5.0,
                 max_targets: int = 64):
        self.lost_after = lost_after
        self.report_every = report_every
        self.max_targets = max_targets
        self.targets: dict[str, Target] = {}

    def update(self, adv: Advert, f: AdFields, rule: str, reasons: list[str],
               now: float) -> tuple[str, Target] | None:
        t = self.targets.get(adv.addr)
        event = None
        if t is None:
            if len(self.targets) >= self.max_targets:
                oldest = min(self.targets.values(), key=lambda x: x.last_seen)
                del self.targets[oldest.addr]
            t = Target(adv.addr, adv.addr_type_name, now, now, adv.rssi, adv.rssi)
            self.targets[adv.addr] = t
            event = "new"
        t.last_seen = now
        t.count += 1
        if adv.rssi is not None:
            t.rssi = adv.rssi
            if t.best_rssi is None or adv.rssi > t.best_rssi:
                t.best_rssi = adv.rssi
        if f.name:
            t.name = f.name
        fresh = set(reasons) - t.reasons
        t.rules.add(rule)
        t.reasons.update(reasons)
        if event is None and (fresh or now - t.last_report >= self.report_every):
            event = "seen"
        if event:
            t.last_report = now
            return event, t
        return None

    def expire(self, now: float) -> list[Target]:
        gone = [t for t in self.targets.values() if now - t.last_seen > self.lost_after]
        for t in gone:
            del self.targets[t.addr]
        return gone

    def closest(self) -> Target | None:
        live = [t for t in self.targets.values() if t.rssi is not None]
        return max(live, key=lambda t: t.rssi) if live else None


# --- Controller access --------------------------------------------------------

class HciError(RuntimeError):
    pass


class HciScanner:
    """Passive LE scanning on one controller through a raw HCI socket."""

    def __init__(self, dev: int = 0, interval_ms: float = 100.0,
                 window_ms: float = 100.0, mode: str = "auto",
                 cmd_timeout: float = 2.0, sock=None):
        self.dev = dev
        self.interval = self._units(interval_ms)
        self.window = min(self._units(window_ms), self.interval)
        self.mode = mode
        self.cmd_timeout = cmd_timeout
        self.sock = sock
        self.active_mode: str | None = None
        self._backlog: list[bytes] = []

    @staticmethod
    def _units(ms: float) -> int:
        return max(0x0004, min(0x4000, round(ms / 0.625)))  # 0.625 ms slots

    def open(self) -> None:
        if self.sock is not None:
            return
        try:
            s = socket.socket(AF_BLUETOOTH, socket.SOCK_RAW, BTPROTO_HCI)
        except (OSError, AttributeError) as e:
            raise HciError(f"cannot open HCI socket: {e}") from e
        try:
            s.bind((self.dev,))
        except OSError as e:
            s.close()
            raise HciError(f"cannot bind hci{self.dev}: {e}") from e
        try:
            s.setsockopt(SOL_HCI, HCI_FILTER, hci_filter())
        except OSError as e:
            s.close()
            raise HciError(f"cannot set HCI event filter on hci{self.dev}: {e}") from e
        self.sock = s

    def close(self) -> None:
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def _send(self, opcode: int, params: bytes = b"") -> int:
        try:
            self.sock.send(command_packet(opcode, params))
        except OSError as e:
            raise HciError(f"hci{self.dev}: send failed ({e}); is the adapter up? Try: "
                           f"sudo rfkill unblock bluetooth && "
                           f"sudo btmgmt -i hci{self.dev} power on") from e
        deadline = time.monotonic() + self.cmd_timeout
        while (left := deadline - time.monotonic()) > 0:
            r, _, _ = select.select([self.sock], [], [], left)
            if not r:
                break
            pkt = self.sock.recv(1024)
            res = command_result(pkt)
            if res and res[0] == opcode:
                return res[1]
            if pkt[1:2] == bytes([EVT_LE_META]):
                self._backlog.append(pkt)
        raise HciError(f"hci{self.dev}: no reply to command 0x{opcode:04X}")

    def _start_legacy(self) -> int:
        self._send(OP_LE_SET_SCAN_ENABLE, b"\x00\x00")  # may already be off
        st = self._send(OP_LE_SET_SCAN_PARAMS,
                        struct.pack("<BHHBB", 0x00, self.interval, self.window, 0x00, 0x00))
        if st != STATUS_OK:
            return st
        return self._send(OP_LE_SET_SCAN_ENABLE, b"\x01\x00")  # enable, no dup filter

    def _start_ext(self) -> int:
        self._send(OP_LE_SET_EXT_SCAN_ENABLE, struct.pack("<BBHH", 0, 0, 0, 0))
        params = struct.pack("<BBB", 0x00, 0x00, 0x01)  # own addr public, accept all, 1M PHY
        params += struct.pack("<BHH", 0x00, self.interval, self.window)  # passive
        st = self._send(OP_LE_SET_EXT_SCAN_PARAMS, params)
        if st != STATUS_OK:
            return st
        return self._send(OP_LE_SET_EXT_SCAN_ENABLE, struct.pack("<BBHH", 1, 0, 0, 0))

    def start(self) -> str:
        self.open()
        tried = []
        order = {"auto": ["legacy", "ext"], "legacy": ["legacy"], "ext": ["ext"]}[self.mode]
        if self.active_mode in order:  # re-arm: use what worked last time
            order = [self.active_mode] + [m for m in order if m != self.active_mode]
        for m in order:
            st = self._start_legacy() if m == "legacy" else self._start_ext()
            if st == STATUS_OK:
                self.active_mode = m
                return m
            tried.append(f"{m}: status 0x{st:02X}")
            if st not in (STATUS_COMMAND_DISALLOWED, STATUS_UNKNOWN_COMMAND):
                break
        raise HciError(f"hci{self.dev}: could not start passive scan ({'; '.join(tried)}). "
                       "Something else may be scanning; try: sudo systemctl stop bluetooth")

    def stop(self) -> None:
        if self.sock is None or self.active_mode is None:
            return
        try:
            if self.active_mode == "ext":
                self._send(OP_LE_SET_EXT_SCAN_ENABLE, struct.pack("<BBHH", 0, 0, 0, 0))
            else:
                self._send(OP_LE_SET_SCAN_ENABLE, b"\x00\x00")
        except HciError:
            pass
        self.active_mode = None

    def read(self, timeout: float) -> list[Advert]:
        out: list[Advert] = []
        for pkt in self._backlog:
            out.extend(parse_event(pkt))
        self._backlog.clear()
        r, _, _ = select.select([self.sock], [], [], 0 if out else timeout)
        while r:
            out.extend(parse_event(self.sock.recv(1024)))
            r, _, _ = select.select([self.sock], [], [], 0)
        return out


# --- Output -------------------------------------------------------------------

def _clock() -> str:
    return time.strftime("%H:%M:%S")


def _db(v: int | None) -> str:
    return "  ? dBm" if v is None else f"{v:4d} dBm"


class Printer:
    def __init__(self, as_json: bool, out=sys.stdout):
        self.as_json = as_json
        self.out = out

    def _emit(self, obj: dict, text: str) -> None:
        print(json.dumps(obj) if self.as_json else text, file=self.out, flush=True)

    def info(self, msg: str) -> None:
        self._emit({"ts": time.time(), "event": "info", "msg": msg}, f"{_clock()}  ----  {msg}")

    def target(self, event: str, t: Target, now: float) -> None:
        obj = {
            "ts": time.time(), "event": event, "addr": t.addr, "addr_type": t.addr_type,
            "rules": sorted(t.rules), "reasons": sorted(t.reasons), "rssi": t.rssi,
            "best_rssi": t.best_rssi, "name": t.name, "count": t.count,
            "age_s": round(now - t.first_seen, 1),
        }
        extra = f"  name={t.name!r}" if t.name else ""
        if event == "lost":
            text = (f"{_clock()}  LOST  {','.join(sorted(t.rules)):6s} {t.addr} "
                    f"seen {t.count}x over {now - t.first_seen:.0f}s, best {_db(t.best_rssi)}")
        else:
            text = (f"{_clock()}  {event.upper():4s}  {','.join(sorted(t.rules)):6s} {t.addr} "
                    f"({t.addr_type})  {_db(t.rssi)}  {', '.join(sorted(t.reasons))}{extra}")
        self._emit(obj, text)

    def raw(self, adv: Advert, f: AdFields) -> None:
        obj = {
            "ts": time.time(), "event": "adv", "addr": adv.addr, "addr_type": adv.addr_type_name,
            "rssi": adv.rssi, "scan_rsp": adv.scan_rsp, "extended": adv.extended,
            "name": f.name, "company_ids": sorted(f.company_ids),
            "uuid16": sorted(f.uuid16), "uuid128": sorted(f.uuid128), "data": adv.data.hex(),
        }
        bits = []
        if f.name:
            bits.append(f"name={f.name!r}")
        if f.company_ids:
            bits.append("cid " + ",".join(f"0x{c:04X}" for c in sorted(f.company_ids)))
        if f.uuid16:
            bits.append("uuid " + ",".join(f"0x{u:04X}" for u in sorted(f.uuid16)))
        if f.uuid128:
            bits.append("uuid128 " + ",".join(sorted(f.uuid128)))
        text = (f"{_clock()}  adv   {adv.addr} {adv.addr_type_name:9s} {_db(adv.rssi)}  "
                f"{' '.join(bits) or adv.data.hex()}")
        self._emit(obj, text)


# --- Main ---------------------------------------------------------------------

def _hci_index(s: str) -> int:
    s = s.lower()
    return int(s[3:] if s.startswith("hci") else s)


def build_rules(a: argparse.Namespace) -> list[Rule]:
    rules: list[Rule] = []
    if not a.no_axon:
        r = axon_rule()
        r.oui_public_only = a.oui_public_only
        rules.append(r)
    if a.mac_prefix or a.company_id or a.uuid16:
        rules.append(Rule("custom", list(a.mac_prefix), set(a.company_id), set(a.uuid16),
                          a.oui_public_only))
    return rules


def add_scan_args(p: argparse.ArgumentParser) -> None:
    """Options shared by the line-mode scanner and the TUI."""
    p.add_argument("--hci", type=_hci_index, default=0, metavar="hciN",
                   help="controller to use (default hci0)")
    p.add_argument("--mode", choices=["auto", "legacy", "ext"], default="auto",
                   help="LE scan command set (default: legacy, falling back to extended)")
    p.add_argument("--interval", type=float, default=100.0, metavar="MS",
                   help="scan interval in ms (default 100)")
    p.add_argument("--window", type=float, default=100.0, metavar="MS",
                   help="scan window in ms, <= interval (default 100 = continuous)")
    p.add_argument("--no-axon", action="store_true", help="disable the built-in Axon rule")
    p.add_argument("--mac-prefix", type=_norm_prefix, action="append", default=[],
                   metavar="AA:BB:CC", help="extra MAC prefix to match (repeatable)")
    p.add_argument("--company-id", type=_hex16, action="append", default=[],
                   metavar="HEX", help="extra manufacturer company ID, e.g. 034D (repeatable)")
    p.add_argument("--uuid16", type=_hex16, action="append", default=[],
                   metavar="HEX", help="extra 16-bit service UUID, e.g. FE6B (repeatable)")
    p.add_argument("--oui-public-only", action="store_true",
                   help="match MAC prefixes on public addresses only")
    p.add_argument("--lost-after", type=float, default=8.0, metavar="S",
                   help="drop a target after this many seconds of silence (default 8)")
    p.add_argument("--report-every", type=float, default=5.0, metavar="S",
                   help="repeat a SEEN line for a tracked target at most this often (default 5)")
    p.add_argument("--rearm", type=float, default=15.0, metavar="S",
                   help="restart the scan after this long with no adverts at all, "
                        "in case something else stopped it (0 = never; default 15)")


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Passive BLE scanner (raw HCI, no transmit).")
    add_scan_args(p)
    p.add_argument("--json", action="store_true", help="one JSON object per line")
    p.add_argument("--all", action="store_true", help="also print every advert received")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    a = parse_args(argv)
    rules = build_rules(a)
    if not rules and not a.all:
        print("nothing to do: no rules and no --all", file=sys.stderr)
        return 2
    out = Printer(a.json)
    tracker = Tracker(a.lost_after, a.report_every)
    scanner = HciScanner(a.hci, a.interval, a.window, a.mode)

    stopping = False

    def _stop(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    try:
        mode = scanner.start()
    except HciError as e:
        print(f"error: {e}", file=sys.stderr)
        scanner.close()
        return 1
    out.info(f"passive scan on hci{a.hci} ({mode} commands); rules: "
             + (", ".join(r.name for r in rules) or "none"))

    last_adv = time.monotonic()
    try:
        while not stopping:
            try:
                advs = scanner.read(0.5)
            except InterruptedError:
                continue
            now = time.monotonic()
            if advs:
                last_adv = now
            for adv in advs:
                f = parse_ad(adv.data)
                if a.all:
                    out.raw(adv, f)
                for rule in rules:
                    reasons = rule.match(adv, f)
                    if reasons:
                        ev = tracker.update(adv, f, rule.name, reasons, now)
                        if ev:
                            out.target(ev[0], ev[1], now)
            for t in tracker.expire(now):
                out.target("lost", t, now)
            if a.rearm and now - last_adv > a.rearm:
                out.info("no adverts for a while; restarting scan")
                try:
                    scanner.start()
                except HciError as e:
                    out.info(str(e))
                last_adv = now
    finally:
        scanner.stop()
        scanner.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
