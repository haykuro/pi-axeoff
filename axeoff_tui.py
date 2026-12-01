#!/usr/bin/env python3
"""axeoff_tui: full-screen terminal UI for axeoff_ble. Standard library only.

    sudo python3 axeoff_tui.py           # live, on hci0
    python3 axeoff_tui.py --demo         # synthetic devices, no adapter needed

Screen, top to bottom:

  * status bar: adapter, scan mode, adverts/s, devices nearby, uptime
  * banner: red with the closest target while anything is detected
  * DETECTIONS: devices matching a rule (Axon by default)
  * NEARBY: every device heard recently, matches pinned to the top
  * EVENTS: NEW / LOST log

Keys: arrows or j/k move, Tab switches list, Enter opens details, / filters,
s changes sort, f freezes row order, b cycles the bell (off / new / heartbeat),
? shows help, q quits. The bell is the terminal bell, so over SSH it rings on
the machine you're sitting at.

Same scanner, rules and options as axeoff_ble.py (passive only; the radio
never transmits).
"""
from __future__ import annotations

import argparse
import curses
import locale
import os
import random
import signal
import struct
import sys
import time
from collections import deque
from dataclasses import dataclass, field

import axeoff_ble as ab

# A few common Bluetooth SIG company identifiers, for the VENDOR column.
COMPANIES = {
    0x0006: "Microsoft", 0x000F: "Broadcom", 0x004C: "Apple", 0x0059: "Nordic",
    0x0075: "Samsung", 0x0087: "Garmin", 0x00E0: "Google", 0x0157: "Huami",
    0x0171: "Amazon", 0x02E5: "Espressif", 0x034D: "Axon", 0x038F: "Xiaomi",
    0x0499: "Ruuvi", 0x0D53: "Meta",
}

# A few well-known 16-bit service UUIDs, for the INFO column.
UUID16_NAMES = {
    0x180A: "Device Info", 0x180D: "Heart Rate", 0x180F: "Battery", 0x1812: "HID",
    0xFD6F: "Exposure Notif", 0xFE2C: "Fast Pair", 0xFE9F: "Google", 0xFEAA: "Eddystone",
}

SORTS = ("rssi", "last", "count", "addr", "first")
BELLS = ("off", "new", "heart")


# --- Small helpers ------------------------------------------------------------

def clean(s: str) -> str:
    """Advertised names are attacker-controlled: keep them printable."""
    return "".join(ch if ch.isprintable() else "?" for ch in s)


def company_name(cid: int) -> str:
    return COMPANIES.get(cid, f"0x{cid:04X}")


def uuid16_name(u: int) -> str:
    return UUID16_NAMES.get(u, f"0x{u:04X}")


def fmt_rssi(v: int | None) -> str:
    return "  ?" if v is None else f"{v:4d}"


def fmt_age(s: float) -> str:
    s = max(0, int(s))
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m{s % 60:02d}"
    return f"{s // 3600}h{s % 3600 // 60:02d}"


def fmt_uptime(s: float) -> str:
    s = int(s)
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def rssi_level(rssi: int | None) -> float:
    """-100 dBm .. -30 dBm onto 0..1."""
    if rssi is None:
        return 0.0
    return max(0.0, min(1.0, (rssi + 100) / 70))


def rssi_bar(rssi: int | None, width: int = 10, ascii_only: bool = False) -> str:
    cells = rssi_level(rssi) * width
    if ascii_only:
        full = int(round(cells))
        return "#" * full + "." * (width - full)
    full = int(cells)
    s = "█" * full
    eighth = int((cells - full) * 8)
    if full < width and eighth:
        s += " ▏▎▍▌▋▊▉"[eighth]
    return s + "·" * (width - len(s))


def rssi_style(rssi: int | None) -> str:
    if rssi is None:
        return "dim"
    if rssi >= -60:
        return "good"
    if rssi >= -80:
        return "mid"
    return "weak"


def heartbeat_interval(rssi: int | None) -> float:
    """Beat period: about 2 s at -90 dBm or weaker, down to 0.25 s at -40 dBm or stronger."""
    if rssi is None:
        return 2.0
    frac = max(0.0, min(1.0, (rssi + 90) / 50))
    return 2.0 - frac * 1.75


def wrap_hex(b: bytes, width: int) -> list[str]:
    h = b.hex(" ")
    per = max(3, (width // 3) * 3)
    return [h[i:i + per].strip() for i in range(0, len(h), per)] or [""]


# --- Device table -------------------------------------------------------------

@dataclass
class Device:
    addr: str
    addr_type: str
    first_seen: float
    last_seen: float
    rssi: int | None = None
    rssi_avg: float | None = None
    best_rssi: int | None = None
    count: int = 0
    name: str | None = None
    tx_power: int | None = None
    company_ids: set[int] = field(default_factory=set)
    uuid16: set[int] = field(default_factory=set)
    uuid128: set[str] = field(default_factory=set)
    manufacturer: dict[int, bytes] = field(default_factory=dict)
    service_data: dict[str, bytes] = field(default_factory=dict)
    adv_data: bytes = b""
    scan_rsp: bytes = b""
    rules: set[str] = field(default_factory=set)
    reasons: set[str] = field(default_factory=set)

    @property
    def vendor(self) -> str:
        if not self.company_ids:
            return ""
        named = [c for c in sorted(self.company_ids) if c in COMPANIES]
        return company_name(named[0] if named else min(self.company_ids))

    @property
    def info(self) -> str:
        parts = []
        if self.name:
            parts.append(f'"{clean(self.name)}"')
        parts += [uuid16_name(u) for u in sorted(self.uuid16)]
        parts += [u[:8] + "…" for u in sorted(self.uuid128)
                  if not u.endswith(ab.BASE_UUID_SUFFIX)]
        return " · ".join(parts)

    def search_text(self) -> str:
        return " ".join([self.addr, self.addr_type, self.name or "", self.vendor, self.info,
                         *self.rules, *(f"{c:04x}" for c in self.company_ids),
                         *(f"{u:04x}" for u in self.uuid16), *self.uuid128]).lower()


@dataclass
class Detection:
    """A device that matched a rule. Kept until the user clears the list."""
    addr: str
    addr_type: str
    first_seen: float
    last_seen: float
    rssi: int | None = None
    best_rssi: int | None = None
    count: int = 0
    visits: int = 1  # times it came into range (NEW events)
    rules: set[str] = field(default_factory=set)
    reasons: set[str] = field(default_factory=set)


class DeviceTable:
    """Every device heard recently, whether or not it matched a rule.

    Devices that matched a rule are never forgotten, so their details stay
    available; clearing the detections releases them.
    """

    def __init__(self, forget_after: float = 60.0):
        self.forget_after = forget_after
        self.devices: dict[str, Device] = {}

    def update(self, adv: ab.Advert, f: ab.AdFields, now: float,
               rules=(), reasons=()) -> Device:
        d = self.devices.get(adv.addr)
        if d is None:
            d = Device(adv.addr, adv.addr_type_name, now, now)
            self.devices[adv.addr] = d
        d.last_seen = now
        d.count += 1
        if adv.rssi is not None:
            d.rssi = adv.rssi
            d.rssi_avg = adv.rssi if d.rssi_avg is None else 0.7 * d.rssi_avg + 0.3 * adv.rssi
            if d.best_rssi is None or adv.rssi > d.best_rssi:
                d.best_rssi = adv.rssi
        if f.name:
            d.name = f.name
        if f.tx_power is not None:
            d.tx_power = f.tx_power
        d.company_ids |= f.company_ids
        d.uuid16 |= f.uuid16
        d.uuid128 |= f.uuid128
        d.manufacturer.update(dict(f.manufacturer))
        d.service_data.update(f.service_data)
        if adv.scan_rsp:
            d.scan_rsp = adv.data
        else:
            d.adv_data = adv.data
        d.rules.update(rules)
        d.reasons.update(reasons)
        return d

    def prune(self, now: float) -> None:
        for a in [a for a, d in self.devices.items()
                  if not d.rules and now - d.last_seen > self.forget_after]:
            del self.devices[a]

    def rows(self, sort: str = "rssi", query: str = "") -> list[Device]:
        q = query.strip().lower()
        ds = [d for d in self.devices.values() if not q or q in d.search_text()]
        keys = {
            "rssi": lambda d: -(d.rssi if d.rssi is not None else -999),
            "last": lambda d: -d.last_seen,
            "count": lambda d: -d.count,
            "addr": lambda d: d.addr,
            "first": lambda d: d.first_seen,
        }
        k = keys[sort]
        return sorted(ds, key=lambda d: (not d.rules, k(d)))  # matches always on top


class RateMeter:
    def __init__(self, window: float = 2.0):
        self.window = window
        self.samples: deque[tuple[float, int]] = deque()

    def add(self, now: float, n: int) -> None:
        self.samples.append((now, n))
        while self.samples and now - self.samples[0][0] > self.window:
            self.samples.popleft()

    def rate(self) -> float:
        return sum(n for _, n in self.samples) / self.window


# --- Drawing surfaces ---------------------------------------------------------

class Canvas:
    width = 0
    height = 0

    def put(self, y: int, x: int, text: str, style: str | None = None,
            bold: bool = False, reverse: bool = False) -> None:
        raise NotImplementedError

    def fill(self, y: int, style: str | None = None, reverse: bool = False) -> None:
        self.put(y, 0, " " * self.width, style, reverse=reverse)


class TextCanvas(Canvas):
    """In-memory screen, for tests and snapshots."""

    def __init__(self, width: int, height: int):
        self.width, self.height = width, height
        self.grid = [[" "] * width for _ in range(height)]
        self.styles: dict[int, set[str]] = {}

    def put(self, y, x, text, style=None, bold=False, reverse=False):
        if not 0 <= y < self.height:
            return
        for i, ch in enumerate(text):
            if 0 <= x + i < self.width:
                self.grid[y][x + i] = ch
        if style:
            self.styles.setdefault(y, set()).add(style)

    def text(self) -> str:
        return "\n".join("".join(r).rstrip() for r in self.grid)


class CursesCanvas(Canvas):
    def __init__(self, scr, attrs: dict[str, int]):
        self.scr = scr
        self.attrs = attrs
        self.height, self.width = scr.getmaxyx()

    def put(self, y, x, text, style=None, bold=False, reverse=False):
        if not (0 <= y < self.height and 0 <= x < self.width):
            return
        attr = self.attrs.get(style, 0)
        if bold:
            attr |= curses.A_BOLD
        if reverse:
            attr |= curses.A_REVERSE
        try:
            self.scr.addstr(y, x, text[:self.width - x], attr)
        except curses.error:
            pass  # writing the bottom-right cell always "fails"; the text is there


def curses_attrs() -> dict[str, int]:
    a: dict[str, int] = {"dim": curses.A_DIM, "title": curses.A_BOLD,
                         "footer": curses.A_REVERSE, "hit": curses.A_BOLD,
                         "alert": curses.A_REVERSE | curses.A_BOLD,
                         "ok": curses.A_REVERSE, "header": curses.A_REVERSE,
                         "warn": curses.A_REVERSE | curses.A_BOLD}
    if not curses.has_colors():
        return a
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    pairs = {
        "header": (curses.COLOR_BLACK, curses.COLOR_CYAN, curses.A_BOLD),
        "alert": (curses.COLOR_WHITE, curses.COLOR_RED, curses.A_BOLD),
        "ok": (curses.COLOR_BLACK, curses.COLOR_GREEN, 0),
        "good": (curses.COLOR_GREEN, bg, curses.A_BOLD),
        "mid": (curses.COLOR_YELLOW, bg, 0),
        "weak": (curses.COLOR_RED, bg, 0),
        "hit": (curses.COLOR_RED, bg, curses.A_BOLD),
        "title": (curses.COLOR_CYAN, bg, curses.A_BOLD),
        "key": (curses.COLOR_CYAN, bg, curses.A_BOLD),
        "frozen": (curses.COLOR_BLACK, curses.COLOR_YELLOW, curses.A_BOLD),
        "warn": (curses.COLOR_BLACK, curses.COLOR_YELLOW, curses.A_BOLD),
    }
    for i, (name, (fg, b, extra)) in enumerate(pairs.items(), start=1):
        curses.init_pair(i, fg, b)
        a[name] = curses.color_pair(i) | extra
    return a


# --- The app ------------------------------------------------------------------

KEY_ENTER = (10, 13, curses.KEY_ENTER)
KEY_ESC = 27
KEY_BACKSPACE = (8, 127, curses.KEY_BACKSPACE)

HELP = [
    ("↑ ↓  j k", "move selection"),
    ("PgUp PgDn", "move a page"),
    ("Home End  g G", "first / last row"),
    ("Tab", "switch between DETECTIONS and NEARBY"),
    ("Enter", "details for the selected device"),
    ("/", "filter NEARBY (address, name, vendor, UUID)"),
    ("Esc", "clear the filter"),
    ("c", "clear the DETECTIONS list (asks first)"),
    ("s", "change NEARBY sort: " + " → ".join(SORTS)),
    ("f", "freeze row order, so rows stop jumping"),
    ("a", "show only rule matches in NEARBY, or every device"),
    ("b", "bell: off → on new detection → proximity heartbeat"),
    ("?", "this help"),
    ("q", "quit"),
]


class App:
    def __init__(self, scanner, rules: list[ab.Rule], *, source: str = "",
                 lost_after: float = 8.0, report_every: float = 5.0,
                 forget_after: float = 60.0, bell: str = "new", rearm: float = 15.0,
                 ascii_only: bool = False, only_matches: bool = False, beep=None,
                 now: float | None = None):
        self.scanner = scanner
        self.rules = rules
        self.source = source
        self.tracker = ab.Tracker(lost_after, report_every)
        self.devices = DeviceTable(forget_after)
        self.events: deque[tuple[str, str, str]] = deque(maxlen=500)
        self.rate = RateMeter()
        self.rearm = rearm
        self.bell = bell
        self.ascii = ascii_only
        self.only_matches = only_matches
        self.beep = beep or (lambda: None)
        self.started = time.monotonic() if now is None else now
        self.last_adv = self.started
        self.last_beep = 0.0
        self.total = 0
        self.pane = "near"
        self.sel: dict[str, str | None] = {"det": None, "near": None}
        self.sel_idx: dict[str, int] = {"det": 0, "near": 0}
        self.scroll: dict[str, int] = {"det": 0, "near": 0}
        self.sort = "rssi"
        self.query = ""
        self.typing: str | None = None  # filter being edited
        self._query_before = ""
        self.frozen: list[str] | None = None
        self.detail: str | None = None  # address shown in the details box
        self.help = False
        self.confirm_clear = False
        self.history: dict[str, Detection] = {}
        self.quit = False

    # -- data --

    def log(self, kind: str, text: str) -> None:
        self.events.append((time.strftime("%H:%M:%S"), kind, text))

    def ingest(self, advs: list[ab.Advert], now: float) -> None:
        self.rate.add(now, len(advs))
        if advs:
            self.last_adv = now
            self.total += len(advs)
        for adv in advs:
            f = ab.parse_ad(adv.data)
            hit_rules, hit_reasons = [], []
            for rule in self.rules:
                reasons = rule.match(adv, f)
                if not reasons:
                    continue
                hit_rules.append(rule.name)
                hit_reasons += reasons
                ev = self.tracker.update(adv, f, rule.name, reasons, now)
                self._remember(adv, rule.name, reasons, now, bool(ev and ev[0] == "new"))
                if ev and ev[0] == "new":
                    t = ev[1]
                    self.log("NEW", f"{rule.name.upper()} {t.addr} ({t.addr_type}) "
                                    f"{fmt_rssi(t.rssi).strip()} dBm · {', '.join(reasons)}")
                    if self.bell != "off":
                        self.beep()
                        self.last_beep = now
            self.devices.update(adv, f, now, hit_rules, hit_reasons)

    def _remember(self, adv: ab.Advert, rule: str, reasons: list[str], now: float,
                  new: bool) -> None:
        d = self.history.get(adv.addr)
        if d is None:
            d = self.history[adv.addr] = Detection(adv.addr, adv.addr_type_name, now, now)
        elif new:
            d.visits += 1
        d.last_seen = now
        d.count += 1
        if adv.rssi is not None:
            d.rssi = adv.rssi
            if d.best_rssi is None or adv.rssi > d.best_rssi:
                d.best_rssi = adv.rssi
        d.rules.add(rule)
        d.reasons.update(reasons)

    def is_live(self, addr: str) -> bool:
        return addr in self.tracker.targets

    def clear_detections(self) -> int:
        n = len(self.history)
        self.history.clear()
        self.tracker.targets.clear()  # a device still in range shows up as NEW again
        for d in self.devices.devices.values():
            d.rules.clear()
            d.reasons.clear()
        self.sel["det"], self.sel_idx["det"], self.scroll["det"] = None, 0, 0
        self.log("INFO", f"cleared {n} detection{'s' if n != 1 else ''}")
        return n

    def tick(self, now: float) -> None:
        for t in self.tracker.expire(now):
            self.log("LOST", f"{','.join(sorted(t.rules)).upper()} {t.addr} · seen {t.count}× "
                             f"over {fmt_age(t.last_seen - t.first_seen)} · best "
                             f"{fmt_rssi(t.best_rssi).strip()} dBm")
        self.devices.prune(now)
        if self.rearm and now - self.last_adv > self.rearm:
            self.log("INFO", "no adverts for a while; restarting scan")
            try:
                self.scanner.start()
            except ab.HciError as e:
                self.log("ERR", str(e))
            self.last_adv = now
        if self.bell == "heart":
            c = self.tracker.closest()
            if c and now - self.last_beep >= heartbeat_interval(c.rssi):
                self.beep()
                self.last_beep = now

    def det_rows(self) -> list[Detection]:
        """Live targets first (strongest first), then older ones (latest first)."""
        def key(d: Detection):
            if self.is_live(d.addr):
                return (0, -(d.rssi if d.rssi is not None else -999))
            return (1, -d.last_seen)
        return sorted(self.history.values(), key=key)

    def near_rows(self) -> list[Device]:
        rows = self.devices.rows(self.sort, self.query)
        if self.only_matches:
            rows = [d for d in rows if d.rules]
        if self.frozen is not None:
            pos = {a: i for i, a in enumerate(self.frozen)}
            rows.sort(key=lambda d: pos.get(d.addr, len(pos)))  # newcomers go last
            self.frozen = [d.addr for d in rows]
        return rows

    def rows(self, pane: str) -> list:
        return self.det_rows() if pane == "det" else self.near_rows()

    def resolve(self, pane: str, rows: list) -> int | None:
        """Index of the selected row; selection follows the device, not the slot."""
        if not rows:
            self.sel[pane] = None
            return None
        addrs = [r.addr for r in rows]
        if self.sel[pane] in addrs:
            i = addrs.index(self.sel[pane])
        else:
            i = min(self.sel_idx[pane], len(rows) - 1)
        self.sel[pane], self.sel_idx[pane] = addrs[i], i
        return i

    # -- keys --

    def move(self, delta: int, to: int | None = None) -> None:
        rows = self.rows(self.pane)
        if not rows:
            return
        i = self.resolve(self.pane, rows) or 0
        i = to if to is not None else i + delta
        i = max(0, min(len(rows) - 1, i))
        self.sel[self.pane], self.sel_idx[self.pane] = rows[i].addr, i

    def handle_key(self, k: int) -> None:
        if self.typing is not None:
            self._filter_key(k)
            return
        if self.help:
            self.help = False
            return
        if self.confirm_clear:
            self.confirm_clear = False
            if k in (ord("y"), ord("Y")):
                self.clear_detections()
            return
        if self.detail is not None:
            if k in KEY_ENTER or k in (KEY_ESC, ord("q"), curses.KEY_LEFT):
                self.detail = None
            return
        ch = chr(k) if 0 <= k < 256 else ""
        if ch in ("q", "Q"):
            self.quit = True
        elif k in (curses.KEY_UP,) or ch == "k":
            self.move(-1)
        elif k in (curses.KEY_DOWN,) or ch == "j":
            self.move(1)
        elif k == curses.KEY_PPAGE:
            self.move(-10)
        elif k == curses.KEY_NPAGE:
            self.move(10)
        elif k == curses.KEY_HOME or ch == "g":
            self.move(0, to=0)
        elif k == curses.KEY_END or ch == "G":
            self.move(0, to=1 << 30)
        elif ch == "\t" or k == curses.KEY_BTAB:
            self.pane = "det" if self.pane == "near" else "near"
        elif k in KEY_ENTER or k == curses.KEY_RIGHT:
            rows = self.rows(self.pane)
            i = self.resolve(self.pane, rows)
            if i is not None:
                self.detail = rows[i].addr
        elif ch == "/":
            self.pane = "near"
            self._query_before = self.query
            self.typing = self.query
        elif k == KEY_ESC:
            self.query = ""
        elif ch == "c":
            if self.history:
                self.confirm_clear = True
        elif ch == "s":
            self.sort = SORTS[(SORTS.index(self.sort) + 1) % len(SORTS)]
            self.frozen = None
        elif ch == "f":
            self.frozen = None if self.frozen is not None else [d.addr for d in self.near_rows()]
        elif ch == "b":
            self.bell = BELLS[(BELLS.index(self.bell) + 1) % len(BELLS)]
        elif ch == "a":
            self.only_matches = not self.only_matches
        elif ch == "?":
            self.help = True

    def _filter_key(self, k: int) -> None:
        if k in KEY_ENTER:
            self.typing = None
        elif k == KEY_ESC:
            self.query = self._query_before
            self.typing = None
        elif k in KEY_BACKSPACE:
            self.typing = self.typing[:-1]
            self.query = self.typing
        elif 32 <= k < 127:
            self.typing += chr(k)
            self.query = self.typing

    # -- drawing --

    def render(self, c: Canvas, now: float) -> None:
        W, H = c.width, c.height
        if W < 64 or H < 14:
            c.put(0, 0, f"Terminal too small ({W}x{H}); need at least 64x14. q quits.")
            return
        dets = self.det_rows()
        self._status(c, now)
        self._banner(c, dets, now)

        # status+banner, two section headers each, events title, footer = 8 lines
        ev_n = 4 if H >= 26 else 2
        fixed = 8 + ev_n
        det_n = max(1, min(len(dets), 6, H - fixed - 3))
        near_n = H - fixed - det_n
        y = 2
        y = self._detections(c, y, dets, det_n, now)
        y = self._nearby(c, y, near_n, now)
        self._events(c, y, ev_n)
        self._footer(c)
        if self.detail is not None:
            self._detail_box(c, now)
        elif self.help:
            self._help_box(c)

    def _status(self, c: Canvas, now: float) -> None:
        c.fill(0, "header")
        left = f" AXEOFF·BLE  {self.source} · passive"
        right = (f"{self.rate.rate():5.0f} adv/s · {len(self.devices.devices)} nearby · "
                 f"bell {self.bell} · up {fmt_uptime(now - self.started)} ")
        c.put(0, 0, left, "header")
        c.put(0, max(len(left) + 2, c.width - len(right)), right, "header")

    def _banner(self, c: Canvas, dets: list[Detection], now: float) -> None:
        live = [d for d in dets if self.is_live(d.addr)]
        if live:
            dets = live
            t = dets[0]
            rules = ",".join(sorted(t.rules)).upper()
            n = len(dets)
            text = (f" ▲ {rules} DETECTED   {t.addr}   {fmt_rssi(t.rssi).strip()} dBm "
                    f"{rssi_bar(t.rssi, 10, self.ascii)}   {n} target{'s' if n != 1 else ''} in range")
            c.fill(1, "alert")
            c.put(1, 0, text, "alert")
        elif dets:
            t = max(dets, key=lambda d: d.last_seen)
            n = len(dets)
            text = (f" ◆ {n} detection{'s' if n != 1 else ''} earlier, none in range now   "
                    f"last: {','.join(sorted(t.rules)).upper()} {t.addr} "
                    f"{fmt_age(now - t.last_seen)} ago   (c clears)")
            c.fill(1, "warn")
            c.put(1, 0, text, "warn")
        else:
            names = ", ".join(r.name for r in self.rules) or "none"
            c.fill(1, "ok")
            c.put(1, 0, f" ● Scanning, no detections   (rules: {names})", "ok")

    def _title(self, c: Canvas, y: int, pane: str, text: str, right: str = "") -> None:
        focus = self.pane == pane
        c.put(y, 0, ("▶ " if focus else "  ") + text, "title", bold=focus)
        if right:
            c.put(y, max(len(text) + 4, c.width - len(right) - 1), right, "dim")

    def _row(self, c: Canvas, y: int, parts: list[tuple[str, str | None]], selected: bool) -> None:
        if selected:
            c.fill(y, reverse=True)
        x = 0
        for text, style in parts:
            c.put(y, x, text, style, reverse=selected)
            x += len(text)

    def _window(self, pane: str, n_rows: int, height: int) -> tuple[int, int | None]:
        rows = self.rows(pane)
        i = self.resolve(pane, rows)
        top = self.scroll[pane]
        if i is not None:
            if i < top:
                top = i
            elif i >= top + height:
                top = i - height + 1
        top = max(0, min(top, max(0, n_rows - height)))
        self.scroll[pane] = top
        return top, (i if self.pane == pane else None)

    def _detections(self, c: Canvas, y: int, dets: list[ab.Target], n: int, now: float) -> int:
        n_live = sum(self.is_live(d.addr) for d in dets)
        count = f"{len(dets)}, {n_live} live" if dets else "0"
        self._title(c, y, "det", f"DETECTIONS ({count})",
                    "c clears" if dets else "")
        c.put(y + 1, 2, f"{'RULE':<6} {'ADDRESS':<17} {'TYPE':<9} {'STATUS':<8} {'RSSI':>4} "
                        f"{'':10} {'BEST':>4} {'SEEN':>6} {'VISITS':>6} {'FIRST':>6}  WHY", "dim")
        y += 2
        if not dets:
            c.put(y, 2, "nothing yet; matching devices appear here and in red below", "dim")
            return y + n
        top, sel = self._window("det", len(dets), n)
        for row, t in enumerate(dets[top:top + n]):
            i = top + row
            live = self.is_live(t.addr)
            status = "LIVE" if live else fmt_age(now - t.last_seen) + " ago"
            sig = rssi_style(t.rssi) if live else "dim"
            parts = [
                ("▸ " if i == sel else "  ", None),
                (f"{','.join(sorted(t.rules)):<6.6} ", "hit" if live else None),
                (f"{t.addr:<17} ", "hit" if live else None),
                (f"{t.addr_type:<9.9} ", None),
                (f"{status:<8.8} ", "hit" if live else "dim"),
                (f"{fmt_rssi(t.rssi)} ", sig),
                (f"{rssi_bar(t.rssi if live else None, 10, self.ascii)} ", sig),
                (f"{fmt_rssi(t.best_rssi)} {t.count:>6} {t.visits:>6} "
                 f"{fmt_age(now - t.first_seen):>6}  ", None),
                (", ".join(sorted(t.reasons)), None),
            ]
            self._row(c, y + row, parts, i == sel)
        if len(dets) > n:
            more = f" {top + 1}-{min(top + n, len(dets))} of {len(dets)} "
            c.put(y + n - 1, c.width - len(more) - 1, more, "dim", reverse=True)
        return y + n

    def _nearby(self, c: Canvas, y: int, n: int, now: float) -> int:
        rows = self.near_rows()
        bits = [f"sort {self.sort}"]
        if self.only_matches:
            bits.insert(0, "MATCHES ONLY (a: show all)")
        if self.query or self.typing is not None:
            bits.append(f"filter “{self.typing if self.typing is not None else self.query}”")
        if self.frozen is not None:
            bits.append("FROZEN")
        self._title(c, y, "near", f"NEARBY ({len(rows)})", " · ".join(bits))
        c.put(y + 1, 2, f"{'ADDRESS':<17} {'TYPE':<9} {'RSSI':>4} {'':10} {'VENDOR':<10} "
                        f"{'COUNT':>6} {'LAST':>5}  INFO", "dim")
        y += 2
        top, sel = self._window("near", len(rows), n)
        if not rows:
            c.put(y, 2, "no devices match the filter" if self.query else
                  "no matching devices in range" if self.only_matches else "listening…", "dim")
        for row, d in enumerate(rows[top:top + n]):
            i = top + row
            hit = "hit" if d.rules else None
            stale = now - d.last_seen > 10
            parts = [
                ("▸ " if i == sel else "  ", None),
                (f"{d.addr:<17} ", hit or ("dim" if stale else None)),
                (f"{d.addr_type:<9.9} ", "dim" if stale else None),
                (f"{fmt_rssi(d.rssi)} ", rssi_style(d.rssi)),
                (f"{rssi_bar(d.rssi, 10, self.ascii)} ", rssi_style(d.rssi)),
                (f"{d.vendor:<10.10} ", hit),
                (f"{d.count:>6} ", None),
                (f"{fmt_age(now - d.last_seen):>5}  ", "dim" if stale else None),
                (d.info, hit),
            ]
            self._row(c, y + row, parts, i == sel)
        if len(rows) > n:
            more = f" {top + 1}-{min(top + n, len(rows))} of {len(rows)} "
            c.put(y + n - 1, c.width - len(more) - 1, more, "dim", reverse=True)
        return y + n

    def _events(self, c: Canvas, y: int, n: int) -> None:
        c.put(y, 2, "EVENTS", "title")
        styles = {"NEW": "hit", "LOST": "dim", "ERR": "weak", "INFO": None}
        recent = list(self.events)[-n:] if n else []
        if not recent and n:
            c.put(y + 1, 2, "none yet", "dim")
        for i, (ts, kind, text) in enumerate(recent):
            c.put(y + 1 + i, 2, f"{ts}  {kind:<4}  {text}", styles.get(kind))

    def _footer(self, c: Canvas) -> None:
        y = c.height - 1
        c.fill(y, "footer")
        if self.confirm_clear:
            n = len(self.history)
            c.put(y, 0, f" Clear {n} detection{'s' if n != 1 else ''}? Press y to clear, "
                        "any other key to cancel.", "footer", bold=True)
            return
        if self.typing is not None:
            c.put(y, 0, f" filter: {self.typing}█   Enter keep · Esc cancel · matches address, "
                        "name, vendor, UUID", "footer")
            return
        keys = [("q", "quit"), ("↑↓", "move"), ("Tab", "list"), ("Enter", "details"),
                ("/", "filter"), ("s", "sort"), ("f", "freeze"), ("a", "all/matches"), ("c", "clear"), ("b", "bell"),
                ("?", "help")]
        x = 1
        for k, label in keys:
            c.put(y, x, k, "footer", bold=True)
            c.put(y, x + len(k) + 1, label, "footer")
            x += len(k) + len(label) + 3

    def _box(self, c: Canvas, lines: list[tuple[str, str | None]], title: str, hint: str) -> None:
        w = min(c.width - 4, max(60, max((len(t) for t, _ in lines), default=0) + 4))
        h = min(c.height - 2, len(lines) + 2)
        x0, y0 = (c.width - w) // 2, max(1, (c.height - h) // 2)
        tl, tr, bl, br, hz, vt = ("+", "+", "+", "+", "-", "|") if self.ascii else \
            ("┌", "┐", "└", "┘", "─", "│")
        c.put(y0, x0, tl + hz * (w - 2) + tr, "title")
        c.put(y0, x0 + 2, f" {title} ", "title", bold=True)
        for i in range(1, h - 1):
            c.put(y0 + i, x0, vt + " " * (w - 2) + vt, "title")
            if i - 1 < len(lines):
                text, style = lines[i - 1]
                c.put(y0 + i, x0 + 2, text[:w - 4], style)
        c.put(y0 + h - 1, x0, bl + hz * (w - 2) + br, "title")
        c.put(y0 + h - 1, x0 + w - len(hint) - 3, f" {hint} ", "dim")

    def _detail_box(self, c: Canvas, now: float) -> None:
        d = self.devices.devices.get(self.detail)
        t = self.tracker.targets.get(self.detail)
        if d is None:
            self._box(c, [("Device no longer in range.", "dim")], self.detail, "Esc close")
            return
        inner = min(c.width - 8, 100)
        L: list[tuple[str, str | None]] = []

        def kv(k: str, v: str, style: str | None = None) -> None:
            L.append((f"{k:<11} {v}", style))

        kv("Address", f"{d.addr}  ({d.addr_type})")
        if t:
            kv("Status", f"LIVE ({', '.join(sorted(t.rules))}): {', '.join(sorted(t.reasons))}",
               "hit")
        elif d.rules:
            kv("Status", f"matched earlier: {', '.join(sorted(d.reasons))}", "hit")
        else:
            kv("Status", "no rule matched", "dim")
        avg = "?" if d.rssi_avg is None else f"{d.rssi_avg:.1f}"
        kv("RSSI", f"now {fmt_rssi(d.rssi).strip()} · avg {avg} · best "
                   f"{fmt_rssi(d.best_rssi).strip()} dBm   {rssi_bar(d.rssi, 16, self.ascii)}",
           rssi_style(d.rssi))
        if d.tx_power is not None:
            kv("TX power", f"{d.tx_power} dBm")
        h = self.history.get(d.addr)
        if h:
            kv("Detected", f"{h.visits} visit{'s' if h.visits != 1 else ''} · {h.count} matching "
                           f"adverts · first {fmt_age(now - h.first_seen)} ago", "hit")
        kv("Seen", f"{d.count} adverts · first {fmt_age(now - d.first_seen)} ago · "
                   f"last {fmt_age(now - d.last_seen)} ago")
        if d.name:
            kv("Name", clean(d.name))
        if d.company_ids:
            kv("Company", ", ".join(f"{company_name(cid)} (0x{cid:04X})"
                                    for cid in sorted(d.company_ids)))
        if d.uuid16:
            kv("Services", ", ".join(f"{uuid16_name(u)}" + ("" if u not in UUID16_NAMES
                                                             else f" (0x{u:04X})")
                                     for u in sorted(d.uuid16)))
        for u in sorted(d.uuid128):
            kv("128-bit", u)
        for cid, payload in sorted(d.manufacturer.items()):
            for j, line in enumerate(wrap_hex(payload, inner - 20)):
                kv("Mfr data" if j == 0 else "", (f"{cid:04X}: " if j == 0 else "      ") + line)
        for key, payload in sorted(d.service_data.items()):
            for j, line in enumerate(wrap_hex(payload, inner - 20)):
                kv("Svc data" if j == 0 else "", (f"{key}: " if j == 0 else "  ") + line)
        for label, raw in (("Adv data", d.adv_data), ("Scan rsp", d.scan_rsp)):
            if raw:
                for j, line in enumerate(wrap_hex(raw, inner - 14)):
                    kv(label if j == 0 else "", line, "dim")
        self._box(c, L, "Device details", "Enter/Esc close")

    def _help_box(self, c: Canvas) -> None:
        lines = [(f"{k:<15} {v}", None) for k, v in HELP]
        lines += [("", None),
                  ("Rows in red matched a rule. NEARBY keeps other devices for 60 s after the", "dim"),
                  ("last advert. DETECTIONS keeps everything until you press c; a target", "dim"),
                  ("is LIVE while heard in the last 8 s.", "dim")]
        self._box(c, lines, "Keys", "any key closes")


# --- Demo source --------------------------------------------------------------

def _ad(t: int, v: bytes) -> bytes:
    return bytes([len(v) + 1, t]) + v


class DemoScanner:
    """Synthetic adverts, so the UI can be tried with no Bluetooth adapter.

    An Axon device walks in, comes close and leaves again once a minute.
    """

    AXON_ADDR = "00:25:DF:3A:91:0C"

    def __init__(self, seed: int = 7):
        self.rng = random.Random(seed)
        self.t0 = time.monotonic()
        self.active_mode = None
        r = self.rng

        def rand_addr(random_type: bool) -> str:
            b = [r.randrange(256) for _ in range(6)]
            if random_type:
                b[0] = (b[0] & 0x3F) | 0x40  # resolvable private address
            return ":".join(f"{x:02X}" for x in b)

        apple = lambda: _ad(0xFF, struct.pack("<H", 0x004C) + bytes([0x10, 0x05]) + r.randbytes(5))
        self.pop: list[tuple[str, int, int, bytes, float]] = []  # addr, type, rssi, data, rate
        for _ in range(14):
            self.pop.append((rand_addr(True), 1, r.randint(-92, -55), apple(), 0.5))
        for _ in range(3):
            self.pop.append((rand_addr(False), 0, r.randint(-90, -70),
                             _ad(0xFF, struct.pack("<H", 0x0075) + r.randbytes(8)), 0.3))
        self.pop.append(("A0:0B:16:D6:3A:AD", 0, -78,
                         _ad(0x16, struct.pack("<H", 0xFE2C) + b"\x00\x1a\x2b") +
                         _ad(0x09, b"Pixel Buds Pro"), 0.4))
        self.pop.append(("10:23:81:B6:DB:4B", 0, -70,
                         _ad(0x03, struct.pack("<H", 0x18F0)) + _ad(0x09, b"MX06 Printer"), 0.2))
        self.pop.append(("C4:7C:8D:11:22:33", 0, -84,
                         _ad(0x16, struct.pack("<H", 0xFEAA) + b"\x10\x00\x03demo.example"), 0.3))
        self.axon_data = (_ad(0x01, b"\x06") + _ad(0x03, struct.pack("<H", 0xFE6B)) +
                          _ad(0xFF, struct.pack("<H", 0x034D) + b"\x02\x01"))

    def start(self) -> str:
        self.active_mode = "demo"
        return "demo"

    def stop(self) -> None:
        self.active_mode = None

    def close(self) -> None:
        pass

    def axon_rssi(self, t: float) -> int | None:
        phase = t % 60
        if not 8 <= phase < 38:
            return None
        x = (phase - 8) / 30  # 0 → 1 over the visit
        return int(-94 + 52 * (1 - abs(2 * x - 1)))  # -94 → -42 → -94

    def read(self, timeout: float) -> list[ab.Advert]:
        time.sleep(min(timeout, 0.05))
        r = self.rng
        t = time.monotonic() - self.t0
        out = []
        for addr, atype, rssi, data, rate in self.pop:
            if r.random() < rate * 0.3:
                out.append(ab.Advert(addr, atype, rssi + r.randint(-3, 3), data))
        ar = self.axon_rssi(t)
        if ar is not None and r.random() < 0.6:
            out.append(ab.Advert(self.AXON_ADDR, 0, ar + r.randint(-2, 2), self.axon_data))
        return out


# --- Main ---------------------------------------------------------------------

def run(stdscr, app: App) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    stdscr.nodelay(True)
    stdscr.keypad(True)
    attrs = curses_attrs()
    app.beep = curses.beep
    last_draw = 0.0
    while not app.quit:
        advs = app.scanner.read(0.05)
        now = time.monotonic()
        app.ingest(advs, now)
        app.tick(now)
        dirty = False
        while (k := stdscr.getch()) != -1:
            if k != curses.KEY_RESIZE:
                app.handle_key(k)
            dirty = True
        if dirty or now - last_draw >= 0.25:
            stdscr.erase()
            app.render(CursesCanvas(stdscr, attrs), now)
            stdscr.refresh()
            last_draw = now


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Terminal UI for the passive BLE scanner.")
    ab.add_scan_args(p)
    p.add_argument("--demo", action="store_true",
                   help="synthetic devices instead of a real adapter (no root needed)")
    p.add_argument("--forget", type=float, default=60.0, metavar="S",
                   help="drop a device from NEARBY after this long unheard (default 60)")
    p.add_argument("--bell", choices=BELLS, default="new",
                   help="terminal bell: off, on each new detection, or proximity heartbeat")
    p.add_argument("--ascii", action="store_true", help="plain ASCII bars and borders")
    p.add_argument("--axon-only", "--only-matches", dest="only_matches", action="store_true",
                   help="NEARBY lists only devices that match a rule (Axon by default); "
                        "press a to toggle")
    a = p.parse_args(argv)

    rules = ab.build_rules(a)
    if a.demo:
        scanner = DemoScanner()
    else:
        scanner = ab.HciScanner(a.hci, a.interval, a.window, a.mode)
    try:
        mode = scanner.start()  # fail before the screen clears, so the error stays readable
    except ab.HciError as e:
        print(f"error: {e}", file=sys.stderr)
        scanner.close()
        return 1
    source = "DEMO (synthetic devices)" if a.demo else f"hci{a.hci} · {mode}"
    app = App(scanner, rules, source=source, lost_after=a.lost_after,
              report_every=a.report_every, forget_after=a.forget, bell=a.bell,
              rearm=0 if a.demo else a.rearm, ascii_only=a.ascii,
              only_matches=a.only_matches)
    app.log("INFO", f"passive scan started on {source}")

    def _stop(*_):
        app.quit = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGHUP, _stop)
    locale.setlocale(locale.LC_ALL, "")
    os.environ.setdefault("ESCDELAY", "25")  # Esc responds at once
    try:
        curses.wrapper(run, app)
    except KeyboardInterrupt:
        pass
    finally:
        scanner.stop()
        scanner.close()
    if app.total:
        print(f"{app.total} adverts, {len(app.devices.devices)} devices in the last "
              f"{fmt_age(a.forget)}; {len([e for e in app.events if e[1] == 'NEW'])} detections.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
