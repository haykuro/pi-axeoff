"""Tests for axeoff_tui that need no terminal and no Bluetooth hardware.

    python3 -m unittest -v test_axeoff_tui   (from this directory)
"""
import curses
import struct
import unittest

import axeoff_ble as ab
import axeoff_tui as tui


def ad(t, v):
    return bytes([len(v) + 1, t]) + v


AXON = ad(0x03, struct.pack("<H", 0xFE6B)) + ad(0xFF, struct.pack("<H", 0x034D) + b"\x01")
APPLE = ad(0xFF, struct.pack("<H", 0x004C) + b"\x10\x05\x01")
BUDS = ad(0x16, struct.pack("<H", 0xFE2C) + b"\x00") + ad(0x09, b"Pixel Buds\x07")


class FakeScanner:
    def __init__(self):
        self.starts = 0

    def start(self):
        self.starts += 1
        return "legacy"


def make_app(**kw):
    beeps = []
    app = tui.App(FakeScanner(), [ab.axon_rule()], source="hci0 · legacy",
                  beep=lambda: beeps.append(1), now=0.0, **kw)
    return app, beeps


def feed(app, now, *advs):
    app.ingest([ab.Advert(a, t, r, d) for a, t, r, d in advs], now)
    app.tick(now)


def screen(app, now, w=110, h=30):
    c = tui.TextCanvas(w, h)
    app.render(c, now)
    return c


class Helpers(unittest.TestCase):
    def test_rssi_bar(self):
        self.assertEqual(tui.rssi_bar(-30, 10), "█" * 10)
        self.assertEqual(tui.rssi_bar(-100, 10), "·" * 10)
        self.assertEqual(tui.rssi_bar(None, 4), "····")
        self.assertEqual(len(tui.rssi_bar(-67, 10)), 10)
        self.assertEqual(tui.rssi_bar(-65, 10, ascii_only=True), "#####.....")

    def test_heartbeat_interval(self):
        self.assertAlmostEqual(tui.heartbeat_interval(-95), 2.0)
        self.assertAlmostEqual(tui.heartbeat_interval(-40), 0.25)
        self.assertAlmostEqual(tui.heartbeat_interval(-30), 0.25)
        self.assertLess(tui.heartbeat_interval(-60), tui.heartbeat_interval(-80))

    def test_formatting(self):
        self.assertEqual(tui.fmt_age(5), "5s")
        self.assertEqual(tui.fmt_age(125), "2m05")
        self.assertEqual(tui.fmt_age(3725), "1h02")
        self.assertEqual(tui.fmt_uptime(3725), "01:02:05")
        self.assertEqual(tui.clean("a\x07b\nc"), "a?b?c")


class DeviceTableTest(unittest.TestCase):
    def test_merge_sort_filter_prune(self):
        t = tui.DeviceTable(forget_after=60)
        for now, addr, rssi, data in [(0, "AA:00:00:00:00:01", -80, APPLE),
                                      (1, "AA:00:00:00:00:02", -50, BUDS),
                                      (2, "AA:00:00:00:00:01", -70, APPLE)]:
            t.update(ab.Advert(addr, 0, rssi, data), ab.parse_ad(data), now)
        d1 = t.devices["AA:00:00:00:00:01"]
        self.assertEqual((d1.count, d1.rssi, d1.best_rssi, d1.vendor), (2, -70, -70, "Apple"))
        self.assertEqual([d.addr[-2:] for d in t.rows("rssi")], ["02", "01"])
        self.assertEqual([d.addr[-2:] for d in t.rows("count")], ["01", "02"])
        self.assertEqual([d.addr[-2:] for d in t.rows("rssi", "fast pair")], ["02"])
        self.assertEqual([d.addr[-2:] for d in t.rows("rssi", "apple")], ["01"])
        self.assertIn('"Pixel Buds?"', t.devices["AA:00:00:00:00:02"].info)
        t.prune(61.5)
        self.assertEqual(list(t.devices), ["AA:00:00:00:00:01"])

    def test_matches_pinned_on_top(self):
        t = tui.DeviceTable()
        t.update(ab.Advert("AA:00:00:00:00:01", 0, -40, APPLE), ab.parse_ad(APPLE), 0)
        t.update(ab.Advert("00:25:DF:00:00:01", 0, -90, AXON), ab.parse_ad(AXON), 0,
                 ["axon"], ["cid 0x034D"])
        self.assertEqual(t.rows("rssi")[0].addr, "00:25:DF:00:00:01")


class AppTest(unittest.TestCase):
    def test_idle_screen(self):
        app, _ = make_app()
        text = screen(app, 1.0).text()
        self.assertIn("AXEOFF·BLE  hci0 · legacy · passive", text)
        self.assertIn("Scanning, no detections", text)
        self.assertIn("DETECTIONS (0)", text)
        self.assertIn("q quit", text)

    def test_detection_lifecycle_and_bell(self):
        app, beeps = make_app()
        feed(app, 1.0, ("00:25:DF:3A:91:0C", 0, -60, AXON), ("AA:00:00:00:00:01", 1, -70, APPLE))
        c = screen(app, 1.0)
        text = c.text()
        self.assertIn("▲ AXON DETECTED   00:25:DF:3A:91:0C   -60 dBm", text)
        self.assertIn("1 target in range", text)
        self.assertIn("DETECTIONS (1, 1 live)", text)
        self.assertIn("NEARBY (2)", text)
        self.assertIn("NEW   AXON 00:25:DF:3A:91:0C (public) -60 dBm", text)
        self.assertIn("alert", c.styles[1])
        self.assertEqual(len(beeps), 1)
        feed(app, 20.0, ("AA:00:00:00:00:01", 1, -70, APPLE))
        text = screen(app, 20.0).text()
        self.assertIn("LOST  AXON 00:25:DF:3A:91:0C · seen 1×", text)
        # the detection stays listed after it goes quiet
        self.assertIn("1 detection earlier, none in range now", text)
        self.assertIn("DETECTIONS (1, 0 live)", text)
        self.assertRegex(text, r"axon\s+00:25:DF:3A:91:0C public\s+19s ago")
        # still listed long after NEARBY would have forgotten it
        feed(app, 500.0, ("AA:00:00:00:00:01", 1, -70, APPLE))
        self.assertIn("00:25:DF:3A:91:0C", app.devices.devices)
        self.assertEqual([d.addr for d in app.det_rows()], ["00:25:DF:3A:91:0C"])
        # comes back: same row, second visit, live again
        feed(app, 501.0, ("00:25:DF:3A:91:0C", 0, -55, AXON))
        self.assertEqual(app.history["00:25:DF:3A:91:0C"].visits, 2)
        self.assertIn("DETECTIONS (1, 1 live)", screen(app, 501.0).text())

    def test_clear_detections(self):
        app, _ = make_app()
        feed(app, 0.0, ("00:25:DF:00:00:01", 0, -60, AXON), ("00:25:DF:00:00:02", 0, -70, AXON),
             ("AA:00:00:00:00:01", 1, -70, APPLE))
        feed(app, 20.0)
        app.handle_key(ord("c"))
        self.assertIn("Clear 2 detections? Press y", screen(app, 20.0).text())
        app.handle_key(ord("n"))  # anything but y cancels
        self.assertEqual(len(app.history), 2)
        app.handle_key(ord("c"))
        app.handle_key(ord("y"))
        self.assertEqual(app.history, {})
        text = screen(app, 20.0).text()
        self.assertIn("Scanning, no detections", text)
        self.assertIn("cleared 2 detections", text)
        # released from NEARBY's keep-forever rule
        feed(app, 100.0)
        self.assertEqual(app.devices.devices, {})
        # a device still in range after a clear is NEW again
        feed(app, 101.0, ("00:25:DF:00:00:01", 0, -60, AXON))
        self.assertEqual(app.events[-1][1], "NEW")
        # c with nothing to clear asks nothing
        app.clear_detections()
        app.handle_key(ord("c"))
        self.assertFalse(app.confirm_clear)

    def test_heartbeat_bell(self):
        app, beeps = make_app(bell="heart")
        feed(app, 0.0, ("00:25:DF:3A:91:0C", 0, -40, AXON))  # new: 1 beep
        for i in range(1, 9):  # 2 s at -40 dBm → a beat every 0.25 s
            feed(app, i * 0.25, ("00:25:DF:3A:91:0C", 0, -40, AXON))
        self.assertEqual(len(beeps), 9)

    def test_bell_off(self):
        app, beeps = make_app(bell="off")
        feed(app, 0.0, ("00:25:DF:3A:91:0C", 0, -40, AXON))
        self.assertEqual(beeps, [])

    def test_selection_follows_device_and_details(self):
        app, _ = make_app()
        feed(app, 0.0, ("AA:00:00:00:00:01", 0, -50, APPLE), ("AA:00:00:00:00:02", 0, -60, BUDS))
        app.handle_key(curses.KEY_DOWN)  # first row
        app.handle_key(curses.KEY_DOWN)  # second row: ...02
        self.assertEqual(app.sel["near"], "AA:00:00:00:00:02")
        feed(app, 1.0, ("AA:00:00:00:00:02", 0, -40, BUDS))  # now strongest, moves to top
        screen(app, 1.0)
        self.assertEqual(app.sel["near"], "AA:00:00:00:00:02")
        app.handle_key(10)  # Enter
        text = screen(app, 1.0).text()
        self.assertIn("Device details", text)
        self.assertIn("Fast Pair (0xFE2C)", text)
        self.assertIn("Pixel Buds?", text)
        app.handle_key(27)
        self.assertIsNone(app.detail)
        self.assertNotIn("Device details", screen(app, 1.0).text())

    def test_filter_typing(self):
        app, _ = make_app()
        feed(app, 0.0, ("AA:00:00:00:00:01", 0, -50, APPLE), ("AA:00:00:00:00:02", 0, -60, BUDS))
        for k in "/buds":
            app.handle_key(ord(k))
        self.assertIn("filter: buds", screen(app, 0.0).text())
        self.assertEqual([d.addr[-2:] for d in app.near_rows()], ["02"])
        app.handle_key(127)
        self.assertEqual(app.query, "bud")
        app.handle_key(27)  # Esc restores the old (empty) filter
        self.assertEqual((app.query, app.typing), ("", None))
        for k in "/apple":
            app.handle_key(ord(k))
        app.handle_key(10)
        self.assertEqual(app.query, "apple")
        self.assertIn("NEARBY (1)", screen(app, 0.0).text())
        app.handle_key(27)  # Esc clears the filter
        self.assertEqual(app.query, "")

    def test_freeze_keeps_order(self):
        app, _ = make_app()
        feed(app, 0.0, ("AA:00:00:00:00:01", 0, -50, APPLE), ("AA:00:00:00:00:02", 0, -60, APPLE))
        app.handle_key(ord("f"))
        feed(app, 1.0, ("AA:00:00:00:00:02", 0, -30, APPLE), ("AA:00:00:00:00:03", 0, -20, APPLE))
        self.assertEqual([d.addr[-2:] for d in app.near_rows()], ["01", "02", "03"])
        self.assertIn("FROZEN", screen(app, 1.0).text())
        app.handle_key(ord("f"))
        self.assertEqual([d.addr[-2:] for d in app.near_rows()], ["03", "02", "01"])

    def test_only_matches(self):
        app, _ = make_app(only_matches=True)
        feed(app, 0.0, ("AA:00:00:00:00:01", 0, -40, APPLE), ("00:25:DF:00:00:01", 0, -70, AXON))
        self.assertEqual([d.addr for d in app.near_rows()], ["00:25:DF:00:00:01"])
        text = screen(app, 0.0).text()
        self.assertIn("NEARBY (1)", text)
        self.assertIn("MATCHES ONLY", text)
        self.assertNotIn("AA:00:00:00:00:01", text)
        app.handle_key(ord("a"))
        self.assertEqual(len(app.near_rows()), 2)

    def test_keys_misc(self):
        app, _ = make_app()
        app.handle_key(ord("s"))
        self.assertEqual(app.sort, "last")
        app.handle_key(ord("b"))
        self.assertEqual(app.bell, "heart")
        app.handle_key(9)
        self.assertEqual(app.pane, "det")
        app.handle_key(ord("?"))
        self.assertIn("freeze row order", screen(app, 0.0).text())
        app.handle_key(ord("x"))
        self.assertFalse(app.help)
        app.handle_key(ord("q"))
        self.assertTrue(app.quit)

    def test_rearm(self):
        app, _ = make_app(rearm=15)
        feed(app, 16.0)
        self.assertEqual(app.scanner.starts, 1)
        self.assertIn("restarting scan", app.events[-1][2])

    def test_small_and_many(self):
        app, _ = make_app()
        self.assertIn("too small", screen(app, 0, 40, 10).text())
        advs = [(f"AA:00:00:00:00:{i:02X}", 0, -50 - i, APPLE) for i in range(40)]
        advs += [(f"00:25:DF:00:00:{i:02X}", 0, -60, AXON) for i in range(8)]
        feed(app, 0.0, *advs)
        for h in (14, 20, 30, 50):
            lines = screen(app, 0.0, 80, h).text().split("\n")
            self.assertEqual(len(lines), h)
            self.assertIn("q quit", lines[-1])
        self.assertIn("of 48", screen(app, 0.0, 100, 24).text())

    def test_demo_scanner(self):
        d = tui.DemoScanner()
        self.assertEqual(d.start(), "demo")
        self.assertIsNone(d.axon_rssi(2))
        self.assertEqual(d.axon_rssi(23), -42)
        advs = []
        for _ in range(5):
            advs += d.read(0)
        self.assertTrue(advs)
        self.assertTrue(all(isinstance(a, ab.Advert) for a in advs))


if __name__ == "__main__":
    unittest.main()
