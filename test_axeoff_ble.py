"""Tests for axeoff_ble that need no Bluetooth hardware.

    python3 -m unittest -v test_axeoff_ble   (from this directory)
"""
import socket
import struct
import unittest

import axeoff_ble as ab


def addr_bytes(s: str) -> bytes:
    return bytes(reversed(bytes.fromhex(s.replace(":", ""))))


def ad(t: int, v: bytes) -> bytes:
    return bytes([len(v) + 1, t]) + v


def legacy_event(reports) -> bytes:
    """reports: list of (event_type, addr_type, addr, data, rssi)."""
    body = bytes([ab.LE_ADV_REPORT, len(reports)])
    for etype, atype, addr, data, rssi in reports:
        body += bytes([etype, atype]) + addr_bytes(addr) + bytes([len(data)]) + data
        body += struct.pack("b", rssi)
    return bytes([ab.HCI_EVENT_PKT, ab.EVT_LE_META, len(body)]) + body


def ext_event(etype, atype, addr, data, rssi) -> bytes:
    rep = struct.pack("<HB6sBBBbbHB6sB", etype, atype, addr_bytes(addr), 1, 0, 0xFF,
                      127, rssi, 0, 0, b"\x00" * 6, len(data)) + data
    body = bytes([ab.LE_EXT_ADV_REPORT, 1]) + rep
    return bytes([ab.HCI_EVENT_PKT, ab.EVT_LE_META, len(body)]) + body


def cmd_complete(opcode: int, status: int) -> bytes:
    body = struct.pack("<BHB", 1, opcode, status)
    return bytes([ab.HCI_EVENT_PKT, ab.EVT_CMD_COMPLETE, len(body)]) + body


AXON_ADV = (
    ad(0x01, b"\x06")
    + ad(0x03, struct.pack("<H", 0xFE6B))
    + ad(0xFF, struct.pack("<H", 0x034D) + b"\x01\x02")
    + ad(0x09, b"Axon Body 4")
)


class ParseAd(unittest.TestCase):
    def test_fields(self):
        f = ab.parse_ad(AXON_ADV)
        self.assertEqual(f.flags, 0x06)
        self.assertEqual(f.uuid16, {0xFE6B})
        self.assertEqual(f.manufacturer, [(0x034D, b"\x01\x02")])
        self.assertEqual(f.name, "Axon Body 4")

    def test_service_data_counts_as_uuid(self):
        f = ab.parse_ad(ad(0x16, struct.pack("<H", 0xFC81) + b"\xAA"))
        self.assertIn(0xFC81, f.uuid16)
        self.assertEqual(f.service_data["0xFC81"], b"\xAA")

    def test_base_uuid128_folds_to_16(self):
        raw = bytes(reversed(bytes.fromhex("0000fe6c00001000800000805f9b34fb")))
        f = ab.parse_ad(ad(0x07, raw))
        self.assertEqual(f.uuid128, {"0000fe6c-0000-1000-8000-00805f9b34fb"})
        self.assertIn(0xFE6C, f.uuid16)

    def test_truncated_and_padding(self):
        self.assertEqual(ab.parse_ad(b"\x05\xff\x4d").manufacturer, [])
        f = ab.parse_ad(ad(0x01, b"\x06") + b"\x00\x00\x00")
        self.assertEqual(f.flags, 6)
        self.assertEqual(ab.parse_ad(b"").uuid16, set())


class ParseEvent(unittest.TestCase):
    def test_legacy_two_reports(self):
        pkt = legacy_event([(0x00, 0, "00:25:DF:11:22:33", AXON_ADV, -60),
                            (0x04, 1, "C0:FF:EE:00:00:01", b"", 127)])
        advs = ab.parse_event(pkt)
        self.assertEqual(len(advs), 2)
        self.assertEqual(advs[0].addr, "00:25:DF:11:22:33")
        self.assertEqual(advs[0].rssi, -60)
        self.assertEqual(advs[0].data, AXON_ADV)
        self.assertFalse(advs[0].scan_rsp)
        self.assertTrue(advs[1].scan_rsp)
        self.assertIsNone(advs[1].rssi)
        self.assertEqual(advs[1].addr_type_name, "random")

    def test_extended(self):
        advs = ab.parse_event(ext_event(0x0013, 0, "00:25:DF:AA:BB:CC", AXON_ADV, -71))
        self.assertEqual(len(advs), 1)
        self.assertTrue(advs[0].extended)
        self.assertEqual(advs[0].addr, "00:25:DF:AA:BB:CC")
        self.assertEqual(advs[0].rssi, -71)
        self.assertEqual(advs[0].data, AXON_ADV)

    def test_garbage(self):
        self.assertEqual(ab.parse_event(b""), [])
        self.assertEqual(ab.parse_event(cmd_complete(0x200C, 0)), [])
        self.assertEqual(ab.parse_event(legacy_event([(0, 0, "00:00:00:00:00:01", b"x", -1)])[:-3]), [])

    def test_command_result(self):
        self.assertEqual(ab.command_result(cmd_complete(0x200B, 0x0C)), (0x200B, 0x0C))
        status = bytes([ab.HCI_EVENT_PKT, ab.EVT_CMD_STATUS, 4, 0x01, 1]) + struct.pack("<H", 0x2041)
        self.assertEqual(ab.command_result(status), (0x2041, 0x01))

    def test_hci_filter_is_full_struct(self):
        f = ab.hci_filter()
        self.assertEqual(len(f), 16)  # sizeof(struct hci_ufilter), padding included
        self.assertEqual(struct.unpack("<IIIH2x", f), (0x10, 0xFFFFFFFF, 0xFFFFFFFF, 0))

    def test_command_packet(self):
        self.assertEqual(ab.command_packet(ab.OP_LE_SET_SCAN_ENABLE, b"\x01\x00"),
                         b"\x01\x0c\x20\x02\x01\x00")


class Rules(unittest.TestCase):
    def adv(self, addr, data, atype=0):
        return ab.Advert(addr, atype, -50, data)

    def test_axon_all_reasons(self):
        a = self.adv("00:25:DF:01:02:03", AXON_ADV)
        reasons = ab.axon_rule().match(a, ab.parse_ad(a.data))
        self.assertEqual(reasons, ["mac 00:25:DF", "cid 0x034D", "uuid 0xFE6B"])

    def test_no_match(self):
        a = self.adv("11:22:33:44:55:66", ad(0x03, struct.pack("<H", 0x180F)))
        self.assertEqual(ab.axon_rule().match(a, ab.parse_ad(a.data)), [])

    def test_oui_public_only(self):
        a = self.adv("00:25:DF:01:02:03", b"", atype=1)
        r = ab.axon_rule()
        self.assertEqual(r.match(a, ab.parse_ad(b"")), ["mac 00:25:DF"])
        r.oui_public_only = True
        self.assertEqual(r.match(a, ab.parse_ad(b"")), [])

    def test_cli_rules(self):
        a = ab.parse_args(["--no-axon", "--mac-prefix", "aa-bb-cc", "--company-id", "0x09C8",
                           "--uuid16", "3100"])
        rules = ab.build_rules(a)
        self.assertEqual([r.name for r in rules], ["custom"])
        self.assertEqual(rules[0].mac_prefixes, ["AA:BB:CC"])
        self.assertEqual(rules[0].company_ids, {0x09C8})
        self.assertEqual(rules[0].uuid16, {0x3100})
        self.assertEqual(ab._hci_index("hci1"), 1)


class TrackerTest(unittest.TestCase):
    def test_lifecycle(self):
        tr = ab.Tracker(lost_after=8, report_every=5)
        a = ab.Advert("00:25:DF:01:02:03", 0, -70, AXON_ADV)
        f = ab.parse_ad(a.data)
        ev = tr.update(a, f, "axon", ["mac 00:25:DF"], 0.0)
        self.assertEqual(ev[0], "new")
        self.assertIsNone(tr.update(a, f, "axon", ["mac 00:25:DF"], 1.0))
        # a new reason reports straight away
        self.assertEqual(tr.update(a, f, "axon", ["cid 0x034D"], 2.0)[0], "seen")
        a.rssi = -40
        self.assertEqual(tr.update(a, f, "axon", ["cid 0x034D"], 7.5)[0], "seen")
        t = tr.targets[a.addr]
        self.assertEqual((t.count, t.best_rssi, t.name), (4, -40, "Axon Body 4"))
        self.assertIs(tr.closest(), t)
        self.assertEqual(tr.expire(15.0), [])
        self.assertEqual(tr.expire(15.6), [t])
        self.assertEqual(tr.targets, {})

    def test_eviction(self):
        tr = ab.Tracker(max_targets=2)
        f = ab.parse_ad(b"")
        for i in range(3):
            tr.update(ab.Advert(f"00:25:DF:00:00:0{i}", 0, -60, b""), f, "axon", ["x"], float(i))
        self.assertEqual(sorted(tr.targets), ["00:25:DF:00:00:01", "00:25:DF:00:00:02"])


class FakeController:
    """Socket stand-in: answers each HCI command with a scripted status."""

    def __init__(self, statuses, adverts=()):
        self.ours, self.peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.statuses = statuses  # opcode -> status
        self.sent = []
        self.adverts = list(adverts)

    def send(self, pkt):
        self.sent.append(pkt)
        op = struct.unpack_from("<H", pkt, 1)[0]
        for a in self.adverts:  # interleave an advert before the reply
            self.peer.send(a)
        self.adverts.clear()
        self.peer.send(cmd_complete(op, self.statuses.get(op, 0)))
        return len(pkt)

    def recv(self, n):
        return self.ours.recv(n)

    def fileno(self):
        return self.ours.fileno()

    def close(self):
        self.ours.close()
        self.peer.close()

    def opcodes(self):
        return [struct.unpack_from("<H", p, 1)[0] for p in self.sent]


class ScannerTest(unittest.TestCase):
    def test_legacy_passive_no_dup_filter(self):
        fc = FakeController({})
        s = ab.HciScanner(sock=fc, interval_ms=100, window_ms=50)
        self.assertEqual(s.start(), "legacy")
        self.assertEqual(fc.opcodes(), [0x200C, 0x200B, 0x200C])
        params = fc.sent[1][4:]
        scan_type, interval, window, _own, _pol = struct.unpack("<BHHBB", params)
        self.assertEqual((scan_type, interval, window), (0, 160, 80))
        self.assertEqual(fc.sent[2][4:], b"\x01\x00")
        s.stop()
        self.assertEqual(fc.sent[-1][4:], b"\x00\x00")
        fc.close()

    def test_falls_back_to_extended(self):
        fc = FakeController({0x200B: ab.STATUS_COMMAND_DISALLOWED})
        s = ab.HciScanner(sock=fc)
        self.assertEqual(s.start(), "ext")
        self.assertEqual(fc.opcodes(), [0x200C, 0x200B, 0x2042, 0x2041, 0x2042])
        own, pol, phys, scan_type = struct.unpack_from("<BBBB", fc.sent[3], 4)
        self.assertEqual((phys, scan_type), (0x01, 0))
        self.assertEqual(fc.sent[4][4:], struct.pack("<BBHH", 1, 0, 0, 0))
        fc.close()

    def test_hard_failure(self):
        fc = FakeController({0x200B: 0x12})
        with self.assertRaises(ab.HciError):
            ab.HciScanner(sock=fc).start()
        fc.close()

    def test_adverts_during_commands_are_kept(self):
        adv = legacy_event([(0, 0, "00:25:DF:11:22:33", AXON_ADV, -55)])
        fc = FakeController({}, adverts=[adv])
        s = ab.HciScanner(sock=fc)
        s.start()
        fc.peer.send(legacy_event([(0, 1, "C0:00:00:00:00:01", b"", -80)]))
        got = s.read(0.1)
        self.assertEqual([a.addr for a in got], ["00:25:DF:11:22:33", "C0:00:00:00:00:01"])
        fc.close()


if __name__ == "__main__":
    unittest.main()
