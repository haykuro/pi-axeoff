# axeoff_ble · Raspberry Pi

`axeoff_ble.py` is a passive BLE scanner for Linux, written to run on a
Raspberry Pi's built-in Bluetooth. It's one file, uses only the Python
standard library, and needs no HackRF.

It's a clean-room script written from the Bluetooth Core Specification. It
shares no code with the firmware or the `hackrf/` app; only the public Axon
signatures are the same.

- **Passive only.** It never sends `SCAN_REQ`, so the radio never transmits.
  Scan responses (which can hold device names) are seen only when some other
  nearby device scans actively.
- **Duplicate filtering is off,** so RSSI keeps updating while a device stays
  in range.
- **Uses the controller directly** through a raw HCI socket. It tries legacy
  LE scan commands first, and switches to the extended (Bluetooth 5) ones if
  the controller refuses them.

## Detects

**Axon gear, by default:**
- MAC prefix `00:25:DF`, on any address type
- Manufacturer company ID `0x034D`
- 16-bit service UUIDs `0xFC81` / `0xFE6B` / `0xFE6C`, found in a UUID list,
  in service data, or in a 128-bit UUID built on the Bluetooth base UUID

**Your own signatures:** add them with `--mac-prefix`, `--company-id` and
`--uuid16`, each repeatable. `--no-axon` turns the built-in Axon rule off.

## Run

```bash
scp axeoff_ble.py pihole:
ssh pihole
sudo python3 axeoff_ble.py
```

**Common options:**
- `--json`: print one JSON object per line instead of text.
- `--all`: also print every advert received. Use it to check that the radio
  is working.
- `--rearm S`: restart the scan after `S` seconds with no adverts at all
  (default 15; `0` turns it off). This covers the scan being stopped by
  something else.

Run `python3 axeoff_ble.py --help` to see every option.

**Example output:**

```
14:02:11  ----  passive scan on hci0 (legacy commands); rules: axon
14:02:19  NEW   axon   00:25:DF:3A:91:0C (public)   -71 dBm  cid 0x034D, mac 00:25:DF, uuid 0xFE6B
14:02:24  SEEN  axon   00:25:DF:3A:91:0C (public)   -58 dBm  cid 0x034D, mac 00:25:DF, uuid 0xFE6B
14:03:02  LOST  axon   00:25:DF:3A:91:0C seen 212x over 43s, best  -52 dBm
```

**Timing:**
- A target is dropped after 8 s without packets (`--lost-after`).
- While a target stays in range, a `SEEN` line is printed at most every 5 s
  (`--report-every`), and straight away when a new match reason shows up.

## Terminal UI

`axeoff_tui.py` is a full-screen view on the same scanner. It takes the same
options, plus `--demo`, `--bell`, `--forget` and `--ascii`. Copy both files
to the Pi:

```bash
scp axeoff_ble.py axeoff_tui.py pihole:
```
```bash
ssh -t pihole sudo python3 axeoff_tui.py
```

To show only Axon devices, hiding everything else nearby:

```bash
ssh -t pihole sudo python3 axeoff_tui.py --axon-only
```

Try it without an adapter or root, on any machine. In the demo, an Axon
device walks past once a minute:

```bash
python3 axeoff_tui.py --demo
```

```
 AXEOFF·BLE  hci0 · legacy · passive                     70 adv/s · 21 nearby · bell new · up 00:00:25
 ▲ AXON DETECTED   00:25:DF:3A:91:0C   -48 dBm ███████▍··   1 target in range
  DETECTIONS (1)
  RULE   ADDRESS           TYPE      RSSI            BEST   SEEN   AGE  WHY
  axon   00:25:DF:3A:91:0C public     -48 ███████▍··  -42    217   16s  cid 0x034D, mac 00:25:DF, uuid 0xFE6B
▶ NEARBY (21)                                                                               sort rssi
  ADDRESS           TYPE      RSSI            VENDOR      COUNT  LAST  INFO
▸ 00:25:DF:3A:91:0C public     -48 ███████▍·· Axon          217    0s  0xFE6B
  5C:34:60:BE:31:20 random     -57 ██████▏··· Apple          73    0s
  10:23:81:B6:DB:4B public     -67 ████▋·····                24    0s  "MX06 Printer" · 0x18F0
  A0:0B:16:D6:3A:AD public     -79 ███·······                61    0s  "Pixel Buds Pro" · Fast Pair
  EVENTS
  16:14:59  NEW   AXON 00:25:DF:3A:91:0C (public) -93 dBm · mac 00:25:DF, cid 0x034D, uuid 0xFE6B
 q quit  ↑↓ move  Tab list  Enter details  / filter  s sort  f freeze  b bell  ? help
```

**Screen, top to bottom:**
- **Status bar:** the adapter, the scan command set, adverts per second,
  devices nearby, bell mode and uptime.
- **Banner:** green while scanning. Red while a target is in range, showing
  the closest one and its signal bar. Yellow when there were detections
  earlier but none is in range now.
- **DETECTIONS:** every device that has matched a rule, with the reasons.
  Rows stay until you press `c`, even after the device leaves.
  - **STATUS** is `LIVE` while the device was heard in the last 8 s, and
    otherwise how long ago it was last heard.
  - **VISITS** counts how many times it came back into range.
- **NEARBY:** every device heard in the last 60 s, plus every detection, kept
  until cleared. Matches are pinned to the top in red.
- **EVENTS:** NEW and LOST log.

**Keys:**

| Key | Action |
|---|---|
| `↑` `↓` / `j` `k` | Move. The selection follows the device even when rows re-sort. |
| `Tab` | Switch between the DETECTIONS and NEARBY lists |
| `Enter` | Details: every field, manufacturer and service data, raw advert hex |
| `/` | Filter NEARBY by address, name, vendor or UUID. `Esc` clears it. |
| `c` | Clear the DETECTIONS list. It asks first; press `y` to confirm. |
| `s` | Change the NEARBY sort: signal, last seen, count, address, first seen |
| `f` | Freeze the row order, so rows stop jumping while you read them |
| `a` | Show only rule matches in NEARBY, or every device |
| `b` | Cycle the bell: off, on each new detection, or a proximity heartbeat |
| `?` | Help |
| `q` | Quit |

**Bell:** it's the terminal bell, so over SSH it rings on the machine you're
sitting at. In heartbeat mode it beats faster as the closest target gets
nearer: about every 2 s at −90 dBm, down to every 0.25 s at −40 dBm.

## Troubleshooting

**Errors and what to do:**
- `cannot bind hci0`, or `send failed`: the adapter is off or blocked.
  ```bash
  sudo rfkill unblock bluetooth
  ```
  ```bash
  sudo btmgmt -i hci0 power on
  ```
- `could not start passive scan (… status 0x0C)`: something else is scanning,
  most likely `bluetoothd` discovery or the kernel's background scan for
  paired LE devices. Stop the Bluetooth service while the script runs:
  ```bash
  sudo systemctl stop bluetooth
  ```
- **The scan goes quiet mid-run:** the same cause. The `--rearm` restart
  recovers it.

**Pi-hole:** the script touches only Bluetooth. WiFi, Ethernet and DNS are
untouched, and the script uses almost no CPU.

## Tests

The tests need no Bluetooth hardware, so they run on macOS too:

```bash
python3 -m unittest -v test_axeoff_ble test_axeoff_tui
```
