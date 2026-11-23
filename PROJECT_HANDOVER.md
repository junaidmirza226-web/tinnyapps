# NetGuardian — Handover Specification

**Status:** Living document. Rewritten 2026-11-22 against commit `7aa71f4`.
**Branch:** `arena/bc329e86-tinnyapps`
**Audience:** The next engineer or agent taking over this codebase.

> **Read this first.** An earlier version of this file claimed capabilities the
> code did not have (a 4-pass verifier, a "Hop 3" that was Cloudflare, per-device
> bandwidth it could not measure). Those claims have been removed. Everything
> below was checked against the source at `7aa71f4`. Where something is
> unverified, unproven, or broken, it says so plainly. If you find a claim here
> that the code does not support, the code is right and this file is wrong —
> fix the file.

---

## 1. What this product is

A zero-dependency Windows desktop app that answers: *"why is my internet slow,
and whose fault is it?"*

Stack, enforced rather than aspirational:

| Layer | Technology | Note |
|---|---|---|
| UI | Vanilla ES6+ HTML/CSS/JS | No npm, no bundler, no framework |
| Shell | Python 3.14 + `pywebview` (Edge WebView2) | Single-instance Win32 mutex |
| Win32 access | `ctypes` only | `iphlpapi.dll`, `wlanapi.dll`, `ntdll` |
| History | stdlib `sqlite3` | WAL mode, 1 row/minute |
| Packaging | PyInstaller `NetGuardian.spec` | One-file exe, ~22 MB |

`core/router_client.py` and `core/rate_calibration.py` must stay stdlib-only.
This is AST-checked (`verify_all.py` tier 9). Do not add `requests`, `psutil`,
`scapy`, or anything else. The value proposition is that a user can read the
whole codebase and it has no supply chain.

---

## 2. Verified and working (Sprints 1 – 10a)

"Verified" here means one of two things, and each item says which:

- **[CI]** asserted by the committed test suite, which runs anywhere.
- **[HW]** exercised against the user's real Huawei HS8145C5 hardware.

Nothing on the user's Tenda bridge is **[HW]** — see §5.

### 2.1 Measurement and diagnosis (Sprints 1–3, 8a)

- **[CI]** Real adapter octets via `MIB_IF_ROW2` / `GetIfTable2`; loopback,
  WFP and virtual adapters filtered out. Drives the live ↓/↑ figure.
- **[CI]** Four-hop model: Hop 1 gateway, Hop 2 sub-router, Hop 3 regional ISP
  peering, Hop 4 internet. Hop 3 is discovered dynamically by
  `_probe_isp_peering()` (reverse-DNS of the first upstream hop); it is **not**
  a hard-coded Cloudflare IP. This matters: on Pakistani fibre, `1.0.0.1`
  detours via Europe at 200–240 ms and would fake an ISP fault.
- **[CI]** Gateway liveness is confirmed by three independent means (ARP, TCP,
  then upstream reachability) before Hop 1 is ever reported as dead.
- **[CI]** Wi-Fi metrics via `wlanapi.dll` with a `netsh` fallback: signal %,
  PHY type, Rx/Tx link rate, BSSID. Airtime ceiling is derived from PHY and
  channel width, and the app is explicit that this is a *model*, not a
  measurement.
- **[CI]** Verdict engine (`core/verdict.py`) — 11 branches, each carrying a
  confidence level, an evidence list, and an optional remedy:

  | Branch | Confidence |
  |---|---|
  | offline | high |
  | internet down but router fine | high |
  | Wi-Fi signal too weak | high |
  | second router lagging | high |
  | ISP peering slow (Hop 3) | high |
  | internet line slow (Hop 4) | high |
  | busy air, PC idle | **medium** |
  | this PC is the load | **medium** |
  | Wi-Fi slow to reach router | medium |
  | healthy | high |
  | still measuring | low |

  The two medium-confidence branches are the honest ones: from a Wi-Fi client
  you can prove the air is busy but **you cannot name which device is
  responsible**. Do not attempt to add that. See §3.
- **[CI]** No fabricated numbers. Three specific bugs were fixed and are now
  regression-tested: `${h4 || 35}`, `${h1 || 1}`, and `|| "0.0 KB/s"`. Missing
  data renders `—`, and the wording gets vaguer as confidence drops.

### 2.2 Device discovery (Sprints 3, 6)

- **[CI]** ARP table read plus an active `SendARP` sweep of the local /24.
  Stale entries from a previous subnet are filtered by prefix.
- **[CI]** Identity via mDNS/Bonjour, SSDP/UPnP, NetBIOS, LLMNR — all stdlib
  sockets, all in parallel, cached 180 s.
- **[CI]** UPnP description XML is fetched for real `friendlyName` / `modelName`.
- **[CI]** Router DHCP names are merged with explicit precedence:
  1. a live protocol answer (mDNS/SSDP/NetBIOS/LLMNR) wins;
  2. otherwise the router's DHCP hostname;
  3. otherwise the app's own label.
  Fetched on a background thread, cached 5 minutes, never blocks the 1 s UI poll.
- **[CI]** A persistent household registry remembers devices seen on other
  subnets. It is shown as *offline / linked*, never as currently active, unless
  the router confirms a live association.

### 2.3 History and evidence (Sprint 5)

- **[CI]** 1-minute rollup into SQLite (`netguardian_history.db`, WAL). The DB
  is runtime data and is gitignored — never commit it.
- **[CI]** 24-hour latency sparkline with percentiles.
- **[CI]** Loaded-latency / bufferbloat grading, idle vs saturated.
- **[CI]** ISP proof report export with real timestamps and measured values.
  `docs/sample_isp_report.html` is a static sample, not generated output.

### 2.4 Router control (Sprints 4, 6)

- **[CI]** Credentials are encrypted with Windows DPAPI (`core/secrets.py`). If
  DPAPI is unavailable the app **refuses to save** rather than storing
  plaintext. Passwords are never logged.
- **[CI]** Block is a two-step honesty contract: write the rule, then **read the
  router's own blacklist back**. `ok:true` requires the read-back to contain the
  MAC. A write that the router accepts but does not reflect returns
  `error:"unverified"` and the UI says so — it does not say "blocked".
- **[CI]** No credentials → the device is **not** blocked; the app copies the
  MAC and says the block did not happen.
- **[CI]** `block_device` (the legacy bridge method) is *this-PC-scoped only*: it
  adds Windows Firewall rules for that IP. It cannot stop a phone talking to the
  internet. The UI correctly routes through `kick_device_router` first and uses
  `block_device` only as a fallback.

### 2.5 Huawei EchoLife HS8145C5 (Sprint 9) — **[HW] verified**

This is the only router integration probed against real hardware. See §4 for the
exact endpoints and payload shapes.

Working against the user's live ONT:

- Login (`/login.cgi`, plain-base64 password — see §4.2)
- Real device models, hex-escape decoded
- Live Wi-Fi link rate, RSSI, association uptime per device
- Merging of link data onto discovered devices

### 2.6 Tenda per-device speeds (Sprint 10a) — **[CI] only, no hardware**

- Login (`POST /login/Auth`, MD5-hex password)
- `getOnlineList` parsing: `deviceId`, `ip`, `devName`, `line`,
  `uploadSpeed`, `downloadSpeed`
- A **unit calibration** system (§5.2) that measures the undefined unit rather
  than assuming it

This is real code against a documented real endpoint, but **it has never run on
a Tenda router** and the unit is still unmeasured. Treat it as unproven.

### 2.7 UI (Sprint 7)

- **[CI]** Router Login modal; save → test → report the truth, including
  "saved but the login failed".
- **[CI]** Simple Mode shows the top 3 apps, Advanced Mode all of them. The
  toggle actually hides the cards (it once did not).
- **[CI]** Paused/0 KB/s apps can never rank above a real download.

---

## 3. The physical constraint — why per-device speed is hard

This is the single most important section for whoever works on device
telemetry next. Every design decision here descends from it.

### 3.1 A Wi-Fi client physically cannot see other devices' traffic

The monitoring PC is a **station** on the network, not an access point. Every
other device's unicast frames are:

1. transmitted over the air **encrypted** with a pairwise key (WPA2/WPA3 CCMP or
   GCMP) that this PC does not and must not possess;
2. addressed to the AP, which **switches** them at layer 2. They are not
   forwarded to this PC's network card at all.

So there are two independent barriers, either one of which is sufficient:

- **Encryption.** Even in monitor/promiscuous mode you get ciphertext plus
  802.11 headers. Frame length leaks *something*, but per-device byte counts
  from that are an inference, not a measurement.
- **Switching.** NICs discard frames not addressed to them (or to broadcast).
  A normal Windows NIC cannot even be put into monitor mode without a special
  driver.

**Consequence:** there is no local-only technique that measures another device's
throughput. This is not a limitation of this codebase; it is why GlassWire's own
support forum states GlassWire monitors only the machine it is installed on, and
why Fing labels per-device usage as an estimate.

### 3.2 What is therefore measurable, and from where

| Source | Gives | Reality |
|---|---|---|
| This PC's adapter octets | This PC's true byte rate | Exact. Already implemented. |
| Router-side per-client counters | Another device's true byte rate | **Only if the firmware exposes it.** |
| Router Wi-Fi association table | Negotiated link rate + RSSI | Real, but **not** throughput. |
| SNMP on a managed switch/AP | True per-port octets | Exact. Homes do not have one. |
| WAN byte counters | Whole-house total | Real, but cannot be split per device. |
| ARP spoofing / MITM | True per-device bytes | Works, but it is an attack. Rejected. |
| Npcap monitor mode | Ciphertext frames | Not per-device bytes. Rejected. |
| Ping latency as a load proxy | Nothing valid | Fabrication. Rejected. |

### 3.3 Two rules that must not be broken

**A Wi-Fi link rate is not a byte rate.** `866.7 Mbps` is the negotiated radio
speed of a phone sitting completely idle. It is displayed as
`📶 867 Mbps link` with a tooltip saying it is not download speed, and
`has_counters` is `False` for the Huawei adapter. Never feed it into a KB/s
field.

**You cannot name the culprit device.** When the air is busy but this PC is
idle, the verdict says *"your Wi-Fi air is busy"* at **medium** confidence and
stops there. It never says *"the TV is doing it"*.

---

## 4. Hardware findings — Huawei EchoLife HS8145C5

Probed on the user's live fibre ONT. **This section is the authoritative spec
for that model.** If you change the Huawei adapter, keep these shapes.

### 4.1 Topology as found

| Element | Value |
|---|---|
| ONT | Huawei EchoLife HS8145C5, LAN `192.168.100.1` |
| ONT MAC | `30:fb:b8:41:e1:9f` (OUI `30:fb:b8` = Huawei) |
| Bridge | Tenda Wireless-N, WAN-side `192.168.100.4`, LAN-side `192.168.100.1`→`192.168.0.1`, MAC `c8:3a:35:30:1c:28` |
| Monitoring PC | HP Elite Dragonfly G3, Wi-Fi 6E AX211, Win11 |

The Tenda is a **routed** bridge: devices behind it are on `192.168.0.0/24` and
are NAT'd. The monitoring PC sits on the Huawei side, `192.168.100.0/24`.

### 4.2 Login — the finding that took longest

```
GET  /asp/GetRandCount.asp                                    -> token
POST /login.cgi
     UserName=<user>&PassWord=<base64(password)>&Language=english
     &x.X_HW_Token=<token>
Headers:
     Cookie: body:Language:english:id=-1; path=/
     Referer: http://192.168.100.1/
```

**The password is plain base64.** It is *not* the sha256 scheme
(`base64(sha256(user + base64(pw) + token))`) that the older HG-series firmware
uses. Sending the hash to this ONT yields "wrong password" with no further
explanation.

`login_huawei()` therefore tries, in order:

1. `login_cgi_base64` — `/login.cgi` + plain base64 ← **the one that works here**
2. `login_cgi_hash` — `/login.cgi` + sha256 scheme
3. `randcount_hash` — `/asp/GetRandCount.asp` + sha256 scheme

The winning variant is named in the returned `variant` field. **A 200 is never
treated as proof of login** — the session is confirmed by reading a protected
page and checking it is not the login page.

### 4.3 Device table (models)

```
GET /html/bbsp/common/GetLanUserDevInfo.asp
```

Returns JavaScript, not JSON:

```js
new USERDevice('Wireless Terminal-realme\x2dGT6','192.168.100.23','1a:2b:3c:4d:5e:6f','1','0')
```

Field order on this firmware: **name(0), ip(1), mac(2), …**. Arguments may be
quoted, and names carry hex escapes: `\x2d` = `-`, `\x2e` = `.`, `\x3a` = `:`.
Undecoded, every device would render as `realme\x2dGT6`.

Real models observed on this network, after decode and prefix stripping:

```
Wireless Terminal-realme-GT6        -> realme-GT6
Wireless Terminal-POCO-C85          -> POCO-C85
MirzaJunaid                         -> MirzaJunaid
Wireless Terminal-TECNO-SPARK-Go-1  -> TECNO-SPARK-Go-1
Wireless Terminal-BH805G            -> BH805G
```

Note the inconsistency: only *some* names carry the firmware prefix. The
stripper removes a leading segment only when it looks like boilerplate
(`terminal`, `user`, `device`, `host`), never unconditionally.

### 4.4 Live Wi-Fi rates (link rate + RSSI)

```
POST /html/amp/wlaninfo/getassociateddeviceinfo.asp   body: x=1
```

```js
new stAssociatedDevice('1','192.168.100.23','1a:2b:3c:4d:5e:6f',866.7,6.0,172800,-52)
```

| Position | Meaning |
|---|---|
| 0 | **row id** (`'1'`, `'2'`…) — NOT a rate |
| 1 | IPv4 |
| 2 | MAC |
| 3 | Rx link rate, Mbps |
| 4 | Tx link rate, Mbps |
| 5 | association uptime, seconds |
| 6 | RSSI, dBm (negative) |

**The row-id trap.** The first field is a sequential index. An earlier
implementation read it as the Rx rate, so every device showed "1 Mbps". Only
numbers *after* the MAC are treated as rates, and a `seen_mac` flag enforces it.
There is a regression test for this (`tests/test_sprint9_huawei.py`).

**Field identification is by shape, not index**, because order varies between
firmware builds: MAC regex, IPv4 regex, negative number in −100…0 is dBm, a
large positive integer is uptime, smaller positives are the rates.

### 4.5 The hard firmware limitation

**This ONT does not report per-device byte counters.** Its `USERDevice` row has
only 6 fields: name, IP, MAC and two flags. There is no traffic column.

Sibling Huawei firmware (HG8145X6, V5R-series) uses an **18-argument**
`USERDevice` whose last two fields are `TrafficSendRate` and `TrafficRecvRate`.
Two independent findings about it:

- An independent iOS client written for that model documents that **every device
  on its captures reported `"0"`**, and the unit is still listed as
  "needs capture / unverified".
- A separate reverse-engineered project for a Huawei EG8145V5 lists
  "Traffic per device: **no**" in its own compatibility table.

So: **do not assume this ONT family can give per-device throughput.** If you
want to try the 18-argument form anyway, implement it as *additional* fields
that stay `None` unless non-zero, and keep `has_counters` false until a real
non-zero counter is observed on real hardware.

### 4.6 What the ONT *can* do

- Real device models — **[HW]** verified
- Live link rate and RSSI — **[HW]** verified
- Association uptime — parsed, **[HW]** the 6th field is believed to be seconds
  (`172800` = 2 days); this is the least certain field and is intentionally not
  displayed
- MAC-filter blocking — code exists and does a read-back confirm, but **it has
  never been observed working on this ONT** (see §5.1)

---

## 5. Not finished, unproven, or placeholder

Read this as the backlog, ordered by how much it affects a user.

### 5.1 Huawei 1-click Block — **unverified, likely non-functional**

`_block_huawei()` POSTs to `/html/bbsp/security/macfilter.asp` with
`x.MacFilter`, `x.MacFilterList`, `x.MacFilterMode`, then reads the blacklist
back. The read-back contract is honest, so a failure here cannot produce a
false "blocked". But:

- The form shape is **inferred from firmware conventions**, not captured from
  this ONT.
- It has **never been run against the user's hardware**.
- Expect `error:"unverified"`. If you take this on: capture the actual request
  the ONT's web UI makes, and compare field-for-field.

This is a real gap against the product promise of "1-click kick". Until it is
proven, the UI's fallback (copy the MAC, open the MAC filter page) is the honest
path.

### 5.2 Tenda unit calibration — **measured in theory, never run on hardware**

`core/rate_calibration.py` measures the unit instead of assuming it. The method:

1. Read the router's reported figure for **this PC**.
2. Read this PC's real adapter octets over the same interval.
3. `bytes moved ÷ seconds ÷ router figure` = bytes per router unit.

Guardrails, all tested:

- needs ≥ 3 usable samples with ≥ 75 % agreement;
- zero, missing, and below-threshold (< 200 KB/s) samples are **dropped**, never
  zero-filled, so a quiet link cannot vote;
- samples that disagree confirm **nothing** — there is no averaged guess;
- `to_bytes_per_second()` is the only conversion point, and returns `None`
  without a confirmed factor.

Until confirmed, the UI shows `↓ ?  ↑ ?` with a **Measure** link, and
`sample_router()` returns `{}` — no number at all.

**Why this matters:** Tenda documents KB/s for its *WAN* counters but says
nothing about the per-client `uploadSpeed`/`downloadSpeed` fields. If those are
KB/s and we printed them as bytes/s, an idle phone would read as 4.6 MB/s.
Assume nothing; measure.

**To finish:** on the Tenda, run the 20-second check while the PC is doing a
sustained download. Record which unit is confirmed. Then set
`ADAPTER_STATUS["tenda"]["per_device_counters_verified"] = True` — and only
then.

### 5.3 The dual-router radar only covers one subnet at a time

`get_dhcp_name_map()` keeps a **single** global cache keyed by one gateway.
`client_for(gateway_ip)` reads `cfg["routers"][gateway_ip]`. There is no
multi-router poll loop, and `credentials` are saved only for the *detected*
gateway (`save_router_credentials` ignores the IP typed into the modal).

**Consequence:** Tenda-speed integration works only when the monitoring PC is on
the Tenda's LAN (`192.168.0.0/24`). When it is on the Huawei side, the Huawei
ONT is `client_for`'s gateway, and the Tenda's counters are never read. Devices
behind the Tenda are then seen only as the Tenda's single WAN IP.

The `192.168.0.1` fallback in `_measure_hops_once()` is a hard-coded probe for
exactly this topology. It is a **special case, not a general bridge model** —
generalise it before claiming "dual-router" support.

### 5.4 `upnp_igd` adapter is a ledger entry only

`ADAPTER_STATUS["upnp_igd"]` documents that UPnP IGD gives whole-WAN counters,
not per-device. **There is no implementation.** `_guess_vendor()` only ever
returns `huawei` or `generic`; a Tenda must be selected in the modal. If you
implement WAN counters, they belong in a "home total" figure — never split
across devices.

### 5.5 Auto-updater is unsafe and must be replaced

`core/updater.py` (`CURRENT_VERSION = "2.0.0"`) copies a new exe over the
running one on restart with **no signature or hash verification**, and looks in
a hard-coded `c:\Users\junai\tinnyapps\dist`. Do not ship this to anyone else.
Either implement signed updates or remove the feature.

### 5.6 `execute_speed_boost` is near-placebo

It flushes DNS and sets `netsh int tcp set global autotuninglevel=normal`
(usually already the default), then reports success. It does not make a
connection faster in any measurable way. The UI presents it as a boost. Either
make it prove an effect or remove the claim.

### 5.7 Repository hygiene

- **No `LICENSE` file.** This blocks any commercial or OEM licensing. Required
  before the repo is shown to a buyer or an ISP.
- **A 22 MB `dist/NetGuardian.exe` is committed** and rebuilt often; `.git` is
  ~65 MB. Move releases to GitHub Releases.
- No CI. The test gate is local-only.
- `docs/sample_isp_report.html` is a hand-written sample, not real output.

### 5.8 Earlier deferred items

- **Sprint 8b** (link-rate collapse handling, retry counters) — not started.
- **Sprint 8c** (actions that prove themselves) — not started.
- Fix 2, unicast identity probes — deferred.
- Android/APK — deferred, out of scope.

---

## 6. Test suite and verification

Two gates. Both must be green before any commit.

### 6.1 `tests/run_all.py` — 8 suites, 457 assertions

```
python3 tests/run_all.py            # all
python3 tests/run_all.py sprint9    # filter by name
```

| Suite | Assertions | Covers |
|---|---|---|
| `test_diagnosis.py` | 10 | Hop logic, verdict plumbing |
| `test_sprint5_reports.py` | 47 | History bucketing, ISP report |
| `test_sprint6_router_names.py` | 61 | DHCP merge, block read-back, unblock |
| `test_sprint7_mode.py` | 42 | Simple Mode, login modal |
| `test_sprint8a_verdict.py` | 61 | 11 verdict branches, no fake numbers |
| `test_sprint9_huawei.py` | 60 | Huawei payloads, row-id trap, ledger |
| `test_sprint10a_tenda_speeds.py` | 67 | Tenda endpoints, calibration, wiring |
| `test_ui.js` | 109 | Real JS functions against a DOM stub |

Notes for whoever edits the tests:

- `test_ui.js` extracts the **real** function bodies from `ui/netguardian.js`
  and runs them in a hand-built DOM stub. Assertions therefore test shipped
  code, not a copy. Do not replace this with a mock of the function.
- There is no browser and no npm in the sandbox. `node --check` plus the stub is
  the whole JS verification story.
- The Sprint 6 `MockRouter` fixture is coupled to the Huawei login path. If you
  change `login_huawei()`, update `MockRouter._request` too.
- History buckets by wall-clock minute; "same minute" tests must align to
  `t - (t % 60)`.

### 6.2 `verify_all.py` — 9 tiers

```
PYTHONPATH=/tmp/stubs python3 verify_all.py
```

Tiers 4 and 5 need real Windows APIs and degrade gracefully elsewhere; the
sandbox run exercises the static tiers fully.

| Tier | Checks |
|---|---|
| 1 | Syntax / `py_compile` of every module |
| 2 | JS↔Python bridge contract (AST) — every `pywebview.api.x()` exists (45 methods) |
| 3 | Every `getElementById` resolves to a real `id` in the HTML (110 ids) |
| 4 | Live telemetry, subnet radar |
| 5 | Sprint 6: DHCP names, block read-back, unblock |
| 6 | Sprint 7: Simple Mode, router login modal |
| 7 | Sprint 8a: verdict branches and evidence |
| 8 | Sprint 9: Huawei parsing and honesty ledger |
| 9 | Sprint 10a: Tenda endpoints, calibration, bridge methods |

Current state at `7aa71f4`: **8/8 suites, 9/9 tiers, 0 missing bridge methods,
0 missing DOM ids.**

---

## 7. Handoff instructions

### 7.1 Get running

```bash
git clone https://github.com/junaidmirza226-web/tinnyapps.git
cd tinnyapps
git checkout arena/bc329e86-tinnyapps

python3 tests/run_all.py
PYTHONPATH=/tmp/stubs python3 verify_all.py
```

The app itself needs Windows + `pywebview`:

```
py -3 app.py
pyinstaller NetGuardian.spec --clean --noconfirm
```

`main` has a **separate, unrelated history**. Do not `git merge` it and do not
push to it. Pull files across with `git checkout origin/main -- <path>` if you
must.

### 7.2 Before you commit

1. `python3 tests/run_all.py` → 8/8.
2. `PYTHONPATH=/tmp/stubs python3 verify_all.py` → 9/9.
3. `git status --short` — **check for runtime SQLite files**
   (`netguardian_history.db*`). They are gitignored, but verify.
4. Commit message via a file, not inline:
   `git commit -F /tmp/msg.txt`. Inline `-m` breaks on quotes and parentheses.
5. Push only to `arena/bc329e86-tinnyapps`.

### 7.3 Known sandbox traps

- **The local checkout can silently reset to an older base between sessions.**
  Always `git fetch origin` and compare with `git log origin/arena/bc329e86-tinnyapps`
  before working. `git reset --hard origin/<branch>` is safe *only* after you
  have committed or saved your work.
- **Do not rely on `/tmp`.** It is wiped between sessions. Committed tests live
  in `tests/`; keep them there.
- **Bash heredocs mangle `\xNN` literals.** Use a written `.py` file with
  `chr(92)`, or `write_file`. This caused a real `SyntaxError` before.
- **Every patch script must assert its anchor exists** (`assert old in s`) before
  replacing. A silent no-op patch is worse than a failure.
- **A 302 to `/login.html` means the session expired**, on Huawei and Tenda
  both. Do not parse it as data.

### 7.4 If you touch device telemetry

- Read §3 first. Do not add a "culprit device" claim; it is not measurable from
  a Wi-Fi client.
- Keep `has_counters` and `has_link_rates` separate and truthful.
- Never let a missing value become `0`. `None` propagates to `—`.
- Never guess a router's unit. Use `core/rate_calibration.py`.

### 7.5 If you touch the Huawei adapter

Keep §4 in front of you. In particular:

- plain-base64 at `/login.cgi`, not the sha256 scheme;
- decode `\xNN` escapes before anything else;
- the first `stAssociatedDevice` field is a **row id**;
- identify fields by shape, never by fixed index.

---

## 8. Honesty ledger

The single source of truth for what each adapter can do is
`ADAPTER_STATUS` in `core/router_client.py`, surfaced in the UI. Current values:

| Adapter | `verified` | `per_device_counters` | `per_device_counters_verified` | `per_device_link_rates` |
|---|---|---|---|---|
| huawei | **true** | false | — | true |
| tenda | false | true | **false** | — |
| upnp_igd | false | false | — | — |

Rules for changing it:

- `verified: true` requires a probe on **real hardware**.
- `per_device_counters: true` means the router *reports* a number.
  `per_device_counters_verified: true` means we have **measured what that number
  means**. Do not set the second without doing the first.
- Huawei must keep `per_device_counters: false` unless someone produces a real
  non-zero byte counter from that hardware. A link rate is not a counter.

---

## 9. Commit history

```
7aa71f4  Sprint 10a: Tenda per-device speeds, MEASURED unit
5727bca  fix(router): Huawei models, link speeds, uptime (user-authored)
6660209  Sprint 9: Huawei HS8145C5 real models + live link rates
dd51f91  Sprint 8a: plain-English verdict with confidence and evidence
d1cb651  Sprint 7: Router Login modal + Simple Mode top-3 apps
d8efe0e  Sprint 6: router DHCP device naming + verified AP kick
ad284cf  docs: sample ISP proof report
3d2856e  Sprint 5: 24h sparkline, bufferbloat grader, ISP proof report
a1a99a5  feat(router+history): DPAPI vault, real kick, 24h SQLite history
3290565  feat(devices): multicast identity discovery + honest bandwidth
06cb7af  fix(hotspot+plan): ARP-backed gateway verification
f841864  fix(hop3): measure real ISP peering, not a Cloudflare detour
9acea06  fix(diagnosis): check all 4 hops
d586374  fix(ui): Advanced Mode toggle actually hides Tier 3 cards
4a4eb15  Deploy In-App Dual-Router Unified Radar (base for this branch)
```

---

## 10. What "done" looks like

Ranked by user value, with the honest blocker on each:

1. **Huawei block proven** — capture the real MAC-filter request on the ONT.
   *Blocker: needs the hardware.*
2. **Tenda unit confirmed** — run the 20-second check once.
   *Blocker: needs the hardware.*
3. **Real dual-router support** — poll both routers, two credential entries, two
   caches. *Blocker: design work, no hardware needed.*
4. **Licence + release hygiene** — `LICENSE`, move the exe to Releases, add CI.
   *Blocker: none.*
5. **Fix or remove the updater.** *Blocker: none.*

Items 3–5 are the only ones that can be finished without physical access to the
user's network. Start there.
