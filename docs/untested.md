# Not tested on hardware

These parts of the Rust port were not run on hardware. They are covered
only by host tests: unit tests, and golden tests with the outputs of the
former C/C++ code where those exist. Each entry names the PR, what is missing and
what a test would need. When an entry has been tested, delete it.

## Boards

- **Boards other than the Q1373, Q1370, NerdAxeGaia, NerdAxeGamma, NerdAxe, NerdQAxe+, NerdQAxe++, NerdQX, NerdOCTAXE-γ and NerdHAXE-γ** (`src/board/mod.rs`).
  All twelve boards build, and the init sequence on the Q1373 and the Gaia
  is the same, line for line, as before. The NerdAxe (DS4432U DAC with
  INA260) and the NerdQAxe++ run the alpha releases. Not run on hardware:
  - NerdOCTAXE+: control pins on GPIOs, chip temperatures from the ASICs
    every 15 s (the same code ran on a NerdQAxe+: hashrate, power and chip
    temperatures as with the C firmware). Practically none exist (it was
    never sold).
  - NerdEKO: only single units exist.
  - NerdOCTAXE-γ with the TMP451 muxes (chip temperatures per ASIC); this
    variant is not in the field.

  Each needs a flash and a comparison with the previous firmware (log of
  the init sequence, `/api/system/info`).

  The NerdQX (board 501, 4× BM1370, TPS53647 with 3 phases) was compared
  with the C firmware v1.0.34 by Claude (2026-12-01): the same init
  sequence, 4/4 chips, ~6.3 TH/s and ~108 W at 777 MHz / 1200 mV, the same
  chip, VR and board temperatures and fan behaviour, no rejects over 4
  minutes; two pause/resume cycles and the frequency ramp (lower and back).

  The NerdOCTAXE-γ (board 501, 8× BM1370, without the TMP451 muxes) was
  tested by Claude (2026-12-02) in both VR variants of the GPIO3
  detection:
  - GPIO3 LOW, TPS53647 with 4 phases: compared with the C firmware
    v1.0.34, the same init sequence (both muxes reported missing, no
    abort), 8/8 chips, 9.70 / 9.80 TH/s and 191 / 192 W at 600 MHz /
    1150 mV (C / Rust), the same temperatures and fans, no rejects;
  - GPIO3 HIGH, TPS53667 with 6 phases (phase shedding off): 8/8 chips,
    9.77 TH/s at 160 W, no rejects (no C comparison: the same ESP32 module
    was moved over);
  - on both: two pause/resume cycles and the frequency ramp (lower and
    back).

  The NerdHAXE-γ (6× BM1370, TPS53647 with 4 phases; a NerdQAxe++ with
  six chips and the same init) was tested by Claude (2026-12-02) over the
  network only, flashed by OTA from the C firmware v1.1.0-alpha2, logs over
  the websocket (so the early init log was not captured): 6/6 chips,
  7.24 / 7.27 TH/s and 128.5 / 126 W at 600 MHz / 1080 mV (C / Rust), the
  same temperatures and fans, no rejects; two pause/resume cycles and the
  frequency ramp (lower and back).

  The NerdQAxe++ rev7 (its own TPS546 path and detection) was tested by a
  user (reported 2026-12-10): installed with the web flasher, first setup
  over the access point as usual, 1 hour stable at 780 MHz / 1230 mV with
  ~6.4 TH/s at 95.4 W (15.1 J/TH); other and overclock settings, pause and
  resume, shutdown and restart worked. Mined against a local node; SV2 not
  tried.

## Network (`src/drivers/w5500.rs`, `src/net/network.rs`, PRs N1/N2)

Tested on the Q1373 with the cable plugged in:
- W5500 setup, link up and DHCP over ETH;
- WiFi start (identical driver init) and the station connecting to the configured AP;
- the AP switched off and WiFi stopped once ETH has its IP;
- the default netif, MAC, RSSI and status texts.

Tested with the user on the Q1373 (2026-11-19):
- ETH cable pulled and plugged back (WiFi fallback and back to ETH);
- the access point portal with an empty NVS (AP up, captive DNS, WiFi saved through the portal, station connected after the reboot).

Tested with the user on the Q1370 (2026-11-27), WiFi router restarted: beacon timeout, reconnect attempts every ~3.4 s (1 s backoff), connected again after ~52 s (and once more after the router dropped it again), both pools reconnected after ~80 s, no restart.

Tested with the user on the NerdAxe (2026-11-24), after a factory update from GitHub with `keep_config=false` (NVS erased, AP up): the portal screen, the captive portal opening on a phone, the WiFi scan in the portal, the WiFi saved through the portal.

The W5500 at 20 MHz SPI (was 2 MHz), 2026-12-13, over LAN against a mainnet
node through the proposal proxy, no `w5500` errors in the log:
- Q1373: LAN up after two reboots; full blocks (1.63 MB) to the node in
  5.2–5.3 s instead of 19–22 s, templates in 19–20 s instead of 32–38 s.
- NerdQAxe++ with the LAN plug-in module: LAN up after the OTA, 4/4 full
  blocks valid (1.65 MB in 5.2 s, 2.16 MB in 6.7 s), templates in 18–20 s,
  the web UI over LAN.

Still to test:
- an ETH init failure (cleanup path). Since the soundness fixes it tears down
  in the IDF order (glue, netif, driver, PHY/MAC) and leaks MAC/PHY instead of
  freeing them when the driver refuses to uninstall. Needs a W5500 that fails
  after the driver install, for example a missing interrupt line.

## Display screens in Rust

The screens of the display (formerly `main/displays/ui.cpp`) are built in Rust (`src/display/ui.rs` on the LVGL layer `src/display/lvgl.rs`); the C++ driver keeps the panel, the LVGL task, the buttons and the screen state machine.

Tested on a Q1373 (screenshots compared with the C++ screens): splash with donation QR, mining, settings, BTC, global stats, the screen cycle with button 1, the network icon switching from WiFi to Ethernet.

Tested later: the power-off screen (Q1373, shutdown over the API), and on the NerdAxe the portal screen and the self test screens.

Still to test:
- the boards with their own theme (every board except Q1370/Q1373, NerdQAxe++ and NerdQX): the backgrounds and the label positions.

## TPS546 faults on NerdAxeGamma/Gaia

A latched TPS546 fault (over-current etc.) sets the board error, keeps the ASIC voltage off and is logged; the home page shows the hardware protection errors. Tested on a NerdAxe Gaia: over-current at 970 mV / 440 MHz (34–35 A, limit 33 A) gave `boardError: 4` and `CURRENT PROTECTION` on the display.

Still to test:
- the home page alert in a browser (standard and Gaia layout);
- a NerdAxe Gamma.

## Found block on the home page

When a block is found, the firmware keeps its height, time, pool and difficulty (`lastBlock` in `GET /api/v2/dashboard`), and the home page shows a golden banner with confetti and a 🎉 in the tab title until it is dismissed (per browser). Tested on the Q1373 with the test stratum server (a replayed block); the user checked the banner, the tab title and the dismiss button in the standard layout.

The user checked the banner in all themes, the Gaia layout included.

A block with its height: tested by Claude on the Q1373 (2026-12-06), solo mining (GBT) against a regtest node: `lastBlock` had the node's block height (179), the time, the pool and the difficulty.

Still to test: a real mainnet block, and the mempool.space link checked in a browser.

## Mining pause and resume

`POST /api/system/pause` and `/resume` (`mining/pause.rs`, the steps in `power/task.rs`). Tested by Claude over the API with serial logs (2026-11-27):
- Q1373 (TPS53667): 20 cycles;
- NerdAxe Gaia (TPS546 + LDO): 10 cycles;
- NerdAxe (DAC): 10 cycles;
- NerdQAxe++ (TPS53647, BM1370): 10 cycles;
- NerdAxe Gamma (TPS546 without LDO): 10 cycles.

In every cycle: paused within 3–8 s (Q1373 and NerdQAxe++ 0.1 W, Gaia and Gamma 5 W, NerdAxe 1.1 W, core voltage 0), all chips found again on resume (~8–13 s), the configured voltage and frequency applied, shares accepted right after, the hashrate as before, no board error, no restart. The user checked the web UI banner and the "MINING PAUSED" box on the display.

Pool connections (2026-11-28, Q1373 in dual pool mode with ckpool SV1 and blitzpool SV2): a pause disconnects both pools (SV2 at once, SV1 within ~20 s), without a failover, a pool error or reconnect attempts while paused; resume reconnects both while the chain is initialized, shares are accepted right after.

Resume after a latched regulator fault, on the NerdAxe Gaia: 970 mV / 440 MHz tripped the TPS546 over-current protection after ~90 s (`boardError` 4, core voltage 0). The settings were set back to 940 mV / 300 MHz without a restart, then pause and resume: the fault and the board error were cleared, the chip was found, mining went on at 940 mV / 300 MHz (~2.0 TH/s, no rejects, no restart).

Still to test:
- the NerdQAxe+ (BM1368 chain);
- pause on a CAN master with active slaves.

## NTP server (#169)

The router's NTP server (DHCP) is opt-in (`ntpDhcp`, off by default), so
the public pool stays the default. Tested on a Q1373 (2026-12-13) with a
FRITZ!Box that announces itself as NTP server via DHCP, the checkbox set in
the web UI each time: off (the default) pool.ntp.org/1.pool.ntp.org, on
192.168.0.1 from DHCP, off again the public pool.
Not tested: a router that announces no NTP server with the checkbox on
(then the public pool), and a DHCP renewal that changes the server while
running.

## No regulator faults while shut down

A shut-down miner no longer checks its regulator, as during a pause, so
pulling the 12 V supply afterwards gives no PSU fault banner. Tested on a
Q1373 (2026-12-13): shut down through the API, two minutes without a board
error, the dashboard showing only "Miner has been shut down.", the restart
mining again. Not tested: the 12 V actually pulled after the shutdown
(the case behind it, seen on a Q1373 with an older firmware); covered by a
unit test only. Needs someone at the miner.

## Frequency ramp in its own task

The ASIC frequency ramp (`mining/asic/ramp.rs`) runs in its own task with only the UART; the chain's init no longer ramps, and the power task only sets the target, so the fan control and the overheat check keep running during a ramp. A lower core voltage waits until the frequency has come down. Tested by Claude on the Q1373 (2026-11-28): boot and two pause/resume cycles (the init holds the locks ~1–3 s instead of ~8–13 s, the fans followed the rising load during the ramp, the slowest API answer during a resume was 3.1 s), lowering 1010 mV / 425 MHz to 1000 mV / 400 MHz (the voltage after the ramp down) and back (the voltage before the ramp up).

Also tested on the NerdQAxe+ (BM1368: the chip temperature reads over the UART ran alongside the ramps without errors) and the NerdAxe (BM1366): boot, two pause/resume cycles each, lowering voltage and frequency (the voltage after the ramp down) and back (the voltage first).

And on the NerdAxe Gaia (BM1373 with TPS546 + LDO): two pause/resume cycles, 940 mV / 300 MHz lowered to 930 mV / 280 MHz (the voltage after the ramp down) and back (the voltage first).

And on the NerdAxe Gamma (BM1370, 2026-12-01): two pause/resume cycles, 1150 mV / 515 MHz lowered to 1140 mV / 490 MHz (the voltage after the ramp down) and back (the voltage first).

Still to test: a CAN slave (its frequency comes from the master).

## A refused ASIC frequency keeps the old one

A frequency the power task cannot set (no PLL settings, as below about
41 MHz, or over the board's maximum) leaves the chips at their
frequency: the log says "pll setting not found for … MHz, staying at …
MHz" once. A lower core voltage written with a refused lower frequency
waits until a frequency that can be set has come down; with a refused
higher one it is set at once, as before. After a mining resume the chain
ramps only to a frequency set after the resume (a refused one leaves it
at its reset frequency, about 56 MHz), and the refused frequency is
tried and logged once again. The ramp's first step from a frequency off
the 6.25 MHz grid no longer goes past the target (43 to 41 MHz sent 37.5
MHz and stopped). Host tests only; needs, on a running device: a PATCH
of the settings with frequency 20 and a lower voltage (the chips keep
their frequency and voltage, one log line), then a valid lower frequency
(the ramp, then the voltage); a frequency over the board's maximum (the
chips keep their frequency; the board's validation error and one log
line); a pause and resume through the API while frequency 20 is set (the
chain stays at its reset frequency, one log line); and a ramp from 43 to
41 MHz (41 MHz reached).

## CAN with a short extranonce2 (PR #115)

With a Stratum V1 pool that gives a 2 or 3 byte extranonce2 (e.g. NiceHash), the slave ID now sits in the top 7 bits of that width, and the master uses ID 0 while slaves are active (`slave_extranonce2()` in `mining/tasks.rs`). For 4 bytes or more the layout is unchanged. Covered by host tests only; needs a CAN master with slaves on such a pool, checking that the slaves' shares are accepted (no duplicates).

## Failover: a pool counts as connected from its first work (#114)

A pool now counts as connected (failover selection, the secondary's timer) from its first `mining.notify` (SV1) or its first job (SV2), not from its first answer. Tested by Claude on the Q1373 (2026-12-01) with a fake SV1 primary that answers subscribe, configure and authorize and then closes, every 10 s: the secondary (blitzpool, SV2) took over after ~40 s and kept mining with no rejects while the primary kept retrying.

An SV2 primary without work, tested by Claude on the Q1373 (2026-12-06) with a fake SV2 pool that opens the channel but sends no job: the secondary (blitzpool) took over after 37 s. The primary coming back with work took over again, and all 123 shares on it were valid.

## EMC2101 internal temperature below 0 °C (PR #118)

The internal temperature is read as two's complement (`drivers/emc2101.rs`), so a NerdAxe started below 0 °C no longer reads ~256 °C and trips the overheat shutdown. Host tests only (golden test: only the samples at 0x80 and above change, to negative values); needs a NerdAxe (or Gamma/Gaia before the chain is initialized) started below 0 °C.

## Solo mining against a Bitcoin Core node (getblocktemplate)

Tested by Claude on the Q1373 (2026-12-02):
- regtest (Bitcoin Core 25.1 and 31.0): blocks with and without
  transactions (coinbase = subsidy plus the exact fees), version rolling,
  BIP 34 heights, a node outage, the empty job on a new block (31.0) and
  the fallback without `getmininginfo` (25.1);
- mainnet (31.0, pruned): templates of 3.8–4.0 MB with 2400–6000
  transactions, 12–14 s each on the device (~9–10 s network with the
  default 5760-byte TCP window, ~2.5 s parsing), free heap at least
  2.6 MB with two templates (now one: no refresh); a 3.3 MB block streamed to `submitblock`
  (sent from the PC without proof of work: the node decoded it and
  answered `high-hash`).

- a maximally full block on regtest (31.0): 7.66 MB template with 1131
  transactions of large witnesses, read in 20 s; the miner found the
  block (3,670,366 bytes, weight 3,990,013, coinbase = subsidy plus the
  exact fees) and the node accepted it; free heap at least 3.07 MB.

Also tested by Claude on the Q1373 (2026-12-06):
- GBT as the fallback pool: with pool 1 unreachable, the miner mined on the node;
- GBT as pool 2 in dual mode next to an SV2 pool: both pools got work;
- a node that answers but has no new block (an idle regtest node, the share
  floor so high that the miner could not find a block itself): after
  exactly 2 h the connection ended, the fallback took over 30 s later, and
  the miner did not go back to the stuck node. When the node had a new
  block, the miner was back on it within 30 s.

Not tested:
- a real mainnet block (the same code path as the full regtest block);
- testnet/signet.
