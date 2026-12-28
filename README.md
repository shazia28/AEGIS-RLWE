# AEGIS-RLWE: Authenticated Ephemeral Gated IoMT Security with Ring-LWE

> [!WARNING]
> **Research software.** A lightweight post-quantum authenticated encryption daemon for resource-constrained Internet of Medical Things (IoMT) devices (**ESP32-D0WD-V3** and Linux host), built from scratch in zero-dependency C11. It has **not yet undergone an independent cryptographic audit**. Do not use it to protect production secrets. Reviews, attacks, and questions are welcome.

Ring-LWE authenticated encryption written from scratch in C11: **Ring-LWE** over $R_q = \mathbb{Z}_{3329}[x]/(x^{512}+1)$ with a built-in 7-layer incomplete NTT, on-the-fly `SHAKE-128` expansion of $a(x)$ from a 32-byte seed, $(d_u=10, d_v=5)$ ciphertext compression (`800 B` public key, `960 B` compressed ciphertext), **SRAM-PUF** state binding (`RTC_NOINIT_ATTR`) with a Repetition(7,1) Fuzzy Extractor and crash-safe dual-slot counter, and a pre-decryption **3-lane Wegman–Carter MAC** over $\mathrm{GF}(2^{61}-1)$ guarded by a gateway per-source token bucket and non-destructive $2^{17}$ failure cap.

> [!IMPORTANT]
> **Scope today: a post-quantum channel for an enrolled IoT sensor talking to its Gateway.** The ESP32 sensor and Gateway perform a one-time trusted provisioning step over a local physical link (e.g., USB/UART at commissioning), where the sensor generates public `helper` data (`256 B`) from its physical SRAM and shares `(device_id, root_s)` once with the Gateway before wiping `root_s` from RAM. Afterwards, the sensor stores **zero secrets in flash** and derives fresh one-time epoch keys `(s_i, e_i, K_tag)` on every wake-up from its physical SRAM + dual-slot monotonic counter. It is designed against **harvest now, decrypt later** quantum adversaries, **physical flash extraction**, **power-loss key reuse**, and **DoS battery-exhaustion floods**. It is **not** a protocol for anonymous strangers without pre-enrollment, and it intentionally omits the Fujisaki–Okamoto (FO) transform to keep ESP32 decryption at **3.44 ms** (rather than ~16.6 ms); CCA rejection relies on `root_s` staying secret at the Gateway and one-time `K_tag` per counter.
>
> **Where it is going.** Next, in this order: persisting the dual-slot counter directly to ESP-IDF `nvs_flash` with CRC checks, replacing `% 3329` with constant-time Montgomery/Barrett reduction in `ntt.c`, upgrading the Repetition(7,1) Fuzzy Extractor to BCH/Reed–Muller codes, and optionally adding an implicit-rejection FO transform (`SHAKE-256`) for reusable public keys.

> [!NOTE]
> **Open research questions.**
> 1. **Security margin (`n = 512` vs. `n = 1024`).** Our `basemul_block` in `ntt.c` already generalizes to degree-8 blocks when `RLWE_N = 1024`. What is the exact ESP32-D0WD-V3 latency and DRAM trade-off between `n = 512` and `n = 1024` under `du = 10, dv = 5`?
> 2. **Fuzzy Extractor entropy vs. helper size.** Repetition(7,1) over `256 B` of SRAM corrects up to 3 bit flips per 7-bit block in 20 lines of constant-time C, but stores `256 B` of helper data. How much helper size and min-entropy margin does a compact BCH or Reed–Muller code recover across temperature/voltage drift on ESP32 silicon?
> 3. **Optional FO transform.** If `root_s` ever leaks at the Gateway, an attacker could forge `K_tag` and submit crafted ciphertexts to `rlwe_dec`. Is implicit-rejection FO worth the ~4.8× ESP32 decryption cost for your deployment, or is hardware-backed Gateway key isolation preferable?

**[Game-Hopping Security Proof (`docs/PROOF.md`)](docs/PROOF.md)** · **[Lean 4 Core Theorems (`lean/AegisRlweProof.lean`)](lean/AegisRlweProof.lean)** · **[Attack Test Suite (`tests/test_attacks.c`)](rlwe-puf-auth-Daemon/tests/test_attacks.c)** · **[10-Trial ESP32 Logs (`benchmarks/esp32_e898543/`)](benchmarks/esp32_e898543/)** · **[DFR & Core-SVP Estimator (`tools/estimate_params.py`)](rlwe-puf-auth-Daemon/tools/estimate_params.py)**

---

## Why "AEGIS-RLWE"

**AEGIS-RLWE** stands for **A**uthenticated **E**phemeral **G**ated **I**oMT **S**ecurity with **R**ing-**LWE**:

- **RLWE** for the lattice layer: Ring-LWE over $R_q = \mathbb{Z}_{3329}[x]/(x^{512}+1)$ with an $O(n \log n)$ built-in 7-layer incomplete NTT, on-the-fly `SHAKE-128` expansion of $a(x)$ from a `32 B` seed, and $(d_u=10, d_v=5)$ ciphertext compression (`800 B` public key, `960 B` compressed ciphertext).
- **PUF** for zero-secret flash state binding: binds epoch key derivation to physical **ESP32 `RTC_NOINIT_ATTR` SRAM** via a Repetition(7,1) code-offset Fuzzy Extractor (`256 B` public helper only in flash) and a wear-leveled dual-slot counter (`max(slot_a, slot_b) + 1`) committed *before* transmission.
- **Auth** for the pre-decryption outer gate: every incoming packet must pass the gateway per-source token bucket, the $2^{17}$ failure cap, and constant-time 3-lane Wegman–Carter verification over $\mathrm{GF}(2^{61}-1)$ **before** any NTT/RLWE decryption runs.

## Architecture at a Glance

```mermaid
flowchart LR
    S0["ESP32 SRAM (256 B)"] -->|"FE.Gen (once)"| NVS["ESP32 Flash: helper (256 B) + ctr=(0,0)"]
    S1["Noisy SRAM + helper"] -->|"FE.Rep (wake-up)"| CTR["Dual-Slot ctr = max(A,B)+1"]
    CTR -->|"SHAKE-128"| KDF["s_i, e_i, K_tag (wipe root_s)"]
    KDF -->|"NTT Enc + du=10,dv=5 + WC Tag"| WIRE["Wire Packet: ID || ver || dir || epoch || ctr || u || v || tag (1,000 B)"]
    WIRE --> TB["GW Per-Source Token Bucket"]
    TB -->|"Throttled (0 MAC, 0 NTT)"| D1["Drop"]
    TB -->|"Allowed"| WC["wc_verify + 2^17 Cap"]
    WC -->|"Forged (fail_count++, keep key)"| D2["Drop (0 NTT)"]
    WC -->|"Valid"| DEC["RLWE NTT Dec + Wipe"]
```

## Protocol Sequence

![AEGIS-RLWE protocol sequence diagram covering provisioning, authenticated telemetry, and DoS flood survival.](docs/sequence-diagram.png)

## Two Parts, One Repository

| | **Host C11 Library & 3-Terminal UDP Daemon** | **ESP32-D0WD-V3 Silicon Benchmark** |
| :--- | :--- | :--- |
| **What it is** | Portable zero-dependency C11 implementation + live Gateway / Sensor / Attacker UDP testbed | Real microcontroller firmware running on ESP32-D0WD-V3 (240 MHz) with physical `RTC_NOINIT_ATTR` SRAM |
| **Where** | [`rlwe-puf-auth-Daemon/`](rlwe-puf-auth-Daemon/) | [`rlwe-puf-auth-Daemon/esp32_bench/`](rlwe-puf-auth-Daemon/esp32_bench/) |
| **Footprint** | Standard C11 (`-Wall -Wextra -Werror`) | `301,325 B` flash (22%), `23,480 B` static RAM (7%), `300,588 B` free heap |
| **Run it** | `make all && make run` or `./gateway` / `./sensor` / `./attacker` | Flash `esp32_bench.ino` (`esp32:esp32:esp32`, `115200` baud) |

---

## Communication & Storage Footprint ($n = 512, q = 3329$)

| Component | Size | Notes |
| :--- | :--- | :--- |
| Public polynomial seed (`seed_a`) | **`32 B`** | Expanded locally into $a(x) \in R_q$ via `SHAKE-128` |
| Public key (`pk = seed_a \|\| b`) | **`800 B`** | `32 B` seed + `768 B` 12-bit packed $b(x)$ |
| Ciphertext (unrounded, 12-bit) | **`1,536 B`** | `768 B` $u$ + `768 B` $v$ |
| Ciphertext (rounded, `du=10, dv=5`) | **`960 B`** | `640 B` $u$ + `320 B` $v$ |
| Outer MAC tag | **`24 B`** | 3-lane Wegman–Carter over $\mathrm{GF}(2^{61}-1)$ |
| Per-message wire packet | **`1,000 B`** | `(ID \|\| ver \|\| dir \|\| epoch \|\| ctr \|\| u \|\| v \|\| tag)` — fits in **1 MTU packet** |
| Full round-trip (`pk` + auth `ct`) | **`1,800 B`** | `800 B` + `1,000 B` |
| Sensor flash storage | **`264 B` public / `0 B` secret** | `256 B` PUF helper + `8 B` dual-slot counter |

---

## Flood Defense & Latency Benchmark (ESP32-D0WD-V3 @ 240 MHz)

![ESP32-D0WD-V3 1,000-packet flood CPU cost and per-operation latency.](docs/flood-benchmark.png)

Measured on real **ESP32-D0WD-V3 (240 MHz)** silicon (`esp_cpu_get_cycle_count()`) and Ubuntu x86_64 (`rdtsc`):

| Defense Mode | ESP32 Cycles (cyc/pkt) | ESP32 Time | ESP32 Savings | Host Time | Host Savings |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **(A) Ungated RLWE Dec** | `825,534,809` (`825,534`) | `3,439.73 ms` | Baseline (`1.0×`) | `31.473 ms` | Baseline (`1.0×`) |
| **(B) `wc_verify` Gate Only** | `123,357,862` (`123,357`) | `513.99 ms` | **6.7× faster (85.1% saved)** | `2.954 ms` | **10.7× faster (90.6% saved)** |
| **(C) GW Bucket + `wc_verify`** | `1,129,917` (`1,129`) | **`4.71 ms`** | **730.6× faster (99.86% saved)** | **`0.024 ms`** | **1,322.9× faster (99.92% saved)** |

During the 1,000-packet flood, **0 NTT/RLWE operations** were executed, all 1,000 forged packets were rejected, and a genuine packet arriving immediately afterwards decrypted cleanly (non-destructive key survival).

---

## How to Use It

### 1. Build & Run the Attack Suite + Host Benchmark
```bash
cd rlwe-puf-auth-Daemon
make clean && make all
make test   # 20 attack, forgery, crash, PUF-cloning & memory-wipe checks
make run    # 1,000-packet correctness/crash & flooding benchmark
```

### 2. Run the Live 3-Terminal UDP Demo (Gateway + Sensor + Flood Attacker)
Open three terminals inside `rlwe-puf-auth-Daemon/`:
```bash
# Terminal 1 — Gateway (listens on 127.0.0.1:9000, enforces token bucket + wc_verify before NTT Dec)
./gateway

# Terminal 2 — Legitimate Sensor (enrolls PUF, wipes root_s, sends 10 authenticated RLWE packets)
./sensor 10 1000

# Terminal 3 — Flood Attacker (blasts 1,000 forged RLWE packets mid-stream)
./attacker 1000
```

### 3. Flash & Benchmark on ESP32-D0WD-V3
Compile and upload [`rlwe-puf-auth-Daemon/esp32_bench/esp32_bench.ino`](rlwe-puf-auth-Daemon/esp32_bench/esp32_bench.ino) with Arduino IDE or `arduino-cli` (`fqbn: esp32:esp32:esp32`, serial monitor at `115200` baud):
```bash
arduino-cli compile --fqbn esp32:esp32:esp32 rlwe-puf-auth-Daemon/esp32_bench
arduino-cli upload -p /dev/ttyUSB0 --fqbn esp32:esp32:esp32 rlwe-puf-auth-Daemon/esp32_bench
```

---

## What We Tested

| Check | Result | How to repeat it |
| :--- | :--- | :--- |
| **Attack, forgery, PUF-cloning, replay & zeroization suite** | **22 of 22 checks pass** (all 640 `u` bit flips, 320 `v` bit flips, 64 `ID` + 32 `ver/dir/epoch` + 32 `ctr` + 192 `tag` bit flips, 10,000 random tags, truncation/extension, cross-epoch `K_tag`, replay, crash non-reuse, cloned flash, tampered helper, `seed_a` tamper, flood survival, fail-only token bucket, $2^{17}$ lockout, RAM wipe) | `make -C rlwe-puf-auth-Daemon test` |
| **Machine-checked core invariants (Lean 4.37.1)** | **6 of 6 theorems pass** with `0` errors, `0` warnings, `0` `sorry` (standard axioms `[propext, Classical.choice, Quot.sound]` only): `repetition7_correct`, `dual_slot_strictly_increasing`, `dual_slot_wear_leveling`, `rlwe_algebraic_cancellation`, `rlwe_threshold_correct` (`-832 ≤ E ≤ 831`), `aegis_game_hopping_bound` | `lean lean/AegisRlweProof.lean` (or [live.lean-lang.org](https://live.lean-lang.org/)) |
| **Game-hopping security reduction ($G_0 \to G_4$)** | Full written reduction from Real Game ($G_0$) through PUF/FE ($G_1$), SHAKE-128 KDF ($G_2$), 3-lane Wegman–Carter outer gate ($G_3$, $\le 2^{-141.5}$ per epoch), to decisional Ring-LWE ($G_4$) | [`docs/PROOF.md`](docs/PROOF.md) |
| **1,000-packet correctness & crash non-reuse (Host)** | `1,000 / 1,000` PASS across `9` simulated crashes (5% SRAM noise); `0` repeated `K_tag`s; `0.206 ms/pkt` | `make -C rlwe-puf-auth-Daemon run` |
| **1,000-packet correctness & crash non-reuse (ESP32-D0WD-V3)** | `1,000 / 1,000` PASS using real `RTC_NOINIT_ATTR` SRAM (`54 55 23 AF ...`), `9` crashes, `0` repeated `K_tag`s; KeyGen `5.91 ms`, Enc `13.15 ms`, Dec `3.44 ms` | Flash `esp32_bench/esp32_bench.ino` |
| **1,000-packet forged flood (ESP32-D0WD-V3 @ 240 MHz, 10 trials)** | `1,000 / 1,000` rejected across 10 hardware-reset trials on `e898543`; `wc_verify` saves **`85.05% ± 0.01%`** (`85.0476%`, `sd = 0.01189 pp`, `6.7×`), GW bucket + `wc_verify` saves **`99.86% ± 0.0001%`** (`99.8630%`, `sd = 0.000096 pp`, `730.2×`, `0` NTT ops); genuine packet survives | [`benchmarks/esp32_e898543/`](benchmarks/esp32_e898543/) |
| **Exact discrete DFR & Core-SVP security estimator** | `n=512, eta=2`: `111.5 / 101.2` bits, DFR `< 2^-240`; `n=512, eta=3` (Level 1): `118.6 / 107.6` bits, DFR `2^-139.9`; `n=1024, eta=2` (Level 5): `255.2 / 231.6` bits, DFR `2^-143.3` | `python3 rlwe-puf-auth-Daemon/tools/estimate_params.py` |
| **Lifetime failure cap (`2^17 = 131,072`)** | Lockout (`RL_LOCKED_OUT`) and `needs_reenroll = 1` triggered accurately | `make -C rlwe-puf-auth-Daemon run` |
| **Live 3-terminal UDP isolation (Gateway + Sensor + Attacker)** | `5 / 5` sensor packets decrypted cleanly while `1,000` forged packets were absorbed (`8` rejected by `wc_verify`, `983` throttled at GW bucket, `0` NTT ops) | Run `./gateway`, `./sensor`, `./attacker` |


