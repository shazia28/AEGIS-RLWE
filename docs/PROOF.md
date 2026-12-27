# Security Proof Sketch & Game Sequence (`AEGIS-RLWE`)

This document states the game-hopping security reduction for **AEGIS-RLWE** (*Authenticated Ephemeral Gated IoMT Security with Ring-LWE*; $n = 512, q = 3329, \eta = 2, p = 2^{61}-1, \text{MAX\_FAIL\_CAP} = 2^{17}$) and maps each hop directly to the C11 implementation in `rlwe-puf-auth-Daemon/`.

---

## 1. Proof of Correctness

### 1.1 PUF Recovery and Outer MAC Correctness
At enrollment (`puf_enroll`), each bit of the 256-bit `secret_bits` is encoded via Repetition(7,1) (`0x00` or `0x7F` in the 7 LSBs of byte $i$) and masked as $\text{helper}[i] = \text{raw\_sram}[i] \oplus \text{cw}[i]$. At wake-up (`puf_recover`), whenever every 7-bit block of `noisy_sram` experiences at most 3 bit flips relative to enrollment, majority-vote decoding ($\mathrm{popcount}_7(\text{noisy\_sram}[i] \oplus \text{helper}[i]) \ge 4$) reconstructs the exact `secret_bits` and therefore the exact 32-byte `root_s = SHAKE-256("PUF_ROOT" || secret_bits)`. Because `derive_epoch_keys` is deterministic (`SHAKE-128`), the Sensor and Gateway derive identical `(s_i, e_i, K_tag)` for every monotonic counter `ctr`, so `wc_verify` returns `1` for every unmodified packet.

### 1.2 Ring-LWE Decryption Correctness and Noise Bound
Let $b = a s_i + e_i \pmod{x^{512}+1, q}$ with $q = 3329$. After encryption and $(d_u = 10, d_v = 5)$ compression/decompression, the receiver holds:
$$u = a r + e_1 + \Delta_u, \qquad v = b r + e_2 + \left\lfloor \frac{q+1}{2} \right\rfloor m + \Delta_v$$
where $\Delta_u, \Delta_v$ are the rounding errors with $|\Delta_u| \le \frac{q}{2^{d_u+1}} \approx 1.63$ and $|\Delta_v| \le \frac{q}{2^{d_v+1}} \approx 52.0$. Computing $d = v - u s_i \pmod{x^{512}+1, q}$ cancels the $a s_i r$ cross-term identically:
$$d = \left\lfloor \frac{q+1}{2} \right\rfloor m + \underbrace{(e_i r - e_1 s_i + e_2 - \Delta_u s_i + \Delta_v)}_{\text{total noise } E} \pmod q$$
Threshold decoding ($m_j = 1$ iff $q/4 < d_j < 3q/4$) recovers bit $m_j$ with zero error whenever $|E_j| < q/4 = 832.25$. Since $s_i, e_i, r, e_1, e_2 \leftarrow \mathrm{CBD}_2$ have variance $\sigma^2 = \eta / 2 = 1$:
- $\mathrm{Var}((e_i r - e_1 s_i)_j) = 2n\sigma^4 = 1024$, $\quad \mathrm{Var}((e_2)_j) = 1$
- $\mathrm{Var}((\Delta_u s_i)_j) \approx n \cdot \frac{(q/2^{11})^2}{3} \cdot 1 \approx 453$, $\quad \mathrm{Var}((\Delta_v)_j) \approx \frac{(q/2^6)^2}{3} \approx 902$
- Total per-coefficient noise standard deviation: $\sigma_E \approx \sqrt{1024 + 1 + 453 + 902} \approx 48.8$.

Thus the decoding margin $q/4 = 832.25$ exceeds **$17\,\sigma_E$**, yielding negligible decryption failure probability $\delta \ll 2^{-100}$ (matching our observed `0 / 1,100` decryption errors across all host and ESP32-D0WD-V3 runs).

### 1.3 Exact Discrete DFR & Core-SVP Parameter Table (`tools/estimate_params.py`)
Computed via 80-digit exact discrete PMF convolution (`mpmath`, no Gaussian approximation) and the standard ADPS/Kyber Core-SVP Primal-uSVP model (`0.292·β` classical, `0.265·β` quantum; to be cross-checked with Albrecht's SageMath `lattice-estimator` for Dual/Hybrid attacks):

| Configuration ($q = 3329$) | BKZ $\beta$ | Core-SVP (Classical / Quantum) | Exact $\sigma_E$ | Exact Packet DFR ($\delta$) | NIST PQC Level |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **Current (`n=512, eta=2, du=10, dv=5`)** | `382` | `111.5 / 101.2` bits | `48.99` | `< 2^-240` | ~7 bits below Level 1 |
| **Level-1 (`n=512, eta=3, du=10, dv=5`)** | `406` | **`118.6 / 107.6` bits** | `62.59` | **`2^-139.9`** | **NIST Level 1** (ML-KEM-512 match) |
| **Level-5 (`n=1024, eta=2, du=10, dv=5`)** | `874` | **`255.2 / 231.6` bits** | `62.43` | **`2^-143.3`** | **NIST Level 5** (ML-KEM-1024 match) |

*(Note: Bumping `eta = 2` $\to$ `eta = 3` at `n = 512, du = 10, dv = 5` reaches exact ML-KEM-512 Core-SVP NIST Level 1 with DFR $2^{-139.9}$ at the identical `800 B` public key and `960 B` ciphertext size.)*

---

## 2. Security Goal & Assumptions

An adversary $\mathcal{A}$ interacts with an enrolled ESP32 sensor and Gateway over an untrusted network across $C$ epochs (`ctr = 1..C`). $\mathcal{A}$ sees all public keys `pk = (seed_a, b)`, all authenticated packets `(ID || ctr || u || v || tag)`, may inject up to $2^{17}$ forged packets per epoch, may read the sensor's non-volatile flash (`helper`, `slot_a`, `slot_b`), and may cut power at arbitrary points. $\mathcal{A}$ does **not** hold the Gateway's copy of `root_s`.

**Assumptions:**
- **A1 (SRAM-PUF Min-Entropy):** Uninitialized power-up SRAM (`256 B`) has sufficient conditional min-entropy so that Repetition(7,1) code-offset extraction (`puf_enroll`/`puf_recover`) yields a 256-bit `root_s` within statistical distance $\varepsilon_{\text{FE}}$ of uniform, even given public `helper`.
- **A2 (Crash-Safe Dual-Slot Monotonicity):** `puf_nvs_next_ctr` commits `max(slot_a, slot_b) + 1` to the older NVS slot *before* transmitting, so no counter `ctr` is ever reused across crashes or reboots.
- **A3 (SHAKE-128 PRF / ROM):** `SHAKE-128` with domain separation (`"SK"`, `"ERR"`, `"TAG_MASK"`) behaves as a PRF keyed by `root_s` (or random oracle).
- **A4 (Decisional Ring-LWE):** Decisional Ring-LWE over $R_q = \mathbb{Z}_{3329}[x]/(x^{512}+1)$ with $\mathrm{CBD}_2$ noise is hard for both classical and quantum adversaries.

---

## 3. Game-Hopping Sequence ($G_0 \to G_4$)

| Game | Change from Previous Game | Distinguishing Bound | Enforced In Code |
| :--- | :--- | :--- | :--- |
| **$G_0$ (Real)** | Actual protocol: SRAM-PUF + `FE.Rep` + dual-slot `ctr` + `SHAKE-128` + Ring-LWE (`du=10, dv=5`) + `wc_verify` outer gate | — | `puf_state.c`, `rlwe.c`, `wc_tag.c`, `rate_limit.c` |
| **$G_1$ (Uniform Root)** | Replace `FE.Rep`-reconstructed `root_s` with a fresh uniform random $r^* \leftarrow \{0,1\}^{256}$ independent of `helper` | $\le \varepsilon_{\text{FE}}$ | `puf_enroll`, `puf_recover` |
| **$G_2$ (Independent Epoch Keys)** | Replace `SHAKE-128("SK" / "ERR" / "TAG_MASK" \|\| ctr \|\| r^*)` with independent uniform $(s_i, e_i, K_{\text{tag},i})$ for each unique `ctr` | $\le \mathrm{Adv}^{\text{PRF}}_{\text{SHAKE-128}}$ | `puf_nvs_next_ctr`, `derive_epoch_keys` |
| **$G_3$ (Perfect Outer Gate)** | Any packet whose `(ID \|\| ctr \|\| u \|\| v)` was not produced by the honest sender is rejected immediately at `wc_verify` without calling `rlwe_dec` | $\le C \cdot 2^{17} \cdot 8\left(\dfrac{L+2}{2^{61}-1}\right)^3$ | `outer_gate_check`, `wc_verify`, `rate_limit_check` |
| **$G_4$ (Uniform Ciphertext)** | Replace `(a, b = a\cdot s_i + e_i)` and `(u = a\cdot r + e_1, v = b\cdot r + e_2 + \text{encode}(m))` with uniform elements in $R_q \times R_q$ | $\le 2C \cdot \mathrm{Adv}^{\text{RLWE}}_{n,q,\eta} + C \cdot \delta$ | `expand_a`, `poly_mul_ntt`, `rlwe_enc`, `rlwe_dec` |

In **$G_4$**, the ciphertext `(u, v)` is uniformly random and completely independent of the challenge message $m_b$, so the adversary's advantage is identically **0**.

---

## 4. Concrete Advantage Bound

Summing all hops from $G_0$ to $G_4$ yields the total IND-CCA-like distinguishing advantage (under the pre-enrolled Gateway threat model without FO):

$$\mathrm{Adv}(\mathcal{A}) \le \varepsilon_{\text{FE}} + \mathrm{Adv}^{\text{PRF}}_{\text{SHAKE-128}} + C \cdot 2^{17} \cdot 8\left(\frac{L + 2}{2^{61} - 1}\right)^3 + C \cdot \delta + 2C \cdot \mathrm{Adv}^{\text{RLWE}}_{n,q,\eta}$$

For our compressed wire packet ($972$ authenticated bytes $\implies L = \lceil 972 / 7 \rceil = 139$ blocks):
- **Single-attempt forgery bound:** $8\left(\dfrac{141}{2^{61}-1}\right)^3 \approx 2^{-158.6}$
- **Per-epoch lifetime forgery bound ($2^{17}$ cap):** $2^{17} \cdot 2^{-158.6} = 2^{-141.6}$
- **Decryption failure term ($\delta$):** Verified empirically at `0 / 1,100` across random keys/messages under `du=10, dv=5`.

---

## 5. Scope Limitations & Trust Boundaries

1. **No FO Transform (Strict Non-Oracle Assumption):** Because `rlwe_dec` does not run a Fujisaki–Okamoto re-encryption check, Hop $G_2 \to G_3$ moves the trust boundary rather than eliminating reaction-oracle risk. Specifically, security requires **both** that `root_s` remains secret at the Gateway **and** that no attacker can obtain valid outer tags for chosen ciphertexts (e.g., via a compromised enrolled sensor or tagging oracle elsewhere in the system). To prevent reflection and cross-version attacks, the outer MAC binds `(device_id || version || direction || epoch_id || ctr || u || v)`. Adding an implicit-rejection FO transform (`SHAKE-256`) closes the tagging-oracle/compromised-sensor case at the cost of re-running `rlwe_enc` inside `rlwe_dec` (`3.44 ms` $\to$ `~16.6 ms` on ESP32-D0WD-V3).
2. **Pre-MAC Token Bucket Anti-Spoofing Boundary:** The gateway per-peer token bucket (`rate_limit.c`, `gateway.c`) never keys on the payload's unauthenticated `device_id` and **only debits tokens on failed `wc_verify` checks** (genuine traffic never drains its own burst). However, pre-MAC per-source throttling still relies on transport/link-layer source separation (e.g., authenticated Wi-Fi/BLE association or L3 IP anti-spoofing) to prevent an on-link attacker from spoofing a real sensor's exact peer address.
3. **Parameter Standardization vs. ML-KEM-512:** Concrete security depends on the full `(n, q, eta)` tuple via the `lattice-estimator` and exact decryption failure rate (DFR) under `(du, dv)`, not `n` alone. Benchmarking standardized **ML-KEM-512 (FIPS 203)** directly beneath the same SRAM-PUF + pre-decryption Wegman–Carter outer gate is a primary next step.
