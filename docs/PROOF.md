# Security Proof Sketch & Game Sequence (`AEGIS-RLWE`)

This document states the game-hopping security reduction for **AEGIS-RLWE** (*Authenticated Ephemeral Gated IoMT Security with Ring-LWE*; $n = 512, q = 3329, \eta = 2, p = 2^{61}-1, \text{MAX\_FAIL\_CAP} = 2^{17}$) and maps each hop directly to the C11 implementation in `rlwe-puf-auth-Daemon/`.

---

## 1. Security Goal & Assumptions

An adversary $\mathcal{A}$ interacts with an enrolled ESP32 sensor and Gateway over an untrusted network across $C$ epochs (`ctr = 1..C`). $\mathcal{A}$ sees all public keys `pk = (seed_a, b)`, all authenticated packets `(ID || ctr || u || v || tag)`, may inject up to $2^{17}$ forged packets per epoch, may read the sensor's non-volatile flash (`helper`, `slot_a`, `slot_b`), and may cut power at arbitrary points. $\mathcal{A}$ does **not** hold the Gateway's copy of `root_s`.

**Assumptions:**
- **A1 (SRAM-PUF Min-Entropy):** Uninitialized power-up SRAM (`256 B`) has sufficient conditional min-entropy so that Repetition(7,1) code-offset extraction (`puf_enroll`/`puf_recover`) yields a 256-bit `root_s` within statistical distance $\varepsilon_{\text{FE}}$ of uniform, even given public `helper`.
- **A2 (Crash-Safe Dual-Slot Monotonicity):** `puf_nvs_next_ctr` commits `max(slot_a, slot_b) + 1` to the older NVS slot *before* transmitting, so no counter `ctr` is ever reused across crashes or reboots.
- **A3 (SHAKE-128 PRF / ROM):** `SHAKE-128` with domain separation (`"SK"`, `"ERR"`, `"TAG_MASK"`) behaves as a PRF keyed by `root_s` (or random oracle).
- **A4 (Decisional Ring-LWE):** Decisional Ring-LWE over $R_q = \mathbb{Z}_{3329}[x]/(x^{512}+1)$ with $\mathrm{CBD}_2$ noise is hard for both classical and quantum adversaries.

---

## 2. Game-Hopping Sequence ($G_0 \to G_4$)

| Game | Change from Previous Game | Distinguishing Bound | Enforced In Code |
| :--- | :--- | :--- | :--- |
| **$G_0$ (Real)** | Actual protocol: SRAM-PUF + `FE.Rep` + dual-slot `ctr` + `SHAKE-128` + Ring-LWE (`du=10, dv=5`) + `wc_verify` outer gate | — | `puf_state.c`, `rlwe.c`, `wc_tag.c`, `rate_limit.c` |
| **$G_1$ (Uniform Root)** | Replace `FE.Rep`-reconstructed `root_s` with a fresh uniform random $r^* \leftarrow \{0,1\}^{256}$ independent of `helper` | $\le \varepsilon_{\text{FE}}$ | `puf_enroll`, `puf_recover` |
| **$G_2$ (Independent Epoch Keys)** | Replace `SHAKE-128("SK" / "ERR" / "TAG_MASK" \|\| ctr \|\| r^*)` with independent uniform $(s_i, e_i, K_{\text{tag},i})$ for each unique `ctr` | $\le \mathrm{Adv}^{\text{PRF}}_{\text{SHAKE-128}}$ | `puf_nvs_next_ctr`, `derive_epoch_keys` |
| **$G_3$ (Perfect Outer Gate)** | Any packet whose `(ID \|\| ctr \|\| u \|\| v)` was not produced by the honest sender is rejected immediately at `wc_verify` without calling `rlwe_dec` | $\le C \cdot 2^{17} \cdot 8\left(\dfrac{L+2}{2^{61}-1}\right)^3$ | `outer_gate_check`, `wc_verify`, `rate_limit_check` |
| **$G_4$ (Uniform Ciphertext)** | Replace `(a, b = a\cdot s_i + e_i)` and `(u = a\cdot r + e_1, v = b\cdot r + e_2 + \text{encode}(m))` with uniform elements in $R_q \times R_q$ | $\le 2C \cdot \mathrm{Adv}^{\text{RLWE}}_{n,q,\eta} + C \cdot \delta$ | `expand_a`, `poly_mul_ntt`, `rlwe_enc`, `rlwe_dec` |

In **$G_4$**, the ciphertext `(u, v)` is uniformly random and completely independent of the challenge message $m_b$, so the adversary's advantage is identically **0**.

---

## 3. Concrete Advantage Bound

Summing all hops from $G_0$ to $G_4$ yields the total IND-CCA-like distinguishing advantage (under the pre-enrolled Gateway threat model without FO):

$$\mathrm{Adv}(\mathcal{A}) \le \varepsilon_{\text{FE}} + \mathrm{Adv}^{\text{PRF}}_{\text{SHAKE-128}} + C \cdot 2^{17} \cdot 8\left(\frac{L + 2}{2^{61} - 1}\right)^3 + C \cdot \delta + 2C \cdot \mathrm{Adv}^{\text{RLWE}}_{n,q,\eta}$$

For our compressed wire packet ($972$ authenticated bytes $\implies L = \lceil 972 / 7 \rceil = 139$ blocks):
- **Single-attempt forgery bound:** $8\left(\dfrac{141}{2^{61}-1}\right)^3 \approx 2^{-158.6}$
- **Per-epoch lifetime forgery bound ($2^{17}$ cap):** $2^{17} \cdot 2^{-158.6} = 2^{-141.6}$
- **Decryption failure term ($\delta$):** Verified empirically at `0 / 1,100` across random keys/messages under `du=10, dv=5`.

---

## 4. Scope Limitation (No FO Transform)

Because `rlwe_dec` does not run a Fujisaki–Okamoto re-encryption check, Hop $G_2 \to G_3$ requires `root_s` (and thus `K_tag`) to remain secret from $\mathcal{A}$. If `root_s` is compromised at the Gateway, $\mathcal{A}$ can forge valid outer tags and submit crafted ciphertexts directly to `rlwe_dec`. Adding an implicit-rejection FO transform (`SHAKE-256`) closes that case at the cost of re-running `rlwe_enc` inside `rlwe_dec` (`3.44 ms` $\to$ `~16.6 ms` on ESP32-D0WD-V3).
