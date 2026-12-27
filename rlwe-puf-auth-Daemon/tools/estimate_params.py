#!/usr/bin/env python3
"""Exact Decryption Failure Rate (DFR) and Core-SVP Lattice Security Estimator
for AEGIS-RLWE parameter sets over R_q = Z_3329[x]/(x^n + 1).

- DFR is computed via EXACT discrete probability mass function (PMF) convolution
  using arbitrary-precision mpmath (no Gaussian approximation, no float64 underflow).
- Lattice security is computed via the standard ADPS / Kyber Core-SVP Primal-uSVP
  model (0.292*beta classical, 0.265*beta quantum). For full BKW/dual/hybrid
  checks, verify with Albrecht's SageMath lattice-estimator.
"""
import math
import mpmath as mp

mp.mp.dps = 80  # 80 decimal digits of precision (~265 bits)
Q = 3329


def cbd_pmf(eta):
    """Exact PMF of centered binomial CBD_eta."""
    denom = mp.mpf(2 ** (2 * eta))
    pmf = {}
    for k in range(-eta, eta + 1):
        pmf[k] = mp.mpf(math.comb(2 * eta, eta + k)) / denom
    return pmf


def compress_coeff(x, d):
    mask = (1 << d) - 1
    return (((x << d) + (Q // 2)) // Q) & mask


def decompress_coeff(y, d):
    return ((y * Q) + (1 << (d - 1))) >> d


def rounding_error_pmf(d):
    """Exact PMF of Delta = decompress(compress(x, d), d) - x (centered mod Q)
    for uniform x in Z_Q."""
    pmf = {}
    w = mp.mpf(1) / mp.mpf(Q)
    for x in range(Q):
        y = decompress_coeff(compress_coeff(x, d), d)
        err = (y - x) % Q
        if err > Q // 2:
            err -= Q
        pmf[err] = pmf.get(err, mp.mpf(0)) + w
    return pmf


def prod_pmf(pmf_a, pmf_b):
    """Exact PMF of A * B for independent discrete A, B."""
    out = {}
    for a, pa in pmf_a.items():
        for b, pb in pmf_b.items():
            v = a * b
            out[v] = out.get(v, mp.mpf(0)) + pa * pb
    return out


def convolve(pmf_a, pmf_b, prune=mp.mpf("1e-75")):
    """Exact discrete convolution of two PMFs (with tiny tail pruning below 1e-75)."""
    out = {}
    for a, pa in pmf_a.items():
        for b, pb in pmf_b.items():
            p = pa * pb
            if p >= prune:
                v = a + b
                out[v] = out.get(v, mp.mpf(0)) + p
    return out


def convolve_pow(pmf, k):
    """Exact k-fold self-convolution via binary exponentiation."""
    res = {0: mp.mpf(1)}
    base = dict(pmf)
    while k > 0:
        if k & 1:
            res = convolve(res, base)
        k >>= 1
        if k > 0:
            base = convolve(base, base)
    return res


def exact_dfr(n, eta, du, dv):
    """Compute exact per-bit failure probability and union-bound packet DFR."""
    s_pmf = cbd_pmf(eta)
    er_pmf = prod_pmf(s_pmf, s_pmf)
    du_pmf = rounding_error_pmf(du)
    dv_pmf = rounding_error_pmf(dv)
    dus_pmf = prod_pmf(du_pmf, s_pmf)

    # E_j = sum_{2n} (CBD*CBD) + sum_{n} (Delta_u * CBD) + e2 + Delta_v
    e_pmf = convolve_pow(er_pmf, 2 * n)
    e_pmf = convolve(e_pmf, convolve_pow(dus_pmf, n))
    e_pmf = convolve(e_pmf, s_pmf)
    e_pmf = convolve(e_pmf, dv_pmf)

    # Exact variance & tail probability |E_j| >= Q/4
    thresh = Q / 4.0
    var = mp.mpf(0)
    p_fail_bit = mp.mpf(0)
    for val, prob in e_pmf.items():
        var += prob * (val * val)
        if abs(val) >= thresh:
            p_fail_bit += prob

    p_fail_pkt = min(mp.mpf(1), mp.mpf(n) * p_fail_bit)
    sigma = float(mp.sqrt(var))
    log2_bit = float(mp.log(p_fail_bit, 2)) if p_fail_bit > 0 else float("-inf")
    log2_pkt = float(mp.log(p_fail_pkt, 2)) if p_fail_pkt > 0 else float("-inf")
    return sigma, log2_bit, log2_pkt


def delta_0(beta):
    """Root Hermite factor for BKZ-beta (Chen 2013 / ADPS 2016)."""
    return ((beta / (2.0 * math.pi * math.e)) * ((math.pi * beta) ** (1.0 / beta))) ** (1.0 / (2.0 * (beta - 1.0)))


def primal_usvp_beta(n, q, sigma):
    """Smallest BKZ blocksize beta solving Primal uSVP (ADPS 2016 / Kyber model)."""
    for beta in range(50, 1200):
        d0 = delta_0(beta)
        for m in range(1, n + 1):
            d = n + m + 1
            lhs = sigma * math.sqrt(beta)
            rhs = (d0 ** (2.0 * beta - d - 1.0)) * (q ** (m / d))
            if lhs <= rhs:
                return beta, m
    return None, None


def main():
    configs = [
        ("AEGIS-RLWE current (n=512, eta=2, du=10, dv=5)",   512,  2, 10, 5),
        ("AEGIS-RLWE Level-1 (n=512, eta=3, du=10, dv=5)",   512,  3, 10, 5),
        ("ML-KEM-512 ref     (n=512, eta=3, du=10, dv=4)",   512,  3, 10, 4),
        ("AEGIS-RLWE Level-5 (n=1024, eta=2, du=10, dv=5)", 1024,  2, 10, 5),
    ]

    print("=== Exact DFR & Core-SVP Security Estimates (q = 3329) ===\n")
    print(f"{'Configuration':<48} | {'beta':>4} | {'Core-SVP C/Q':>13} | {'sigma_E':>7} | {'DFR (pkt)':>11}")
    print("-" * 97)
    for label, n, eta, du, dv in configs:
        sigma_noise = math.sqrt(eta / 2.0)
        beta, m_opt = primal_usvp_beta(n, Q, sigma_noise)
        c_bits = 0.292 * beta
        q_bits = 0.265 * beta
        sigma_e, log2_bit, log2_pkt = exact_dfr(n, eta, du, dv)
        print(f"{label:<48} | {beta:>4} | {c_bits:>5.1f} / {q_bits:>5.1f} | {sigma_e:>7.2f} | 2^{log2_pkt:>7.1f}")


if __name__ == "__main__":
    main()
