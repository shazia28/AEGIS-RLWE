/-!
  AEGIS-RLWE: Machine-Checked Core Theorems in Pure Lean 4
  Zero external dependencies (no Mathlib required).
  Paste directly into https://live.lean-lang.org/ to verify with Lean 4's kernel.

  Covers:
    1. Repetition(7,1) Fuzzy Extractor exactness (<= 3 bit flips per 7-bit block)
    2. Dual-slot monotonic counter non-reuse & wear-leveling invariants
    3. Ring-LWE algebraic cancellation & threshold decoding correctness (q = 3329)
    4. G0 -> G4 game-hopping triangle-inequality advantage bound
-/

namespace AegisRLWE

-- ============================================================================
-- 1. Repetition(7,1) Code-Offset Fuzzy Extractor (puf_state.c)
-- ============================================================================

def popcount7 (x : Nat) : Nat :=
  (x % 2) + ((x / 2) % 2) + ((x / 4) % 2) + ((x / 8) % 2) +
  ((x / 16) % 2) + ((x / 32) % 2) + ((x / 64) % 2)

def encode7 (b : Bool) : Nat :=
  if b then 127 else 0

def decode7 (x : Nat) : Bool :=
  popcount7 x >= 4

/-- Exhaustively machine-checked over all 2 * 128 = 256 (bit, 7-bit error) pairs:
    whenever at most 3 bits flip in a 7-bit SRAM block, FE.Rep recovers the exact bit. -/
theorem repetition7_correct :
    ∀ (b : Bool) (err : Fin 128),
      popcount7 err.val ≤ 3 →
      decode7 (encode7 b ^^^ err.val) = b := by
  decide

-- ============================================================================
-- 2. Crash-Safe Dual-Slot Monotonic Counter (puf_state.c: puf_nvs_next_ctr)
-- ============================================================================

structure DualSlot where
  slotA : Nat
  slotB : Nat
deriving Repr, DecidableEq

def nextCtr (s : DualSlot) : Nat :=
  max s.slotA s.slotB + 1

def advanceSlot (s : DualSlot) : DualSlot :=
  let nxt := nextCtr s
  if s.slotA ≤ s.slotB then
    { slotA := nxt, slotB := s.slotB }
  else
    { slotA := s.slotA, slotB := nxt }

/-- Strict monotonicity: every advance produces a counter strictly greater than
    both stored slots, guaranteeing K_tag is never reused across crashes/reboots. -/
theorem dual_slot_strictly_increasing (s : DualSlot) :
    nextCtr s > s.slotA ∧ nextCtr s > s.slotB := by
  unfold nextCtr
  omega

/-- Wear-leveling invariant: if |slotA - slotB| <= 1 before advancing,
    then |slotA' - slotB'| <= 1 after advancing. -/
theorem dual_slot_wear_leveling (s : DualSlot)
    (h : s.slotA ≤ s.slotB + 1 ∧ s.slotB ≤ s.slotA + 1) :
    let s' := advanceSlot s
    s'.slotA ≤ s'.slotB + 1 ∧ s'.slotB ≤ s'.slotA + 1 := by
  unfold advanceSlot nextCtr
  dsimp only
  split <;> dsimp only <;> omega

-- ============================================================================
-- 3. Ring-LWE Algebraic Cancellation & Threshold Decoding (rlwe.c, q = 3329)
-- ============================================================================

def Q : Int := 3329
def HALF_Q : Int := 1665  -- (Q + 1) / 2

/-- Algebraic cancellation: in R_q (modeled coefficient-wise over a commutative ring),
    substituting b = a*s + e_i, u = a*r + e1 + du, v = b*r + e2 + HALF_Q*m + dv
    cancels a*s*r identically in d = v - u*s. -/
theorem rlwe_algebraic_cancellation
    (a s e_i r e1 e2 du dv m : Int) :
    let b := a * s + e_i
    let u := a * r + e1 + du
    let v := b * r + e2 + HALF_Q * m + dv
    v - u * s = HALF_Q * m + (e_i * r - e1 * s + e2 - du * s + dv) := by
  dsimp only
  have h1 : (a * s + e_i) * r = a * s * r + e_i * r := Int.add_mul _ _ _
  have h2 : (a * r + e1 + du) * s = a * r * s + e1 * s + du * s := by
    rw [Int.add_mul, Int.add_mul]
  have h3 : a * s * r = a * r * s := by
    rw [Int.mul_assoc, Int.mul_comm s r, ← Int.mul_assoc]
  rw [h1, h2, h3]
  omega

def decodeBit (d : Int) : Int :=
  let c := d % Q
  if 832 < c ∧ c < 2497 then 1 else 0

/-- Threshold decoding correctness: whenever total noise E satisfies -832 <= E <= 831
    (within the exact integer decoding interval for q/4 = 832.25 and HALF_Q = 1665),
    decodeBit recovers m in {0, 1} with zero error. -/
theorem rlwe_threshold_correct (m E : Int)
    (hm : m = 0 ∨ m = 1) (hE : -832 ≤ E ∧ E ≤ 831) :
    decodeBit (HALF_Q * m + E) = m := by
  unfold decodeBit Q HALF_Q
  cases hm with
  | inl h => subst h; dsimp only; split <;> omega
  | inr h => subst h; dsimp only; split <;> omega

-- ============================================================================
-- 4. G0 -> G4 Game-Hopping Advantage Triangle Inequality (docs/PROOF.md)
-- ============================================================================

/-- If consecutive game hops (G0->G1->G2->G3->G4) are bounded by
    eps_FE, eps_PRF, eps_WC, and eps_RLWE respectively, and G4 has advantage 0,
    then the real game G0 has advantage at most their sum. -/
theorem aegis_game_hopping_bound
    (g0 g1 g2 g3 g4 eps_FE eps_PRF eps_WC eps_RLWE : Int)
    (h01 : Int.natAbs (g0 - g1) ≤ eps_FE.toNat)
    (h12 : Int.natAbs (g1 - g2) ≤ eps_PRF.toNat)
    (h23 : Int.natAbs (g2 - g3) ≤ eps_WC.toNat)
    (h34 : Int.natAbs (g3 - g4) ≤ eps_RLWE.toNat)
    (hg4 : g4 = 0) :
    Int.natAbs g0 ≤ eps_FE.toNat + eps_PRF.toNat + eps_WC.toNat + eps_RLWE.toNat := by
  subst hg4
  omega

end AegisRLWE
