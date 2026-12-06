/-!
# Open statements

Famous problems, stated in Lean with their proofs left as `sorry`. QED lists a theorem whose own
proof is `sorry` as an open statement: Lean accepts the statement, and nothing proves it. A theorem
that uses one of them, such as `goldbach_ten`, rests on someone else's `sorry` and is not listed.
-/

namespace QedExamples

/-- `n` is prime: at least 2, and divisible only by 1 and itself. -/
def Prime (n : Nat) : Prop := 2 ≤ n ∧ ∀ m, m ∣ n → m = 1 ∨ m = n

/-- Goldbach's conjecture: every even number from 4 on is a sum of two primes. -/
theorem goldbach (n : Nat) (h4 : 4 ≤ n) (heven : n % 2 = 0) :
    ∃ p q, Prime p ∧ Prime q ∧ p + q = n := by
  sorry

/-- One step of the Collatz map. -/
def collatz (n : Nat) : Nat := if n % 2 = 0 then n / 2 else 3 * n + 1

/-- The Collatz conjecture: every positive number reaches 1. -/
theorem collatz_reaches_one (n : Nat) (h : 0 < n) : ∃ k, Nat.repeat collatz k n = 1 := by
  sorry

/-- The twin prime conjecture: there are infinitely many primes `p` with `p + 2` prime. -/
theorem twin_primes (N : Nat) : ∃ p, N < p ∧ Prime p ∧ Prime (p + 2) := by
  sorry

/-- 10 is a sum of two primes, from Goldbach's conjecture. Not listed: it rests on `goldbach`. -/
theorem goldbach_ten : ∃ p q, Prime p ∧ Prime q ∧ p + q = 10 :=
  goldbach 10 (by decide) (by decide)

end QedExamples
