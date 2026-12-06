/-!
# Arithmetic

Small facts about natural numbers, proved with Lean's core library only.
-/

namespace QedExamples

/-- The `n`-th triangular number: `0 + 1 + ⋯ + n`. -/
def triangle : Nat → Nat
  | 0 => 0
  | n + 1 => triangle n + (n + 1)

/-- Gauss's formula: twice the `n`-th triangular number is `n * (n + 1)`. -/
theorem two_mul_triangle (n : Nat) : 2 * triangle n = n * (n + 1) := by
  induction n with
  | zero => rfl
  | succ k ih =>
    rw [triangle, Nat.mul_add, ih]
    simp only [Nat.mul_add, Nat.add_mul, Nat.mul_one, Nat.one_mul]
    omega

/-- The sum of the first `n` odd numbers is `n²`. -/
def oddSum : Nat → Nat
  | 0 => 0
  | n + 1 => oddSum n + (2 * n + 1)

/-- The first `n` odd numbers add up to `n * n`. -/
theorem oddSum_eq (n : Nat) : oddSum n = n * n := by
  induction n with
  | zero => rfl
  | succ k ih =>
    rw [oddSum, ih]
    simp only [Nat.mul_add, Nat.add_mul, Nat.mul_one, Nat.one_mul]
    omega

/-- Every natural number is even or odd. -/
theorem even_or_odd (n : Nat) : n % 2 = 0 ∨ n % 2 = 1 := by
  omega

end QedExamples
