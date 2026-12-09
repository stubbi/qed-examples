import QedRegistryBase.Scalar

namespace QedRegistryBase

/-- The total of a finite list of natural numbers. -/
def total : List Nat → Nat
  | [] => 0
  | n :: ns => n + total ns

/-- The total of a concatenation is the sum of the totals. -/
theorem total_append (xs ys : List Nat) : total (xs ++ ys) = total xs + total ys := by
  induction xs with
  | nil => simp [total]
  | cons x xs ih => simp [total, List.cons_append, ih, plus_assoc]

/-- Reversing a list does not change its total. -/
theorem total_reverse (xs : List Nat) : total xs.reverse = total xs := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [List.reverse_cons, total_append, total, ih, Nat.add_comm]

end QedRegistryBase
