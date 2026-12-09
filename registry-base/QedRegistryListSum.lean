import QedRegistryScalar

namespace QedRegistryBase

/-- The total of a finite list of natural numbers. -/
def total (xs : List Nat) : Nat := xs.sum

/-- The total of a concatenation is the sum of the totals. -/
theorem total_append (xs ys : List Nat) : total (xs ++ ys) = total xs + total ys := by
  exact List.sum_append

/-- Reversing a list does not change its total. -/
theorem total_reverse (xs : List Nat) : total xs.reverse = total xs := by
  exact List.sum_reverse xs

end QedRegistryBase
