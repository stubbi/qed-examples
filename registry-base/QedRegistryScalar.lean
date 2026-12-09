namespace QedRegistryBase

/-- Addition can be regrouped without changing a sum. -/
theorem plus_assoc (a b c : Nat) : (a + b) + c = a + (b + c) :=
  Nat.add_assoc a b c

/-- An upper bound is preserved by translating both operands. -/
theorem shift_monotone (a b d : Nat) (h : a ≤ b) : a + d ≤ b + d :=
  Nat.add_le_add_right h d

end QedRegistryBase
