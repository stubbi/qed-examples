import QedRegistryBase

/-- Reordering the two lists preserves the total of their concatenation. -/
theorem total_swap (xs ys : List Nat) :
    QedRegistryBase.total (xs ++ ys) = QedRegistryBase.total (ys ++ xs) := by
  rw [QedRegistryBase.total_append, QedRegistryBase.total_append]
  exact Nat.add_comm _ _
