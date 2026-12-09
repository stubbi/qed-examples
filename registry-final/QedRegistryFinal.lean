import QedRegistryClient
import QedRegistryAlt
import QedRegistryBase

/-- Shifting totals preserves the equality obtained by swapping two lists. -/
theorem total_swap_shift (xs ys : List Nat) :
    QedRegistryAlt.shift (QedRegistryBase.total (xs ++ ys)) =
      QedRegistryAlt.shift (QedRegistryBase.total (ys ++ xs)) := by
  exact QedRegistryAlt.shift_congr (total_swap xs ys)
