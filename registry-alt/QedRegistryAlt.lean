namespace QedRegistryAlt

def shift (n : Nat) : Nat := n + 1

/-- Equal natural numbers remain equal after shifting. -/
theorem shift_congr {a b : Nat} (h : a = b) : shift a = shift b :=
  congrArg shift h

end QedRegistryAlt
