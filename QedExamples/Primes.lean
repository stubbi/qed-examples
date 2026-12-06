/-!
# Primes, checked by computation

`isPrime n` tests every candidate divisor below `n`. Small cases are proved with `decide`, which the
kernel checks. A larger case uses `native_decide`, which trusts compiled code: QED lists it as
conditional, because it rests on the axiom `Lean.ofReduceBool`.
-/

namespace QedExamples

/-- Whether `n` is prime, by trial division. -/
def isPrime (n : Nat) : Bool :=
  2 ≤ n && (List.range n).all (fun m => m < 2 || n % m != 0)

/-- 97 is prime, checked by the kernel. -/
theorem isPrime_97 : isPrime 97 = true := by decide

/-- 91 = 7 · 13 is not prime. -/
theorem not_isPrime_91 : isPrime 91 = false := by decide

/-- 7919, the thousandth prime, is prime: checked by compiled code. -/
theorem isPrime_7919 : isPrime 7919 = true := by native_decide

end QedExamples
