# QED examples

A small Lean 4 project (Lean core only, `leanprover/lean4:v4.36.0`) for trying
[QED](https://qedsquare.com), the registry of Lean-verified results. It holds one of each kind of
entry QED shows:

| File | What QED lists |
| --- | --- |
| `QedExamples/Arithmetic.lean`, `Lists.lean` | Verified results, using the standard axioms only |
| `QedExamples/Primes.lean` | `isPrime_97` verified by `decide`; `isPrime_7919` conditional, because `native_decide` adds an axiom |
| `QedExamples/Open.lean` | Open statements: famous conjectures whose own proof is `sorry`. `goldbach_ten` uses one of them and is not listed |

Build it with `lake build`. The statements are what Lean checked; the docstrings are ours.

QED verifies this repository at the commit named in `stubbi/cloud` (`deploy/apps/qed/worker.yaml`). Each run's page on qedsquare.com lists the commands that reproduce it, and which declarations no kernel checks (Lean's unsafe and partial twins of recursive definitions).
