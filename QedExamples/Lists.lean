/-!
# Lists

Facts about lists that follow from Lean's core library.
-/

namespace QedExamples

/-- Reversing a list twice gives the list back. -/
theorem reverse_twice {α : Type} (l : List α) : l.reverse.reverse = l :=
  List.reverse_reverse l

/-- The length of a concatenation is the sum of the lengths. -/
theorem length_concat {α : Type} (l m : List α) : (l ++ m).length = l.length + m.length :=
  List.length_append

/-- Mapping a function over a list keeps its length. -/
theorem length_map' {α β : Type} (f : α → β) (l : List α) : (l.map f).length = l.length :=
  List.length_map f

end QedExamples
