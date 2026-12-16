import Std

/-!
Centrium Frontier. Theorems about the idealized accounting contract.

A graph is a binary relation. A valid observation is a subset of its edges
with an observed path from the root to every tail. The adversary may open
any allowed edge once its source has been reached. This is the upper-risk
model, not a claim that all real commitments can be opened.

There is no bound on the number of vertices here. We characterize upper
bounds without assuming a finite maximum exists. For the finite Rust plan
the maximum exists by enumeration. No statement about Rust, cryptographic
unforgeability or hardware follows from this file alone.
-/

namespace Frontier

abbrev Graph (V : Type) := V → V → Prop
abbrev Region (V : Type) := V → Prop

variable {V : Type} {G F K : Graph V} {r : V} {S : Region V}

def Sub (A B : Region V) : Prop := ∀ v, A v → B v
def Extends (F K : Graph V) : Prop := ∀ x y, F x y → K x y

inductive Walk (E : Graph V) (r : V) : V → Prop
  | start : Walk E r r
  | more {x y : V} : Walk E r x → E x y → Walk E r y

theorem walk_mono (h : Extends F K) {v : V} (p : Walk F r v) : Walk K r v := by
  induction p with
  | start => exact .start
  | more _ edge ih => exact .more ih (h _ _ edge)

def Valid (G : Graph V) (r : V) (F : Graph V) : Prop :=
  Extends F G ∧ ∀ x y, F x y → Walk F r x

def inside (G : Graph V) (S : Region V) : Graph V :=
  fun x y => S x ∧ G x y ∧ S y

def Rooted (G : Graph V) (r : V) (S : Region V) : Prop :=
  S r ∧ ∀ v, S v → Walk (inside G S) r v

def sources (r : V) (F : Graph V) : Region V :=
  fun x => x = r ∨ ∃ y, F x y

def terminal (r : V) (F : Graph V) : Region V :=
  fun y => (∃ x, F x y) ∧ ¬sources r F y

def boundary (G : Graph V) (S : Region V) : Region V :=
  fun y => (∃ x, S x ∧ G x y) ∧ ¬S y

def fixedTerm (G : Graph V) (r : V) (F : Graph V) : Region V :=
  fun x => terminal r F x ∧ ∀ y, ¬G x y

theorem sources_mono (step : Extends F K) : Sub (sources r F) (sources r K) := by
  intro x hx
  rcases hx with e | ⟨y,h⟩
  · exact Or.inl e
  · exact Or.inr ⟨y, step x y h⟩

theorem walk_inside_sources (h : Extends F G) {v : V} (p : Walk F r v)
    (last : sources r F v) : Walk (inside G (sources r F)) r v := by
  induction p with
  | start => exact .start
  | @more x y _ e ih =>
    have src : sources r F x := Or.inr ⟨y,e⟩
    exact .more (ih src) ⟨src, h x y e, last⟩

theorem rooted_sources (h : Valid G r F) : Rooted G r (sources r F) := by
  refine ⟨Or.inl rfl, ?_⟩
  intro v hv
  apply walk_inside_sources h.1 _ hv
  rcases hv with e | ⟨y,edge⟩
  · subst v
    exact .start
  · exact h.2 v y edge

theorem terminal_in_boundary (h : Valid G r F) :
    Sub (terminal r F) (boundary G (sources r F)) := by
  rintro y ⟨⟨x,e⟩,no⟩
  exact ⟨⟨x,Or.inr ⟨y,e⟩,h.1 x y e⟩,no⟩

/-- Attainability witness. Include every edge whose source belongs to S. -/
def fill (G : Graph V) (S : Region V) : Graph V := fun x y => S x ∧ G x y

theorem fill_valid (h : Rooted G r S) : Valid G r (fill G S) := by
  refine ⟨fun _ _ e => e.2, ?_⟩
  intro x y e
  have weaken : Extends (inside G S) (fill G S) :=
    fun _ _ f => ⟨f.1, f.2.1⟩
  exact walk_mono weaken (h.2 x e.1)

theorem fill_extends (h : Valid G r F) (sub : Sub (sources r F) S) :
    Extends F (fill G S) :=
  fun x y e => ⟨sub x (Or.inr ⟨y,e⟩), h.1 x y e⟩

theorem boundary_in_fill (h : Rooted G r S) :
    Sub (boundary G S) (terminal r (fill G S)) := by
  rintro y ⟨⟨x,sx,e⟩,outside⟩
  refine ⟨⟨x,sx,e⟩,?_⟩
  rintro (eq | ⟨z,f⟩)
  · subst y
    exact outside h.1
  · exact outside f.1

variable {W : Region V → Nat} {b c d : Nat}

def MonotoneWeight (W : Region V → Nat) : Prop :=
  ∀ A B, Sub A B → W A ≤ W B

def Covers (G : Graph V) (r : V) (F : Graph V) (W : Region V → Nat) (b : Nat) : Prop :=
  ∀ K, Valid G r K → Extends F K → W (terminal r K) ≤ b

def BoundsCuts (G : Graph V) (r : V) (F : Graph V) (W : Region V → Nat) (b : Nat) : Prop :=
  ∀ S, Rooted G r S → Sub (sources r F) S → W (boundary G S) ≤ b

/-- Main equivalence. Exactly the same budgets suffice on both sides. -/
theorem conditional_exact (valid : Valid G r F) (mono : MonotoneWeight W) :
    Covers G r F W b ↔ BoundsCuts G r F W b := by
  constructor
  · intro cover S rooted sub
    exact Nat.le_trans (mono _ _ (boundary_in_fill rooted))
      (cover _ (fill_valid rooted) (fill_extends valid sub))
  · intro cuts K legal ext
    exact Nat.le_trans (mono _ _ (terminal_in_boundary legal))
      (cuts _ (rooted_sources legal) (sources_mono ext))

def Optimal (G : Graph V) (r : V) (F : Graph V) (W : Region V → Nat) (c : Nat) : Prop :=
  BoundsCuts G r F W c ∧ ∀ b, BoundsCuts G r F W b → c ≤ b

theorem reserve_decreases (ext : Extends F K) (old : Optimal G r F W c)
    (next : Optimal G r K W d) : d ≤ c := by
  apply next.2
  intro S rooted sub
  exact old.1 S rooted (fun v hv => sub v (sources_mono ext v hv))

theorem fixed_mono (legal : Valid G r K) (ext : Extends F K) :
    Sub (fixedTerm G r F) (fixedTerm G r K) := by
  rintro v ⟨⟨⟨x,e⟩,no⟩,sink⟩
  refine ⟨⟨⟨x,ext x v e⟩,?_⟩,sink⟩
  rintro (eq | ⟨y,f⟩)
  · exact no (Or.inl eq)
  · exact sink y (legal.1 v y f)

/-- A terminal can receive an irreversible early payout precisely at a graph sink
in the full-cloning model. Adding one observed outgoing edge proves necessity. -/
theorem exactly_irrevocable (valid : Valid G r F) (v : V) :
    fixedTerm G r F v ↔ ∀ K, Valid G r K → Extends F K → terminal r K v := by
  constructor
  · intro fixed K legal ext
    exact (fixed_mono legal ext v fixed).1
  · intro always
    have t := always F valid (fun _ _ e => e)
    refine ⟨t,?_⟩
    intro w out
    let L : Graph V := fun a b => F a b ∨ (a = v ∧ b = w)
    have ext : Extends F L := fun _ _ e => Or.inl e
    have path : Walk F r v := by
      obtain ⟨x,hx⟩ := t.1
      exact .more (valid.2 x v hx) hx
    have legal : Valid G r L := by
      constructor
      · rintro a b (edge | ⟨ha,hb⟩)
        · exact valid.1 a b edge
        · subst a
          subst b
          exact out
      · rintro a b (edge | ⟨ha,_⟩)
        · exact walk_mono ext (valid.2 a b edge)
        · subst a
          exact walk_mono ext path
    exact (always L legal ext).2 (Or.inr ⟨w,Or.inr ⟨rfl,rfl⟩⟩)

theorem fixed_le_cap (valid : Valid G r F) (mono : MonotoneWeight W)
    (cap : Optimal G r F W c) : W (fixedTerm G r F) ≤ c := by
  have cover := (conditional_exact valid mono).mpr cap.1
  exact Nat.le_trans (mono _ _ (fun _ h => h.1)) (cover F valid (fun _ _ e => e))

/-- The outstanding balance before a transition is the sum of the sponsor
refund, the new final payouts and the outstanding balance afterwards. -/
theorem release_conserves (valid : Valid G r F) (legal : Valid G r K) (ext : Extends F K)
    (mono : MonotoneWeight W) (old : Optimal G r F W c) (next : Optimal G r K W d) :
    c - W (fixedTerm G r F) =
      (c - d) + (W (fixedTerm G r K) - W (fixedTerm G r F)) + (d - W (fixedTerm G r K)) := by
  have h₁ := reserve_decreases ext old next
  have h₂ := mono _ _ (fixed_mono legal ext)
  have h₃ := fixed_le_cap legal mono next
  have h₄ := fixed_le_cap valid mono old
  omega

theorem close_conserves (valid : Valid G r F) (mono : MonotoneWeight W)
    (cap : Optimal G r F W c) :
    c - W (fixedTerm G r F) =
      (W (terminal r F) - W (fixedTerm G r F)) + (c - W (terminal r F)) := by
  have h₁ := mono (fixedTerm G r F) (terminal r F) (fun _ h => h.1)
  have h₂ := (conditional_exact valid mono).mpr cap.1 F valid (fun _ _ e => e)
  omega

/-- Exact residual requirement given already paid sinks. No smaller balance
covers all future gross claims even when the order of arrivals is adversarial. -/
theorem minimal_locked (valid : Valid G r F) (mono : MonotoneWeight W)
    (cap : Optimal G r F W c) :
    c - W (fixedTerm G r F) ≤ b ↔
      ∀ K, Valid G r K → Extends F K → W (terminal r K) - W (fixedTerm G r F) ≤ b := by
  constructor
  · intro bound L legal ext
    have le := (conditional_exact valid mono).mpr cap.1 L legal ext
    omega
  · intro canPay
    have cover : Covers G r F W (b + W (fixedTerm G r F)) := by
      intro L legal ext
      have le := canPay L legal ext
      omega
    have le := cap.2 _ ((conditional_exact valid mono).mp cover)
    omega

/-- Each relay can submit a whole path. A union of valid observations is
valid and is the least upper bound in the evidence-inclusion order. -/
def merge (F K : Graph V) : Graph V := fun x y => F x y ∨ K x y

theorem merge_valid (a : Valid G r F) (b : Valid G r K) :
    Valid G r (merge F K) := by
  constructor
  · rintro x y (e | e)
    · exact a.1 x y e
    · exact b.1 x y e
  · rintro x y (e | e)
    · exact walk_mono (F := F) (fun _ _ f => Or.inl f) (a.2 x y e)
    · exact walk_mono (F := K) (fun _ _ f => Or.inr f) (b.2 x y e)

theorem merge_least (L : Graph V) :
    Extends (merge F K) L ↔ Extends F L ∧ Extends K L := by
  constructor
  · intro ext
    exact ⟨fun x y e => ext x y (Or.inl e), fun x y e => ext x y (Or.inr e)⟩
  · rintro ⟨a,b⟩ x y (e | e)
    · exact a x y e
    · exact b x y e

#print axioms merge_valid
#print axioms merge_least
#print axioms minimal_locked
#print axioms conditional_exact
#print axioms exactly_irrevocable
#print axioms release_conserves
#print axioms close_conserves

end Frontier
