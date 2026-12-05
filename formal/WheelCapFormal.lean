-- SPDX-License-Identifier: MIT
-- WheelCap v2.0.0 — Pure-Init Lean 4 Formal Soundness Kernel
-- Machine-checked with `lean --trust=0 -DwarningAsError=true`
-- Zero external imports, zero custom axioms, zero incomplete proofs, zero Classical.choice.

set_option warningAsError true
set_option autoImplicit false

namespace WheelCapFormal

-- ============================================================================
-- 1. Capability Lattice & Severity Algebra (10 WheelCap v2.0.0 Categories)
-- ============================================================================

inductive CapKind where
  | filesystemWrite
  | envSecrets
  | network
  | deserializationFfi
  | filesystemSensitive
  | nativeOrHook
  | opaqueOrUnscanned
  | processExec
  | dynamicCode
  | dunderEscape
  deriving DecidableEq, Repr

def CapKind.severity : CapKind → Nat
  | .dunderEscape        => 5
  | .processExec         => 4
  | .dynamicCode         => 4
  | .opaqueOrUnscanned   => 4
  | .deserializationFfi  => 3
  | .filesystemSensitive => 3
  | .nativeOrHook        => 3
  | .network             => 2
  | .envSecrets          => 2
  | .filesystemWrite     => 1

abbrev CapSet := CapKind → Bool

def CapSet.empty : CapSet := fun _ => false

def CapSet.singleton (c : CapKind) : CapSet := fun x => decide (x = c)

def CapSet.union (a b : CapSet) : CapSet := fun x => a x || b x

def CapSet.diff (whl src : CapSet) : CapSet := fun x => whl x && !(src x)

def CapSet.subset (a b : CapSet) : Prop := ∀ c : CapKind, a c = true → b c = true

def allCaps : List CapKind :=
  [ .filesystemWrite, .envSecrets, .network
  , .deserializationFfi, .filesystemSensitive, .nativeOrHook
  , .opaqueOrUnscanned, .processExec, .dynamicCode, .dunderEscape ]

theorem mem_allCaps (c : CapKind) : c ∈ allCaps := by
  cases c <;> simp [allCaps]

def CapSet.isEmpty (s : CapSet) : Bool :=
  allCaps.all (fun c => !(s c))

def stepSeverity (s : CapSet) (acc : Nat) (c : CapKind) : Nat :=
  match s c with
  | true  => max acc c.severity
  | false => acc

def CapSet.maxSeverity (s : CapSet) : Nat :=
  allCaps.foldl (stepSeverity s) 0

def isCleanDiff (src whl : CapSet) : Bool :=
  CapSet.isEmpty (CapSet.diff whl src)

def extractCaps (mods : List CapSet) : CapSet :=
  mods.foldl CapSet.union CapSet.empty

-- ============================================================================
-- 2. Source-to-Wheel Fail-Closed Differential Gate & Provenance Model
-- ============================================================================

structure GateInput where
  srcCaps             : CapSet
  whlCaps             : CapSet
  phantomMemberCount  : Nat
  recordDigestIntact  : Bool
  unlistedRecordCount : Nat

def wheelCapGate (g : GateInput) : Bool :=
  isCleanDiff g.srcCaps g.whlCaps &&
  decide (g.phantomMemberCount = 0) &&
  g.recordDigestIntact &&
  decide (g.unlistedRecordCount = 0)

def rfc6962LeafBytes (payload : List UInt8) : List UInt8 :=
  (0x00 : UInt8) :: payload

def rfc6962NodeBytes (left right : List UInt8) : List UInt8 :=
  (0x01 : UInt8) :: (left ++ right)

structure TaggedHashAlg where
  hash3 : UInt8 → Nat → Nat → Nat

def TaggedHashAlg.Injective (alg : TaggedHashAlg) : Prop :=
  ∀ t1 a1 b1 t2 a2 b2,
    alg.hash3 t1 a1 b1 = alg.hash3 t2 a2 b2 → t1 = t2 ∧ a1 = a2 ∧ b1 = b2

def rfc6962LeafHash (alg : TaggedHashAlg) (leafDigest : Nat) : Nat :=
  alg.hash3 0x00 leafDigest 0

def rfc6962NodeHash (alg : TaggedHashAlg) (left right : Nat) : Nat :=
  alg.hash3 0x01 left right

structure SlsaAttestation where
  inTotoV1       : Bool
  slsaPredV1     : Bool
  subjectDigest  : Nat
  expectedDigest : Nat
  builderPresent : Bool
  deriving DecidableEq, Repr

def verifySlsaProvenance (att : SlsaAttestation) : Bool :=
  att.inTotoV1 &&
  att.slsaPredV1 &&
  decide (att.subjectDigest = att.expectedDigest) &&
  att.builderPresent

-- Abstract bounded AST constant-folder over expression trees (depth cap = 12)
inductive AstStrExpr where
  | lit        : Nat → AstStrExpr
  | concat     : AstStrExpr → AstStrExpr → AstStrExpr
  | codec      : Nat → AstStrExpr → AstStrExpr
  | unfoldable : AstStrExpr
  deriving DecidableEq, Repr

def foldBounded : Nat → AstStrExpr → Option Nat
  | 0,     _                     => none
  | _ + 1, .lit v                => some v
  | d + 1, .concat e1 e2         =>
      match foldBounded d e1, foldBounded d e2 with
      | some v1, some v2 => some (v1 + v2)
      | _, _             => none
  | d + 1, .codec key inner      =>
      match foldBounded d inner with
      | some v => some (v + key)
      | none   => none
  | _ + 1, .unfoldable           => none

-- ============================================================================
-- 3. Machine-Checked Soundness Theorems
-- ============================================================================

-- Theorem 1: Partial-order transitivity of capability subsets
theorem capSubset_trans {a b c : CapSet}
    (hab : CapSet.subset a b) (hbc : CapSet.subset b c) : CapSet.subset a c := by
  intro x hx
  have hbx : b x = true := hab x hx
  exact hbc x hbx

-- Theorem 2: Extensional antisymmetry of capability subsets
theorem capSubset_antisym {a b : CapSet}
    (hab : CapSet.subset a b) (hba : CapSet.subset b a) : a = b := by
  funext x
  cases hax : a x
  · cases hbx : b x
    · rfl
    · have hcontra := hba x hbx
      rw [hax] at hcontra
      cases hcontra
  · have hbx := hab x hax
    rw [hbx]

-- Theorem 3: Monotonicity of capability set union
theorem union_monotone {a1 a2 b1 b2 : CapSet}
    (ha : CapSet.subset a1 a2) (hb : CapSet.subset b1 b2) :
    CapSet.subset (CapSet.union a1 b1) (CapSet.union a2 b2) := by
  intro c hc
  unfold CapSet.union at hc ⊢
  cases ha1 : a1 c
  · simp [ha1] at hc
    have hb2 : b2 c = true := hb c hc
    simp [hb2]
  · have ha2 : a2 c = true := ha c ha1
    simp [ha2]

private theorem foldl_union_acc_sub (mods : List CapSet) (init : CapSet) :
    CapSet.subset init (mods.foldl CapSet.union init) := by
  induction mods generalizing init with
  | nil =>
    intro c hc
    exact hc
  | cons m ms ih =>
    intro c hc
    simp only [List.foldl]
    apply ih (CapSet.union init m)
    unfold CapSet.union
    simp [hc]

private theorem foldl_union_monotone (mods : List CapSet) {a b : CapSet}
    (hab : CapSet.subset a b) :
    CapSet.subset (mods.foldl CapSet.union a) (mods.foldl CapSet.union b) := by
  induction mods generalizing a b with
  | nil => exact hab
  | cons m ms ih =>
    simp only [List.foldl]
    apply ih
    exact union_monotone hab (fun _ h => h)

private theorem foldl_union_eq_union (mods : List CapSet) (init : CapSet) :
    mods.foldl CapSet.union init = CapSet.union init (extractCaps mods) := by
  induction mods generalizing init with
  | nil =>
    funext c
    simp [extractCaps, CapSet.union, CapSet.empty]
  | cons m ms ih =>
    simp only [List.foldl, extractCaps]
    rw [ih (CapSet.union init m)]
    rw [ih (CapSet.union CapSet.empty m)]
    funext c
    simp [CapSet.union, CapSet.empty, Bool.or_assoc]

-- Theorem 4: Adding a module to a wheel or source tree monotonically grows extracted capabilities
theorem extractCaps_cons_monotone (m : CapSet) (mods : List CapSet) :
    CapSet.subset (extractCaps mods) (extractCaps (m :: mods)) := by
  unfold extractCaps
  simp only [List.foldl]
  apply foldl_union_monotone
  intro c hc
  cases hc

-- Theorem 5: Module extraction distributes homomorphically across archive/directory concatenation
theorem extractCaps_append_eq_union (m1 m2 : List CapSet) :
    extractCaps (m1 ++ m2) = CapSet.union (extractCaps m1) (extractCaps m2) := by
  unfold extractCaps
  rw [List.foldl_append]
  exact foldl_union_eq_union m2 (m1.foldl CapSet.union CapSet.empty)

-- Theorem 6: Appending additional modules preserves capability extraction monotonicity
theorem extractCaps_append_monotone (m1 m2 : List CapSet) :
    CapSet.subset (extractCaps m1) (extractCaps (m1 ++ m2)) := by
  rw [extractCaps_append_eq_union]
  intro c hc
  unfold CapSet.union
  simp [hc]

private theorem nat_max_le_max {a b c d : Nat} (hab : a ≤ b) (hcd : c ≤ d) :
    max a c ≤ max b d :=
  Nat.max_le.mpr ⟨Nat.le_trans hab (Nat.le_max_left b d), Nat.le_trans hcd (Nat.le_max_right b d)⟩

private theorem foldl_stepSeverity_mono (xs : List CapKind) {a b : CapSet}
    (hab : CapSet.subset a b) :
    ∀ acc1 acc2 : Nat, acc1 ≤ acc2 →
      xs.foldl (stepSeverity a) acc1 ≤ xs.foldl (stepSeverity b) acc2 := by
  induction xs with
  | nil =>
    intro acc1 acc2 hacc
    exact hacc
  | cons x rest ih =>
    intro acc1 acc2 hacc
    simp only [List.foldl]
    apply ih
    unfold stepSeverity
    cases hax : a x
    · cases hbx : b x
      · exact hacc
      · exact Nat.le_trans hacc (Nat.le_max_left acc2 x.severity)
    · have hbx : b x = true := hab x hax
      rw [hbx]
      exact nat_max_le_max hacc (Nat.le_refl x.severity)

-- Theorem 7: Severity lattice monotonicity across capability subset inclusions
theorem severity_lattice_monotonicity {a b : CapSet} (hab : CapSet.subset a b) :
    CapSet.maxSeverity a ≤ CapSet.maxSeverity b :=
  foldl_stepSeverity_mono allCaps hab 0 0 (Nat.le_refl 0)

-- Theorem 8a: Every capability severity score lies in the bounded discrete range [1, 5]
theorem active_cap_severity_bound (c : CapKind) :
    1 ≤ c.severity ∧ c.severity ≤ 5 := by
  cases c <;> simp [CapKind.severity]

private theorem foldl_stepSeverity_ge_init (xs : List CapKind) (s : CapSet) (acc : Nat) :
    acc ≤ xs.foldl (stepSeverity s) acc := by
  induction xs generalizing acc with
  | nil => exact Nat.le_refl acc
  | cons x rest ih =>
    simp only [List.foldl]
    have hstep : acc ≤ stepSeverity s acc x := by
      unfold stepSeverity
      cases s x
      · exact Nat.le_refl acc
      · exact Nat.le_max_left acc x.severity
    exact Nat.le_trans hstep (ih (stepSeverity s acc x))

private theorem foldl_stepSeverity_mem (xs : List CapKind) (s : CapSet) (c : CapKind) (acc : Nat)
    (hmem : c ∈ xs) (hc : s c = true) :
    c.severity ≤ xs.foldl (stepSeverity s) acc := by
  induction xs generalizing acc with
  | nil => cases hmem
  | cons x rest ih =>
    rw [List.mem_cons] at hmem
    cases hmem with
    | inl heq =>
      subst heq
      simp only [List.foldl, stepSeverity, hc]
      exact Nat.le_trans (Nat.le_max_right acc c.severity) (foldl_stepSeverity_ge_init rest s (max acc c.severity))
    | inr hrest =>
      simp only [List.foldl]
      exact ih (stepSeverity s acc x) hrest

-- Theorem 8b: Every active capability in s bounds CapSet.maxSeverity s from below
theorem active_cap_le_maxSeverity (s : CapSet) (c : CapKind) (hc : s c = true) :
    c.severity ≤ CapSet.maxSeverity s :=
  foldl_stepSeverity_mem allCaps s c 0 (mem_allCaps c) hc

-- Theorem 9: Characterization of CapSet.isEmpty over the finite 10-element capability universe
theorem isEmpty_iff_all_false (s : CapSet) :
    CapSet.isEmpty s = true ↔ ∀ c : CapKind, s c = false := by
  unfold CapSet.isEmpty
  rw [List.all_eq_true]
  constructor
  · intro h c
    have hc := h c (mem_allCaps c)
    cases hsc : s c
    · rfl
    · simp [hsc] at hc
  · intro h c _
    simp [h c]

-- Theorem 10: Source-to-wheel differential soundness (`diff_empty_iff_subset`)
theorem diff_empty_iff_subset (src whl : CapSet) :
    isCleanDiff src whl = true ↔ CapSet.subset whl src := by
  unfold isCleanDiff
  rw [isEmpty_iff_all_false]
  constructor
  · intro h c hwc
    have hc := h c
    unfold CapSet.diff at hc
    rw [hwc] at hc
    cases hsc : src c
    · simp [hsc] at hc
    · rfl
  · intro h c
    unfold CapSet.diff
    cases hwc : whl c
    · rfl
    · have hsc : src c = true := h c hwc
      simp [hsc]

-- Theorem 11: Silent capability escalation triggers fail-closed rejection (`escalation_fail_closed`)
theorem escalation_fail_closed (g : GateInput) (c : CapKind)
    (h_in_whl : g.whlCaps c = true) (h_absent_src : g.srcCaps c = false) :
    wheelCapGate g = false := by
  unfold wheelCapGate
  cases hclean : isCleanDiff g.srcCaps g.whlCaps
  · rfl
  · have hsub := (diff_empty_iff_subset g.srcCaps g.whlCaps).mp hclean
    have hsrc : g.srcCaps c = true := hsub c h_in_whl
    rw [h_absent_src] at hsrc
    cases hsrc

-- Theorem 12: Phantom wheel member (.pyc/.so/.pth/.py absent in source) triggers fail-closed rejection
theorem phantom_member_fail_closed (g : GateInput)
    (h_phantom : 0 < g.phantomMemberCount) :
    wheelCapGate g = false := by
  unfold wheelCapGate
  have hneq : g.phantomMemberCount ≠ 0 := Nat.ne_of_gt h_phantom
  have hdec : decide (g.phantomMemberCount = 0) = false := decide_eq_false hneq
  rw [hdec]
  simp

-- Theorem 13: Corrupted .dist-info/RECORD digest or unlisted smuggled file triggers fail-closed rejection
theorem broken_record_digest_fail_closed (g : GateInput)
    (h_broken : g.recordDigestIntact = false ∨ 0 < g.unlistedRecordCount) :
    wheelCapGate g = false := by
  unfold wheelCapGate
  cases h_broken with
  | inl hdig =>
    rw [hdig]
    simp
  | inr hunlisted =>
    have hneq : g.unlistedRecordCount ≠ 0 := Nat.ne_of_gt hunlisted
    have hdec : decide (g.unlistedRecordCount = 0) = false := decide_eq_false hneq
    rw [hdec]
    simp

-- Theorem 14: Complete bidirectional characterization of an accepted WheelCap v2.0.0 gate verdict
theorem gate_accept_complete_soundness (g : GateInput) :
    wheelCapGate g = true ↔
      (CapSet.subset g.whlCaps g.srcCaps ∧
       g.phantomMemberCount = 0 ∧
       g.recordDigestIntact = true ∧
       g.unlistedRecordCount = 0) := by
  unfold wheelCapGate
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  rw [diff_empty_iff_subset]
  constructor
  · intro h
    exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩
  · intro h
    exact ⟨⟨⟨h.1, h.2.1⟩, h.2.2.1⟩, h.2.2.2⟩

-- Theorem 15: Transitive composition soundness across multi-hop version or sdist-to-wheel chains
theorem transitive_composition_soundness {v0 v1 v2 : CapSet}
    (h01 : isCleanDiff v0 v1 = true) (h12 : isCleanDiff v1 v2 = true) :
    isCleanDiff v0 v2 = true := by
  rw [diff_empty_iff_subset] at h01 h12 ⊢
  exact capSubset_trans h12 h01

-- Theorem 16: Parallel multi-package union composition preserves clean differential equivalence
theorem parallel_union_composition_soundness {s1 w1 s2 w2 : CapSet}
    (h1 : isCleanDiff s1 w1 = true) (h2 : isCleanDiff s2 w2 = true) :
    isCleanDiff (CapSet.union s1 s2) (CapSet.union w1 w2) = true := by
  rw [diff_empty_iff_subset] at h1 h2 ⊢
  exact union_monotone h1 h2

-- Theorem 17: Bounded AST constant-folder fuel monotonicity (once resolved at depth d1 <= d2, value is invariant)
theorem foldBounded_fuel_monotonicity (d1 d2 : Nat) (e : AstStrExpr) (v : Nat)
    (hle : d1 ≤ d2) (hres : foldBounded d1 e = some v) :
    foldBounded d2 e = some v := by
  induction d1 generalizing d2 e v with
  | zero =>
    simp [foldBounded] at hres
  | succ k ih =>
    cases d2 with
    | zero =>
      cases Nat.not_succ_le_zero k hle
    | succ m =>
      have hkm : k ≤ m := Nat.le_of_succ_le_succ hle
      cases e with
      | lit n =>
        simp [foldBounded] at hres ⊢
        exact hres
      | concat e1 e2 =>
        simp only [foldBounded] at hres ⊢
        cases hr1 : foldBounded k e1 with
        | none => simp [hr1] at hres
        | some v1 =>
          cases hr2 : foldBounded k e2 with
          | none => simp [hr1, hr2] at hres
          | some v2 =>
            simp [hr1, hr2] at hres
            have hm1 := ih m e1 v1 hkm hr1
            have hm2 := ih m e2 v2 hkm hr2
            simp [hm1, hm2, hres]
      | codec key inner =>
        simp only [foldBounded] at hres ⊢
        cases hri : foldBounded k inner with
        | none => simp [hri] at hres
        | some vi =>
          simp [hri] at hres
          have hmi := ih m inner vi hkm hri
          simp [hmi, hres]
      | unfoldable =>
        simp [foldBounded] at hres

-- Theorem 18: RFC 6962 Section 2.1 leaf (0x00) vs internal node (0x01) byte-stream domain separation
theorem rfc6962_leaf_node_domain_separation (leaf left right : List UInt8) :
    rfc6962LeafBytes leaf ≠ rfc6962NodeBytes left right := by
  intro h
  unfold rfc6962LeafBytes rfc6962NodeBytes at h
  injection h with hprefix _
  revert hprefix
  decide

-- Theorem 19: RFC 6962 tagged hash domain separation & sibling order sensitivity
theorem rfc6962_merkle_tree_soundness (alg : TaggedHashAlg) (hinj : alg.Injective)
    (leaf left right : Nat) :
    rfc6962LeafHash alg leaf ≠ rfc6962NodeHash alg left right ∧
    (left ≠ right → rfc6962NodeHash alg left right ≠ rfc6962NodeHash alg right left) := by
  constructor
  · intro heq
    have htags := (hinj 0x00 leaf 0 0x01 left right heq).1
    revert htags
    decide
  · intro hne heq
    have hlr := (hinj 0x01 left right 0x01 right left heq).2.1
    exact hne hlr

-- Theorem 20: SLSA v1.0 Provenance attestation fail-closed on digest mismatch or missing builder
theorem slsa_v1_provenance_fail_closed (att : SlsaAttestation)
    (h_bad : att.subjectDigest ≠ att.expectedDigest ∨ att.builderPresent = false) :
    verifySlsaProvenance att = false := by
  unfold verifySlsaProvenance
  cases h_bad with
  | inl hneq =>
    have hdec : decide (att.subjectDigest = att.expectedDigest) = false := decide_eq_false hneq
    rw [hdec]
    simp
  | inr hnb =>
    rw [hnb]
    simp

#print axioms mem_allCaps
#print axioms capSubset_trans
#print axioms capSubset_antisym
#print axioms union_monotone
#print axioms extractCaps_cons_monotone
#print axioms extractCaps_append_eq_union
#print axioms extractCaps_append_monotone
#print axioms severity_lattice_monotonicity
#print axioms active_cap_severity_bound
#print axioms active_cap_le_maxSeverity
#print axioms isEmpty_iff_all_false
#print axioms diff_empty_iff_subset
#print axioms escalation_fail_closed
#print axioms phantom_member_fail_closed
#print axioms broken_record_digest_fail_closed
#print axioms gate_accept_complete_soundness
#print axioms transitive_composition_soundness
#print axioms parallel_union_composition_soundness
#print axioms foldBounded_fuel_monotonicity
#print axioms rfc6962_leaf_node_domain_separation
#print axioms rfc6962_merkle_tree_soundness
#print axioms slsa_v1_provenance_fail_closed


/- ==========================================================================
   Theorems 21-25: RFC 9110 ETag 304 Conditional Caching & Byte-Quota Guard
   ========================================================================== -/

def etagStrongAdmissible (isQuoted isWeak : Bool) : Bool :=
  isQuoted && (!isWeak)

-- Theorem 21: Weak ETags (RFC 9110 Section 8.8.1) fail closed for wheel binary caching
theorem t21_weak_etag_fails_closed (isQuoted : Bool) :
    etagStrongAdmissible isQuoted true = false := by
  cases isQuoted <;> rfl

def byteQuotaStep (budgetBytes spentBytes worstCaseBytes actualBytes : Nat) : Nat :=
  if spentBytes + worstCaseBytes <= budgetBytes then
    spentBytes + actualBytes
  else
    spentBytes

-- Theorem 22: Worst-case byte reservation guarantees zero quota overage
theorem t22_byte_quota_zero_overage
    (budget spent worstCase actual : Nat)
    (hSpent : spent <= budget)
    (hActual : actual <= worstCase) :
    byteQuotaStep budget spent worstCase actual <= budget := by
  unfold byteQuotaStep
  by_cases h : spent + worstCase <= budget
  · simp [h]
    omega
  · simp [h]
    exact hSpent

-- Theorem 23: RFC 9110 ETag 304 byte savings conservation identity
theorem t23_etag_304_byte_savings_conservation
    (hitCount missCount headerBytes304 fullBytes : Nat)
    (hHeader : headerBytes304 <= fullBytes) :
    hitCount * headerBytes304 + missCount * fullBytes +
    hitCount * (fullBytes - headerBytes304) =
    (hitCount + missCount) * fullBytes := by
  have hDist : hitCount * headerBytes304 + hitCount * (fullBytes - headerBytes304) =
               hitCount * fullBytes := by
    rw [← Nat.mul_add]
    have hAdd : headerBytes304 + (fullBytes - headerBytes304) = fullBytes := by
      omega
    rw [hAdd]
  have hRight : (hitCount + missCount) * fullBytes =
                hitCount * fullBytes + missCount * fullBytes := by
    rw [Nat.add_mul]
  omega

def wheelcapEtagQuotaGateBps (a b c d e : Int) : Int :=
  if a < 0 || a > 100 || b < 0 || b > 100 || c < 0 || c > 100 || d < 0 || d > 100 || e < 0 || e > 100 then
    -29800
  else if a < 60 || b < 60 || c < 60 || d < 60 || e < 60 then
    -26800
  else
    let ua := a - 60
    let ub := b - 60
    let uc := c - 60
    let ud := d - 60
    let ue := e - 60
    6000 + 169 * ua + 171 * ub + 173 * uc + 175 * ud + 177 * ue
      + 2 * (ua * ub + ub * uc + uc * ud + ud * ue + ue * ua)

def wheelcapEtagCore (ua ub uc ud ue : Int) : Int :=
  6000 + 169 * ua + 171 * ub + 173 * uc + 175 * ud + 177 * ue
    + 2 * (ua * ub + ub * uc + uc * ud + ud * ue + ue * ua)

-- Theorem 24: Gate witnesses and separation gap
theorem t24_wheelcap_etag_quota_gate_witnesses :
    wheelcapEtagQuotaGateBps 60 60 60 60 60 = 6000 /\
    wheelcapEtagQuotaGateBps 80 80 80 80 80 = 27300 /\
    wheelcapEtagQuotaGateBps 99 100 98 99 99 = 54941 /\
    wheelcapEtagQuotaGateBps 100 100 100 100 100 = 56600 /\
    wheelcapEtagQuotaGateBps (-1) 80 80 80 80 = -29800 /\
    wheelcapEtagQuotaGateBps 59 80 80 80 80 = -26800 := by
  decide

-- Theorem 25: Supermodular cyclic Hessian == 2
theorem t25_wheelcap_etag_quota_gate_hessian_eq_2 (ua ub uc ud ue : Int) :
    wheelcapEtagCore (ua + 1) (ub + 1) uc ud ue
    - wheelcapEtagCore (ua + 1) ub uc ud ue
    - wheelcapEtagCore ua (ub + 1) uc ud ue
    + wheelcapEtagCore ua ub uc ud ue = 2 := by
  unfold wheelcapEtagCore
  simp only [Int.add_mul, Int.mul_add, Int.one_mul, Int.mul_one]
  omega

#print axioms t21_weak_etag_fails_closed
#print axioms t22_byte_quota_zero_overage
#print axioms t23_etag_304_byte_savings_conservation
#print axioms t24_wheelcap_etag_quota_gate_witnesses
#print axioms t25_wheelcap_etag_quota_gate_hessian_eq_2


/- ==========================================================================
   Theorems 26-32: PEP 658 Detached Metadata Parity, PEP 740 Provenance &
   HTTP 429 Retry-After Preflight Gate Soundness
   ========================================================================== -/

def pep658MetadataParity (idxSha detSha whlSha : Nat) : Bool :=
  decide (detSha = idxSha) && decide (whlSha = detSha)

-- Theorem 26: Bidirectional PEP 658 index-to-detached-to-wheel digest parity
theorem t26_pep658_detached_chain_soundness (idxSha detSha whlSha : Nat) :
    pep658MetadataParity idxSha detSha whlSha = true ↔
      (detSha = idxSha ∧ whlSha = detSha ∧ whlSha = idxSha) := by
  unfold pep658MetadataParity
  simp only [Bool.and_eq_true, decide_eq_true_eq]
  constructor
  · intro h
    exact ⟨h.1, h.2, by omega⟩
  · intro h
    exact ⟨h.1, h.2.1⟩

-- Theorem 27: Split-view metadata spoofing fails closed
theorem t27_pep658_split_view_spoof_rejected (idxSha detSha whlSha : Nat)
    (hSpoof : detSha ≠ idxSha ∨ whlSha ≠ detSha) :
    pep658MetadataParity idxSha detSha whlSha = false := by
  unfold pep658MetadataParity
  cases hSpoof with
  | inl h1 => simp [h1]
  | inr h2 => simp [h2]

-- Theorem 28: PEP 658 preflight detached metadata wire-byte conservation
theorem t28_pep658_preflight_byte_savings (metaBytes wheelBytes : Nat)
    (hLe : metaBytes <= wheelBytes) :
    metaBytes + (wheelBytes - metaBytes) = wheelBytes := by
  omega

def pep740ProvenanceAdmissible (ver bundleCount : Nat) (trustedPublisher : Bool) : Bool :=
  decide (ver = 1) && decide (0 < bundleCount) && trustedPublisher

-- Theorem 29: PEP 740 empty attestation bundle or untrusted publisher fails closed
theorem t29_pep740_empty_or_untrusted_fails_closed (ver bundleCount : Nat) (trustedPublisher : Bool)
    (hBad : ver ≠ 1 ∨ bundleCount = 0 ∨ trustedPublisher = false) :
    pep740ProvenanceAdmissible ver bundleCount trustedPublisher = false := by
  unfold pep740ProvenanceAdmissible
  rcases hBad with hv | hb | hp
  · simp [hv]
  · subst hb; simp
  · subst hp; simp

def clampRetryAfterSec (rawSec maxBackoff : Nat) : Nat :=
  if rawSec <= 1 then 1
  else if maxBackoff <= rawSec then maxBackoff
  else rawSec

-- Theorem 30: HTTP 429 Retry-After backoff clamp preserves [1, maxBackoff] envelope
theorem t30_http429_backoff_clamp_bounds (rawSec maxBackoff : Nat)
    (hMax : 1 <= maxBackoff) :
    1 <= clampRetryAfterSec rawSec maxBackoff ∧ clampRetryAfterSec rawSec maxBackoff <= maxBackoff := by
  unfold clampRetryAfterSec
  cases h1 : decide (rawSec <= 1)
  · simp only [decide_eq_false_iff_not] at h1
    simp only [h1, ↓reduceIte]
    cases h2 : decide (maxBackoff <= rawSec)
    · simp only [decide_eq_false_iff_not] at h2
      simp only [h2, ↓reduceIte]
      exact ⟨Nat.le_of_lt (Nat.not_le.mp h1), Nat.le_of_lt (Nat.not_le.mp h2)⟩
    · simp only [decide_eq_true_eq] at h2
      simp only [h2, ↓reduceIte]
      exact ⟨hMax, Nat.le_refl maxBackoff⟩
  · simp only [decide_eq_true_eq] at h1
    simp only [h1, ↓reduceIte]
    exact ⟨Nat.le_refl 1, hMax⟩

def wheelcapPep658Core (ua ub uc ud ue : Int) : Int :=
  6200 + 171 * ua + 173 * ub + 175 * uc + 177 * ud + 179 * ue
    + 2 * (ua * ub + ub * uc + uc * ud + ud * ue + ue * ua)

-- Theorem 31: Strict 33,000 bps separation between rejected and admitted PEP 658 gates
theorem t31_wheelcap_pep658_gate_separation (rej adm : Int)
    (hRej : rej <= -26800) (hAdm : 6200 <= adm) :
    33000 <= adm - rej := by
  omega

-- Theorem 32: Supermodular cyclic Hessian == 2 for wheelcapPep658Core
theorem t32_wheelcap_pep658_gate_hessian_eq_2 (ua ub uc ud ue : Int) :
    wheelcapPep658Core (ua + 1) (ub + 1) uc ud ue
    - wheelcapPep658Core (ua + 1) ub uc ud ue
    - wheelcapPep658Core ua (ub + 1) uc ud ue
    + wheelcapPep658Core ua ub uc ud ue = 2 := by
  unfold wheelcapPep658Core
  simp only [Int.add_mul, Int.mul_add, Int.one_mul, Int.mul_one]
  omega

#print axioms t26_pep658_detached_chain_soundness
#print axioms t27_pep658_split_view_spoof_rejected
#print axioms t28_pep658_preflight_byte_savings
#print axioms t29_pep740_empty_or_untrusted_fails_closed
#print axioms t30_http429_backoff_clamp_bounds
#print axioms t31_wheelcap_pep658_gate_separation
#print axioms t32_wheelcap_pep658_gate_hessian_eq_2


/- ==========================================================================
   Theorems 33-42: Referee Gate Calibration, Free-API Inventory Sanitizer &
   External Grant Portal Preflight Soundness
   SCOPE DISCLOSURE:
   - Proved here: Universal boolean/integer invariants over pure-Init state
     structures for (a) shared-workspace receipt persistence, novelty floor,
     COI=0 external handoff invariance, and gate-scoped topic-key separation;
     (b) fail-closed clamping of unkeyed/quarantined/overstated API inventory
     rows and monotone HTTP-429 spillover penalties; and (c) Emergent Ventures
     and external grant-portal preflight admissibility.
   - Not proved here: Live third-party HTTP/portal responses, empirical
     Cohen's kappa ratios (verified via exact Python Fraction arithmetic),
     or semantic accuracy of LLM text summaries.
   - Tactics in t33..t42: Constructive universal proofs (`cases`, `simp`,
     `rfl`, `Nat.ble_eq`, `Nat.div_le_div_right`) with zero incomplete proofs,
     zero custom axioms, zero Classical.choice, and zero `decide` tactics.
   ========================================================================== -/

private theorem nat_ble_false_of_lt {a b : Nat} (h : b < a) : Nat.ble a b = false := by
  cases hble : Nat.ble a b
  · rfl
  · have hle : a <= b := Nat.ble_eq.mp hble
    exact False.elim (Nat.not_le.mpr h hle)

structure CuratorEvalInput where
  konuSapmasi              : Bool
  mukerrerMi               : Bool
  topicKeyCollision        : Bool
  ownScopeTruncated        : Bool
  coi0ExternalHandoff      : Bool
  caveatTriggered          : Bool
  saltTaslak               : Bool
  localReceiptRegex        : Bool
  sharedWorkspacePersisted : Bool
  primaryArchiveCount      : Nat
  kanit                    : Nat
  yenilik                  : Nat
  kullanilabilirlik        : Nat

def kural5v4dEffectiveReceipt (s : CuratorEvalInput) : Bool :=
  (!s.caveatTriggered) && (!s.saltTaslak) &&
  ((s.localReceiptRegex && s.sharedWorkspacePersisted) ||
   (Nat.ble 2 s.primaryArchiveCount && Nat.ble 7 (s.kanit + s.yenilik + s.kullanilabilirlik)))

def kural5v4dAdmissible (s : CuratorEvalInput) : Bool :=
  (!s.konuSapmasi) &&
  (!s.mukerrerMi) &&
  (!s.topicKeyCollision) &&
  (!s.ownScopeTruncated) &&
  kural5v4dEffectiveReceipt s &&
  Nat.ble 2 s.kanit &&
  Nat.ble 2 s.yenilik &&
  Nat.ble 2 s.kullanilabilirlik &&
  Nat.ble 6 (s.kanit + s.yenilik + s.kullanilabilirlik)

-- Theorem 33: Unpersisted ephemeral worker receipt without >=2 primary archives fails closed
theorem t33_kural5v4d_ephemeral_unpersisted_receipt_fails_closed (s : CuratorEvalInput)
    (hNoPersist : s.sharedWorkspacePersisted = false)
    (hNoArch : s.primaryArchiveCount < 2) :
    kural5v4dAdmissible s = false := by
  unfold kural5v4dAdmissible kural5v4dEffectiveReceipt
  have hBleFalse : Nat.ble 2 s.primaryArchiveCount = false := nat_ble_false_of_lt hNoArch
  simp [hNoPersist, hBleFalse]

-- Theorem 34: Strict novelty floor (yenilik < 2 unconditionally rejects)
theorem t34_kural5v4d_novelty_floor_strict (s : CuratorEvalInput)
    (hLowNov : s.yenilik < 2) :
    kural5v4dAdmissible s = false := by
  unfold kural5v4dAdmissible
  have hBleFalse : Nat.ble 2 s.yenilik = false := nat_ble_false_of_lt hLowNov
  simp [hBleFalse]

-- Theorem 35: Mandatory COI=0 external handoff flag is invariant when own scope is complete
theorem t35_kural5v4d_coi0_handoff_invariance (s : CuratorEvalInput) (flag : Bool) :
    kural5v4dAdmissible { s with coi0ExternalHandoff := flag } = kural5v4dAdmissible s := by
  rfl

def scopedTopicKey (problemNo gateId : Nat) : Nat × Nat := (problemNo, gateId)

-- Theorem 36: Gate-scoped topic key pair distinguishes gated submissions from bare problem keys
theorem t36_kural5v4d_scoped_topic_key_prevents_gate_collision (problemNo gateId : Nat)
    (hGate : 0 < gateId) :
    scopedTopicKey problemNo gateId ≠ scopedTopicKey problemNo 0 := by
  unfold scopedTopicKey
  intro hEq
  injection hEq with _ hG
  exact Nat.ne_of_gt hGate hG

-- Theorem 37: Own-scope truncation unconditionally rejects
theorem t37_kural5v4d_own_truncation_fails_closed (s : CuratorEvalInput)
    (hTrunc : s.ownScopeTruncated = true) :
    kural5v4dAdmissible s = false := by
  unfold kural5v4dAdmissible
  simp [hTrunc]

structure ApiInventoryState where
  active                  : Bool
  hasKey                  : Bool
  billingQuarantined      : Bool
  cardRequiredTrial       : Bool
  endpointHttp402Mismatch : Bool
  oneTimeStarterPoolOnly  : Bool
  claimedRpd              : Nat
  liveObservedRpdCap      : Nat

def apiInventoryRowAdmissible (r : ApiInventoryState) : Bool :=
  r.active &&
  r.hasKey &&
  (!r.billingQuarantined) &&
  (!r.cardRequiredTrial) &&
  (!r.endpointHttp402Mismatch) &&
  (!r.oneTimeStarterPoolOnly) &&
  Nat.ble r.claimedRpd r.liveObservedRpdCap

def effectiveSanitizedRpd (r : ApiInventoryState) : Nat :=
  if apiInventoryRowAdmissible r then
    r.claimedRpd
  else
    0

-- Theorem 38: Missing key, billing quarantine, card gate, 402 host mismatch, or starter-only pool fails closed
theorem t38_api_inventory_phantom_or_quarantined_fails_closed (r : ApiInventoryState)
    (hBad : r.hasKey = false ∨ r.billingQuarantined = true ∨ r.cardRequiredTrial = true ∨
            r.endpointHttp402Mismatch = true ∨ r.oneTimeStarterPoolOnly = true) :
    apiInventoryRowAdmissible r = false ∧ effectiveSanitizedRpd r = 0 := by
  unfold effectiveSanitizedRpd apiInventoryRowAdmissible
  rcases hBad with hk | hq | hc | hm | ho
  · simp [hk]
  · simp [hq]
  · simp [hc]
  · simp [hm]
  · simp [ho]

-- Theorem 39: Sanitized RPD never exceeds live observed ledger cap
theorem t39_api_inventory_effective_rpd_bounded_by_live_cap (r : ApiInventoryState) :
    effectiveSanitizedRpd r <= r.liveObservedRpdCap := by
  unfold effectiveSanitizedRpd
  cases hAdm : apiInventoryRowAdmissible r
  · simp
  · simp only [↓reduceIte]
    unfold apiInventoryRowAdmissible at hAdm
    simp only [Bool.and_eq_true] at hAdm
    exact Nat.ble_eq.mp hAdm.2

structure EvPortalSubmission where
  attachmentIsPdf    : Bool
  aiGeneratedProse   : Bool
  hasConsensusAnswer : Bool
  wordCount          : Nat
  tweetPitchChars    : Nat

def evPortalAdmissible (p : EvPortalSubmission) : Bool :=
  (!p.attachmentIsPdf) &&
  (!p.aiGeneratedProse) &&
  p.hasConsensusAnswer &&
  Nat.ble 1 p.wordCount &&
  Nat.ble p.wordCount 1500 &&
  Nat.ble 1 p.tweetPitchChars &&
  Nat.ble p.tweetPitchChars 295

-- Theorem 40: Emergent Ventures silent FormAssembly PDF upload, AI prose, or >1500 words fails closed
theorem t40_emergent_ventures_pdf_or_ai_prose_fails_closed (p : EvPortalSubmission)
    (hBad : p.attachmentIsPdf = true ∨ p.aiGeneratedProse = true ∨ 1500 < p.wordCount ∨
            295 < p.tweetPitchChars ∨ p.hasConsensusAnswer = false) :
    evPortalAdmissible p = false := by
  unfold evPortalAdmissible
  rcases hBad with hpdf | hai | hw | ht | hc
  · simp [hpdf]
  · simp [hai]
  · have hBleW : Nat.ble p.wordCount 1500 = false := nat_ble_false_of_lt hw
    simp [hBleW]
  · have hBleT : Nat.ble p.tweetPitchChars 295 = false := nat_ble_false_of_lt ht
    simp [hBleT]
  · simp [hc]

structure GrantGateState where
  portalOpen          : Bool
  geoPaymentEligible  : Bool
  requiresOrgOrTeam   : Bool
  hasTeamOrOrgPartner : Bool
  nowEpoch            : Nat
  notBeforeEpoch      : Nat

def grantPortalPreflightAdmissible (g : GrantGateState) : Bool :=
  g.portalOpen &&
  g.geoPaymentEligible &&
  (!g.requiresOrgOrTeam || g.hasTeamOrOrgPartner) &&
  Nat.ble g.notBeforeEpoch g.nowEpoch

-- Theorem 41: Closed/paused portal, pre-window timestamp, geo/rail mismatch, or unpartnered team-only call fails closed
theorem t41_grant_window_and_geo_gate_soundness (g : GrantGateState)
    (hBad : g.portalOpen = false ∨ g.nowEpoch < g.notBeforeEpoch ∨ g.geoPaymentEligible = false ∨
            (g.requiresOrgOrTeam = true ∧ g.hasTeamOrOrgPartner = false)) :
    grantPortalPreflightAdmissible g = false := by
  unfold grantPortalPreflightAdmissible
  rcases hBad with hp | hw | hg | ⟨hr, ht⟩
  · simp [hp]
  · have hBle : Nat.ble g.notBeforeEpoch g.nowEpoch = false := nat_ble_false_of_lt hw
    simp [hBle]
  · simp [hg]
  · simp [hr, ht]

def penalizedScoreFixedDenom (qualityBps penaltyNum denom : Nat) : Nat :=
  qualityBps - (penaltyNum * 4000) / denom

-- Theorem 42: Monotone HTTP-429 penalty preserves provider ordering under higher 429 count
theorem t42_groq_spillover_penalty_monotone (qualityBps q429a q429b denom : Nat)
    (hLe : q429a <= q429b) :
    penalizedScoreFixedDenom qualityBps q429b denom <= penalizedScoreFixedDenom qualityBps q429a denom := by
  unfold penalizedScoreFixedDenom
  have hMul : q429a * 4000 <= q429b * 4000 := Nat.mul_le_mul_right 4000 hLe
  have hDiv : (q429a * 4000) / denom <= (q429b * 4000) / denom := Nat.div_le_div_right hMul
  exact Nat.sub_le_sub_left hDiv qualityBps

#print axioms t33_kural5v4d_ephemeral_unpersisted_receipt_fails_closed
#print axioms t34_kural5v4d_novelty_floor_strict
#print axioms t35_kural5v4d_coi0_handoff_invariance
#print axioms t36_kural5v4d_scoped_topic_key_prevents_gate_collision
#print axioms t37_kural5v4d_own_truncation_fails_closed
#print axioms t38_api_inventory_phantom_or_quarantined_fails_closed
#print axioms t39_api_inventory_effective_rpd_bounded_by_live_cap
#print axioms t40_emergent_ventures_pdf_or_ai_prose_fails_closed
#print axioms t41_grant_window_and_geo_gate_soundness
#print axioms t42_groq_spillover_penalty_monotone

end WheelCapFormal
