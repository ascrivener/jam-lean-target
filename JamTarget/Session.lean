import JAM.BlockImport
import JAM.Model
import JAM.Sha512
import JamTarget.Wire
import JAM.StateDecode
import JamCrypto.Ring
import JamCrypto.Crypto

/-!
# One fuzzer session

The target's state for one connection: the states it holds by header hash (forks of depth 1 make
the parent of a block not always the last block imported), the headers each state's chain retains
(the ancestor set 𝒜 of GP §11.4.1), and the ring roots it knows.

Block import is jam-lean's Υ, unchanged: `JAM.importBlockWith` at the session's crypto. With
`sessionCrypto` (what `serve` uses) that is exactly the closed model `JAM.importBlock` (GP §4–§5).

## Cryptography

`JAM.Crypto` is a parameter of Υ. The session's `crypto` (`sessionCrypto`) is all in plain Lean
(jam-lean's `JamCrypto`), for GP v0.8.1: Ed25519 under ZIP-215 rules (Adam's decision 2026-11-15),
the Bandersnatch Thin VRF, the ring root O(**k**) and Ring VRF proofs of the VRF spec's Draft 35
(GP #550, Appendix G), in the reading of that draft's test vectors (`JamCrypto.Reading.vectors`; see
docs/gaps.md).
-/

namespace JamTarget

open JAM

/-- The crypto stand-ins for what is not yet implemented (see the module note). -/
def oracleCrypto : Crypto :=
  { edVerify := fun _ _ _ => true
    bsVerify := fun _ _ _ _ => true
    bsOut := JamCrypto.Bandersnatch.octetOutput
    bsRingRoot := fun _ => []
    bsRingVerify := fun _ _ _ _ => true
    bsRingOut := JamCrypto.Bandersnatch.octetOutput }

/-- V, the genesis number of validators, $3\mathsf{C}$: 6 for the tiny chain (the vectors' convention),
    255 for the fuzz chain (jam-fuzzing issue 215: "The genesis set has 255 validators (3C)") and
    1023 for the full chain. -/
def validatorsOf (p : Params) : Nat := 3 * p.coreCount

/-- The ring VRF's domain for the chain: `JamCrypto.Ring.domainSize V`, the ring sized by the chain's
    V, as the GP v0.8.1 test vectors do (jam-conformance/jam-test-vectors#117,
    `stf/safrole/README.md`: ring size 6 for tiny, 1023 for full). That is 512 for the tiny and fuzz
    chains and 2048 for the full chain. The paper does not fix the ring size (Appendix G defers commit
    to the VRF spec; see jam-lean's `JAM.cryptoFor`). For the fuzz chain, the issue does not state
    the ring size; sizing it by its 255 genesis validators is our reading. -/
def ringDomainOf (p : Params) : Nat := JamCrypto.Ring.domainSize (validatorsOf p)

/-- The reading of the VRF spec's Draft 35 the target uses: its test vectors' (an assumption, see
    docs/gaps.md; the published vectors and the fuzzer's blocks follow it). -/
def cryptoReading : JamCrypto.Reading := .vectors

/-- The session's crypto: jam-lean's closed-model crypto at the chain's ring domain,
    `JAM.cryptoFor srs (ringDomainOf p)` (GP v0.8.1: Ed25519 under ZIP-215, the Thin VRF and the
    Draft 35 ring VRF, GP #550, in the reading `cryptoReading`). On the full chain it is exactly
    `JAM.crypto srs` (`sessionCrypto_eq_crypto`), so the session runs the closed model `JAM.importBlock`;
    on the tiny and fuzz chains it differs from `JAM.crypto` only in the ring domain (512). -/
def sessionCrypto (srs : JamCrypto.Ring.Srs) (p : Params) : Crypto :=
  JAM.cryptoFor srs (ringDomainOf p)

/-- The session's crypto is jam-lean's closed-model crypto at the chain's ring domain. -/
theorem sessionCrypto_eq (srs : JamCrypto.Ring.Srs) (p : Params) :
    sessionCrypto srs p = JAM.cryptoFor srs (ringDomainOf p) :=
  rfl

/-- On a chain whose ring domain is 2048 (`JamCrypto.Ring.domain081`), the session's crypto is
    `JAM.crypto`, so the session runs the closed model `JAM.importBlock`. The full chain is one: its
    1023 validators give the domain 2048 (checked below). -/
theorem sessionCrypto_eq_crypto (srs : JamCrypto.Ring.Srs) (p : Params)
    (h : ringDomainOf p = JamCrypto.Ring.domain081) : sessionCrypto srs p = JAM.crypto srs := by
  rw [sessionCrypto_eq, h, JAM.crypto_eq_cryptoFor]

-- The chains' ring domains: 2048 for full (so `sessionCrypto_eq_crypto` applies), 512 for tiny
-- (the vectors' ring size 6) and for fuzz (255 validators).
#guard ringDomainOf Params.full == JamCrypto.Ring.domain081
#guard ringDomainOf Params.tiny == 512
#guard ringDomainOf Params.fuzz == 512

/-- A state the target holds: σ after the block with this header, and the headers 𝒜 its chain
    retains (oldest first, ending with this block's header). -/
structure Entry where
  hash : List UInt8
  header : Header
  state : State
  ancestors : List Header

/-- The session. -/
structure Session where
  params : Params
  /-- The cryptographic primitives (`sessionCrypto`). -/
  crypto : Crypto := oracleCrypto
  /-- The features both peers support. -/
  features : Nat := 0
  initialized : Bool := false
  /-- The states held, most recent first. -/
  entries : List Entry := []
  /-- Ring roots: (Bandersnatch keys of γ_P, γ_Z) of every state seen. -/
  roots : List (List (List UInt8) × List UInt8) := []
  /-- Ancestry items of `Initialize` (slot, hash): not headers, so the GP's condition on 𝒜 cannot
      be checked against them (see `docs/gaps.md`). -/
  ancestry : List AncestryItem := []

/-- At most this many states are kept. The fuzzer extends the chain only from original blocks and
    forks have depth 1, so a handful suffices. -/
def maxEntries : Nat := 16

/-- The parameters for `JAM_FUZZ_SPEC`. For `tiny`, 𝖫 = 24 as the fuzzer protocol specifies
    (fuzz-proto README, "Ancestry"); `fuzz` is jam-lean's `Params.fuzz`, the fuzzing chain of
    jam-fuzzing issue 215 ("Accept `JAM_FUZZ_SPEC=fuzz` in your target image"); the GP defines only
    the full chain. -/
def paramsOf (spec : String) : Option Params :=
  match spec with
  | "tiny" => some { Params.tiny with maxLookupAnchorAge := 24 }
  | "fuzz" => some Params.fuzz
  | "full" => some Params.full
  | _ => none

def ourInfo (features : Nat) : PeerInfo :=
  { fuzzVersion := 1, features, jamVersion := { major := 0, minor := 8, patch := 1 },
    appVersion := { major := 0, minor := 1, patch := 0 }, appName := "jam-lean" }

/-- The features the target supports. Ancestry: headers imported in the session are retained as
    𝒜; `Initialize` ancestry items are kept but carry no header. The handshake replies with the
    intersection of these and the fuzzer's features, never a bit the fuzzer did not offer
    (jam-fuzzing#221: a fuzzer without `feature-refine` rejects a reply carrying 2^2). -/
def supportedFeatures : Nat := featureAncestry ||| featureFork ||| featureRefine

def Session.noteRoots (s : Session) (σ : State) : Session :=
  let key := σ.pending.map ValidatorKey.bs
  if s.roots.any (·.1 == key) || σ.ringRoot.isEmpty then s
  else { s with roots := (key, σ.ringRoot) :: s.roots }

def hex (l : List UInt8) : String :=
  "0x" ++ String.join (l.map fun b =>
    (if b < 16 then "0" else "") ++ String.ofList (Nat.toDigits 16 b.toNat))

/-- M of a raw state's key-values (GP §D.2), for comparison with M_σ of the decoded σ. -/
def rawStateRoot (kvs : List (List UInt8 × List UInt8)) : List UInt8 :=
  Trie.root (Std.ExtTreeMap.ofList kvs)

/-- What the session logs (to stderr). -/
abbrev Log := List String

/-- Handle one request. `none` means the session must end (closing the connection). -/
def Session.handle (s : Session) (r : Request) : Session × Option Response × Log :=
  match r with
  | .peerInfo p =>
    let f := p.features &&& supportedFeatures
    ({ s with features := f }, some (.peerInfo (ourInfo f)),
      [s!"peer {p.appName} fuzz v{p.fuzzVersion} features {p.features} jam {p.jamVersion.major}.{p.jamVersion.minor}.{p.jamVersion.patch}"])
  | .initialize h raw anc =>
    if s.initialized then (s, none, ["second Initialize in a session: closing"]) else
    match JAM.StateDecode.decodeState s.params raw with
    | .error e => (s, none, [s!"Initialize: state cannot be decoded: {e}"])
    | .ok σ =>
      let rawRoot := rawStateRoot raw
      let log := if σ.root == rawRoot then [] else [s!"Initialize: M_σ(σ) = {hex σ.root} ≠ M(raw) = {hex rawRoot}"]
      let e : Entry := { hash := h.hash, header := h, state := σ, ancestors := [h] }
      let s' := { s with initialized := true, entries := [e], ancestry := anc }.noteRoots σ
      -- M_σ(σ) of the model's σ: if the model lost entries it differs from M(raw), and the
      -- fuzzer sees the difference at once.
      (s', some (.stateRoot σ.root), log)
  | .importBlock b =>
    let H := b.header
    match s.entries.find? (·.hash == H.parent.toList) with
    | none => (s, some (.error s!"unknown parent {hex H.parent.toList}"), [s!"import slot {H.slot}: unknown parent"])
    | some par =>
      let chain : Chain := { ancestors := par.ancestors }
      match importBlockWith s.params s.crypto chain par.state b with
      | .error err =>
        (s, some (.error (reprStr err)), [s!"import slot {H.slot}: rejected: {reprStr err}"])
      | .ok (σ', _) =>
        let hh := H.hash
        if s.entries.any (·.hash == hh) then
          (s, some (.stateRoot σ'.root), [s!"import slot {H.slot}: already imported"])
        else
        let anc := (chain.extend s.params H).ancestors
        let e : Entry := { hash := hh, header := H, state := σ', ancestors := anc }
        let s' := { s with entries := (e :: s.entries).take maxEntries }.noteRoots σ'
        (s', some (.stateRoot σ'.root), [s!"import slot {H.slot}: ok {hex σ'.root}"])
  | .getState hh =>
    match s.entries.find? (·.hash == hh) with
    | some e => (s, some (.state e.state.serializeList), [s!"GetState {hex hh}"])
    | none => (s, none, [s!"GetState for an unknown header {hex hh}: closing"])
  | .refineBundle q =>
    -- the posterior state of the last block imported with success, or the Initialize state
    match s.entries.head? with
    | none => (s, some (.error "RefineBundle before Initialize"), ["RefineBundle before Initialize"])
    | some e =>
      match Refine.xi s.params e.state.accounts q.core q.lookup q.shards q.bundle with
      | .ok r => (s, some (.workReport r), [s!"RefineBundle core {q.core}: report {hex (Refine.blake r.encode)}"])
      | .error f => (s, some (.error f.message), [s!"RefineBundle core {q.core}: {f.message}"])

end JamTarget
