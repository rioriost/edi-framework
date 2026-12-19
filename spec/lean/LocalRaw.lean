namespace LocalRaw

def hex (code : Nat) : Bool :=
  decide ((48 ≤ code ∧ code ≤ 57) ∨ (97 ≤ code ∧ code ≤ 102))

def validHash (codes : List Nat) : Prop :=
  codes.length = 64 ∧ codes.all hex = true

instance (codes : List Nat) : Decidable (validHash codes) :=
  inferInstanceAs (Decidable (codes.length = 64 ∧ codes.all hex = true))

def tenantDirectory (tenantA : Bool) : String :=
  if tenantA then "edi_tenant_a" else "edi_tenant_b"

def location (tenantA sharded : Bool) (codes : List Nat) : List String :=
  tenantDirectory tenantA :: (if sharded then
    (codes.head?).toList.map (fun c => String.singleton (Char.ofNat c))
  else [])

def contentMatches (size : Nat) (expected computed : String) : Prop :=
  size ≤ 20480 ∧ expected = computed

instance (size : Nat) (expected computed : String) : Decidable (contentMatches size expected computed) :=
  inferInstanceAs (Decidable (size ≤ 20480 ∧ expected = computed))

theorem tenant_paths_separate (sharded : Bool) (codes : List Nat) :
    location true sharded codes ≠ location false sharded codes :=
  fun equal => (by decide : tenantDirectory true ≠ tenantDirectory false)
    (congrArg List.head? equal |> Option.some.inj)

theorem invalid_length_rejects_hash (codes : List Nat) (wrong : codes.length ≠ 64) :
    ¬ validHash codes := fun valid => wrong valid.1

theorem mismatched_content_rejected (size : Nat) (expected computed : String)
    (different : expected ≠ computed) : ¬ contentMatches size expected computed :=
  fun valid => different valid.2

def evaluate (input : String) : Option String := do
  match input.splitOn "|" with
  | ["load", hash] =>
    let codes := hash.toList.map Char.toNat
    return if validHash codes then "missing" else "invalid"
  | ["store", tenant, layout, size, hash, computed] =>
    let length ← size.toNat?
    if contentMatches length hash computed then
      let path := location (tenant == "a") (layout == "sharded") (hash.toList.map Char.toNat)
      return String.intercalate "/" (path ++ [hash])
    else
      return "mismatch"
  | _ => none

end LocalRaw

def main (args : List String) : IO UInt32 := do
  let some outputs := args.mapM LocalRaw.evaluate
    | IO.eprintln "invalid raw storage vector"; return 2
  for output in outputs do
    IO.println output
  return 0
