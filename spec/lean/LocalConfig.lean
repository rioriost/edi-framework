namespace LocalConfig

inductive Profile
  | development | production
  deriving DecidableEq

def profile : Option String → Option Profile
  | none | some "development-test" => some .development
  | some "production-like" => some .production
  | _ => none

def managedAllowed (setting : Option String) : Bool :=
  profile setting == some .production

theorem implicit_profile_is_not_managed : managedAllowed none = false := rfl

inductive Tenancy
  | shared | dedicated
  deriving DecidableEq

def tenancy : Option String → Option Tenancy
  | none | some "shared_rls" => some .shared
  | some "database_per_tenant" => some .dedicated
  | _ => none

def tenantDatabase (mode : Tenancy) (tenantA : Bool) : String :=
  match mode, tenantA with
  | .shared, _ => "edi_p2"
  | .dedicated, true => "edi_dbt_a"
  | .dedicated, false => "edi_dbt_b"

theorem implicit_tenancy_shares_database (caller other : Bool) :
    (tenancy none).map (fun mode => tenantDatabase mode caller) =
      (tenancy none).map (fun mode => tenantDatabase mode other) := rfl

theorem dedicated_tenants_get_different_databases :
    tenantDatabase .dedicated true ≠ tenantDatabase .dedicated false := by decide

def evaluate (input : String) : Option String := do
  match input.splitOn "|" with
  | [profileSetting, tenancySetting] =>
    let setting := if profileSetting == "<unset>" then none else some profileSetting
    let mode := if tenancySetting == "<unset>" then none else some tenancySetting
    let p := match profile setting with
      | some .development => s!"development-test,{managedAllowed setting}"
      | some .production => s!"production-like,{managedAllowed setting}"
      | none => "invalid"
    let t := match tenancy mode with
      | some value =>
        s!"{value == Tenancy.shared},{tenantDatabase value true},{tenantDatabase value false}"
      | none => "invalid"
    return s!"{p};{t}"
  | _ => none

end LocalConfig

def main (args : List String) : IO UInt32 := do
  let some outputs := args.mapM LocalConfig.evaluate
    | IO.eprintln "invalid configuration vector"; return 2
  for output in outputs do
    IO.println output
  return 0
