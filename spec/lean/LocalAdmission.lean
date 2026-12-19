import Lean

/- Broker proofs concern bounded wire admission at the parsed-record boundary; the
   executable oracle also consumes raw JSON bytes. AS2 proofs cover deterministic
   gateway and MDN decisions, not database commits, MIC computation or CMS signing. -/
namespace LocalAdmission

inductive Tenant where
  | a | b
  deriving DecidableEq

def Tenant.role : Tenant → String
  | .a => "edi_tenant_a"
  | .b => "edi_tenant_b"

private def asciiAlnum (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('A' ≤ c && c ≤ 'Z') || ('a' ≤ c && c ≤ 'z')

private def lowerAscii (text : String) : String :=
  String.mk (text.toList.map fun c => if 'A' ≤ c && c ≤ 'Z' then Char.ofNat (c.toNat + 32) else c)

private def splitChars (separator : Char) (text : String) : List String :=
  let rec loop (field : List Char) : List Char → List String
    | [] => [String.mk field.reverse]
    | c :: rest =>
      if c = separator then String.mk field.reverse :: loop [] rest
      else loop (c :: field) rest
  loop [] text.toList

def validKey (key : String) : Bool :=
  !key.isEmpty && key.utf8ByteSize ≤ 64 &&
    key.toList.all (fun c => asciiAlnum c || c == '-' || c == '_')

structure BrokerEnvelope where
  tenant : String
  agreement : String
  key : String

def brokerId (tenant : Tenant) (key : String) : String :=
  s!"{tenant.role}:order-v1:{key}"

def brokerBody (tenant : Tenant) (key : String) : String :=
  "{\"tenant\":" ++ (Lean.toJson tenant.role).compress ++
    ",\"agreement\":\"order-v1\",\"message_key\":" ++ (Lean.toJson key).compress ++ "}"

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def fieldName : Parser String := do
  skipChar '"'
  let tokens ← many (do
    let c ← satisfy (fun c => c != '"' && c.toNat ≥ 0x20)
    if c == '\\' then return [c, ← any]
    return [c])
  skipChar '"'
  match Lean.Json.parse (String.mk ('"' :: tokens.toList.flatten ++ ['"'])) with
  | .ok (.str name) => pure name
  | _ => fail "invalid JSON field name"

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def borrowedString : Parser String := do
  -- Serde's borrowed &str values cannot be produced from JSON escapes.
  skipChar '"'
  let value ← manyChars (satisfy (fun c => c != '"' && c != '\\' && c.toNat ≥ 0x20))
  skipChar '"'
  return value

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def brokerObject : Parser BrokerEnvelope := do
  ws
  skipChar '{'
  let mut tenant := none
  let mut agreement := none
  let mut key := none
  for i in [0:3] do
    ws
    if i != 0 then skipChar ','; ws
    let name ← fieldName
    ws
    skipChar ':'
    ws
    let value ← borrowedString
    match name with
    | "tenant" => if tenant.isSome then fail "duplicate tenant" else tenant := some value
    | "agreement" => if agreement.isSome then fail "duplicate agreement" else agreement := some value
    | "message_key" => if key.isSome then fail "duplicate key" else key := some value
    | _ => fail "unknown envelope field"
  ws
  skipChar '}'
  ws
  eof
  match tenant, agreement, key with
  | some t, some a, some k => return ⟨t, a, k⟩
  | _, _, _ => fail "missing envelope field"

def boundedBrokerParse (parse : ByteArray → Option BrokerEnvelope) (raw : ByteArray) :
    Option BrokerEnvelope :=
  if raw.size > 256 then none
  else parse raw

def parseBroker : ByteArray → Option BrokerEnvelope :=
  boundedBrokerParse fun raw => do
    let text ← String.fromUTF8? raw
    (Std.Internal.Parsec.String.Parser.run brokerObject text).toOption

inductive BrokerError where
  | invalid | foreignTenant
  deriving DecidableEq

def brokerAccepts (tenant : Tenant) (id : String) (e : BrokerEnvelope) : Prop :=
  e.tenant = tenant.role ∧ e.agreement = "order-v1" ∧
    validKey e.key = true ∧ id = brokerId tenant e.key

def brokerAdmission (tenant : Tenant) (id : String) (e : BrokerEnvelope) :
    Except BrokerError String :=
  if e.tenant ≠ tenant.role then .error .foreignTenant
  else if e.agreement = "order-v1" ∧ validKey e.key = true ∧ id = brokerId tenant e.key then
    .ok e.key
  else .error .invalid

def admitParsedBroker (tenant : Tenant) (id : String) (parsed : Option BrokerEnvelope) :
    Except BrokerError String :=
  match parsed with
  | none => .error .invalid
  | some e => brokerAdmission tenant id e

def decodeBroker (tenant : Tenant) (id : String) (raw : ByteArray) : Except BrokerError String :=
  admitParsedBroker tenant id (parseBroker raw)

theorem broker_admission_iff (tenant : Tenant) (id : String) (e : BrokerEnvelope) (key : String) :
    brokerAdmission tenant id e = .ok key ↔ brokerAccepts tenant id e ∧ key = e.key := by
  unfold brokerAdmission
  split
  · rename_i foreign
    constructor
    · intro h; cases h
    · exact fun h => False.elim (foreign h.1.1)
  · rename_i localTenant
    split
    · rename_i valid
      exact ⟨fun h => ⟨⟨Decidable.not_not.mp localTenant, valid⟩, (Except.ok.inj h).symm⟩,
        fun h => congrArg Except.ok h.2.symm⟩
    · rename_i invalid
      constructor
      · intro h; cases h
      · exact fun h => False.elim (invalid h.1.2)

theorem broker_parsed_admission_iff (tenant : Tenant) (id : String)
    (parsed : Option BrokerEnvelope) (key : String) :
    admitParsedBroker tenant id parsed = .ok key ↔
      ∃ e, parsed = some e ∧ brokerAccepts tenant id e ∧ key = e.key := by
  cases parsed with
  | none =>
    constructor
    · intro h; cases h
    · rintro ⟨_, h, _⟩; cases h
  | some e =>
    exact ⟨fun h => ⟨e, rfl, (broker_admission_iff tenant id e key).mp h⟩,
      fun ⟨other, same, h⟩ => by
        cases Option.some.inj same
        exact (broker_admission_iff tenant id e key).mpr h⟩

theorem broker_overlong_rejected (parse : ByteArray → Option BrokerEnvelope)
    (tenant : Tenant) (id : String) (raw : ByteArray) (overlong : 256 < raw.size) :
    admitParsedBroker tenant id (boundedBrokerParse parse raw) = .error .invalid := by
  unfold boundedBrokerParse
  rw [if_pos overlong]
  rfl

theorem broker_foreign_tenant_rejected (tenant : Tenant) (id : String) (e : BrokerEnvelope)
    (foreign : e.tenant ≠ tenant.role) :
    brokerAdmission tenant id e = .error .foreignTenant :=
  if_pos foreign

theorem broker_canonical_fields_admitted (tenant : Tenant) (key : String)
    (valid : validKey key = true) :
    brokerAdmission tenant (brokerId tenant key) ⟨tenant.role, "order-v1", key⟩ = .ok key :=
  (broker_admission_iff tenant _ _ key).mpr ⟨⟨rfl, rfl, valid, rfl⟩, rfl⟩

def validAs2Id (value : String) : Bool :=
  !value.isEmpty && value.utf8ByteSize ≤ 128 &&
    value.toList.all (fun c => asciiAlnum c || "._-".toList.contains c)

def validMessageId (value : String) : Bool :=
  let atom := fun (a : String) =>
    !a.isEmpty && a.toList.all (fun c => asciiAlnum c || "!#$%&'*+-/=?^_`{|}~".toList.contains c)
  match value.toList, value.toList.reverse with
  | '<' :: _, '>' :: _ =>
    match splitChars '@' (value.drop 1 |>.dropRight 1) with
    | [left, right] =>
      value.utf8ByteSize ≤ 255 && (splitChars '.' left).all atom && (splitChars '.' right).all atom
    | _ => false
  | _, _ => false

abbrev Headers := List (String × String)

def values (headers : Headers) (name : String) : List String :=
  (headers.filter (fun h => lowerAscii h.1 == name)).map Prod.snd

private def single (headers : Headers) (name : String) : Option String :=
  match values headers name with
  | [value] => some value
  | _ => none

private def printable (c : Char) : Bool :=
  (' ' ≤ c && c ≤ '~') || c == '\t'

private def textHeader (headers : Headers) (name : String) : Option String := do
  let value ← single headers name
  if value.toList.all printable then some value else none

private def trimBy (p : Char → Bool) (s : String) : String :=
  String.mk (((s.toList.dropWhile p).reverse.dropWhile p).reverse)

private def trimField (s : String) : String := trimBy (fun c => c == ' ' || c == '\t') s

private def textField (headers : Headers) (name : String) : Option String := do
  let trimmed := trimField (← textHeader headers name)
  if trimmed.isEmpty then none else some trimmed

private def as2Identifier (headers : Headers) (name : String) : Option String := do
  let value ← textField headers name
  let id ← match value.toList with
    | '"' :: rest =>
      match rest.reverse with
      | '"' :: contents => some (String.mk contents.reverse)
      | _ => none
    | _ => some value
  if validAs2Id id then some id else none

private def mimeToken (value : String) : Bool :=
  !value.isEmpty &&
    value.toList.all (fun c => '!' ≤ c && c ≤ '~' && !"()<>@,;:\\\"/[]?=".toList.contains c)

private def splitFirst (value : String) (separator : Char) : Option (String × String) :=
  let left := value.toList.takeWhile (· != separator)
  match value.toList.drop left.length with
  | _ :: rest => some (String.mk left, String.mk rest)
  | [] => none

private def receiptOptions (seen : List String) (protocol micalg : Bool) :
    List String → Option (Bool × Bool)
  | [] => some (protocol, micalg)
  | item :: rest => do
    let (name, option) ← splitFirst item '='
    let (importance, alternatives) ← splitFirst option ','
    let name := lowerAscii (trimField name)
    let importance := lowerAscii (trimField importance)
    let alternatives := (splitChars ',' alternatives).map trimField
    if !mimeToken name || (importance != "required" && importance != "optional") ||
      !(alternatives.all mimeToken) || seen.contains name then
      none
    else
      match name with
      | "signed-receipt-protocol" =>
        receiptOptions (name :: seen)
          (alternatives.any (fun s => lowerAscii s == "pkcs7-signature")) micalg rest
      | "signed-receipt-micalg" =>
        receiptOptions (name :: seen) protocol
          (alternatives.any (fun s => lowerAscii s == "sha-256")) rest
      | _ => if importance == "required" then none
             else receiptOptions (name :: seen) protocol micalg rest

def requestsSha256 (value : String) : Bool :=
  match receiptOptions [] false false (splitChars ';' value) with
  | some (protocol, micalg) => protocol && micalg
  | none => false

inductive Format where
  | edifact | x12
  deriving DecidableEq

def orderFormat (headers : Headers) : Option Format := do
  if !(values headers "content-encoding").isEmpty ||
    (!(values headers "content-transfer-encoding").isEmpty &&
      (textField headers "content-transfer-encoding").map lowerAscii != some "binary") then
    none
  else
    match lowerAscii (← textHeader headers "content-type") with
    | "application/edifact" => some .edifact
    | "application/edi-x12" => some .x12
    | _ => none

structure Route where
  token : String
  sender : String
  recipient : String
  deriving Lean.FromJson

def authenticated (route : Route) (headers : Headers) : Prop :=
  route.token.utf8ByteSize = 64 ∧ single headers "authorization" = some ("Bearer " ++ route.token)

def endpointsMatch (route : Route) (headers : Headers) : Prop :=
  as2Identifier headers "as2-from" = some route.sender ∧
    as2Identifier headers "as2-to" = some route.recipient

def synchronous (headers : Headers) : Prop :=
  textField headers "as2-version" = some "1.0" ∧
    (textField headers "disposition-notification-to").isSome = true ∧
    (textField headers "disposition-notification-options").any requestsSha256 = true ∧
    values headers "receipt-delivery-option" = []

instance (r : Route) (h : Headers) : Decidable (authenticated r h) :=
  inferInstanceAs (Decidable (_ ∧ _))

instance (r : Route) (h : Headers) : Decidable (endpointsMatch r h) :=
  inferInstanceAs (Decidable (_ ∧ _))

instance (h : Headers) : Decidable (synchronous h) :=
  inferInstanceAs (Decidable (_ ∧ _))

def originalId (headers : Headers) : Option String :=
  (textField headers "message-id").filter validMessageId

private def admitConfigured (route : Route) (headers : Headers) : Except Nat (Format × String) :=
  if ¬ authenticated route headers then .error 401
  else if ¬ endpointsMatch route headers then .error 403
  else
    match orderFormat headers with
    | none => .error 415
    | some format =>
      if ¬ synchronous headers then .error 400
      else
        match originalId headers with
        | none => .error 400
        | some id => .ok (format, id)

def admitAs2 (route : Option Route) (headers : Headers) : Except Nat (Format × String) :=
  match route with
  | none => .error 404
  | some r => admitConfigured r headers

theorem as2_admission_iff (route : Route) (headers : Headers) (format : Format) (id : String) :
    admitAs2 (some route) headers = .ok (format, id) ↔
      authenticated route headers ∧ endpointsMatch route headers ∧ orderFormat headers = some format ∧
        synchronous headers ∧ originalId headers = some id := by
  change admitConfigured route headers = _ ↔ _
  unfold admitConfigured
  split
  · rename_i auth
    constructor
    · intro h; cases h
    · exact fun h => False.elim (auth h.1)
  · rename_i auth
    split
    · rename_i endpoints
      constructor
      · intro h; cases h
      · exact fun h => False.elim (endpoints h.2.1)
    · rename_i endpoints
      cases content : orderFormat headers with
      | none =>
        constructor
        · intro h; cases h
        · intro h; cases h.2.2.1
      | some actual =>
        dsimp only
        split
        · rename_i sync
          constructor
          · intro h; cases h
          · exact fun h => False.elim (sync h.2.2.2.1)
        · rename_i sync
          cases msg : originalId headers with
          | none =>
            constructor
            · intro h; cases h
            · intro h; cases h.2.2.2.2
          | some actualId =>
            exact ⟨fun h => by
                cases Except.ok.inj h
                exact ⟨Decidable.not_not.mp auth, Decidable.not_not.mp endpoints, rfl,
                  Decidable.not_not.mp sync, rfl⟩,
              fun h => by
                cases Option.some.inj h.2.2.1
                cases Option.some.inj h.2.2.2.2
                rfl⟩

theorem as2_unconfigured_is_not_found (headers : Headers) :
    admitAs2 none headers = .error 404 := rfl

theorem as2_authentication_precedes_admission (route : Route) (headers : Headers)
    (unauthenticated : ¬ authenticated route headers) :
    admitAs2 (some route) headers = .error 401 :=
  if_pos unauthenticated

theorem as2_content_encoding_rejected (headers : Headers)
    (present : (values headers "content-encoding").isEmpty = false) :
    orderFormat headers = none := by
  unfold orderFormat
  rw [present]
  rfl

theorem as2_async_receipt_rejected (headers : Headers)
    (present : values headers "receipt-delivery-option" ≠ []) :
    ¬ synchronous headers :=
  fun sync => present sync.2.2.2

structure PartnerAgreement where
  id : String
  tenant : String
  sender : String
  recipient : String
  fingerprint : String
  deriving Lean.FromJson

structure PartnerRequest where
  size : Nat
  id : String
  sender : String
  recipient : String
  fingerprint : String
  messageId : String
  claimedMic : String
  measuredMic : String
  orderValid : Bool
  deriving Lean.FromJson

def partnerTenant : String → Option Tenant
  | "edi_tenant_a" => some .a
  | "edi_tenant_b" => some .b
  | _ => none

def partnerPeer (a : PartnerAgreement) (r : PartnerRequest) : Prop :=
  r.sender = a.sender ∧ r.recipient = a.recipient ∧ r.fingerprint = a.fingerprint

instance (a : PartnerAgreement) (r : PartnerRequest) : Decidable (partnerPeer a r) :=
  inferInstanceAs (Decidable (_ ∧ _))

inductive PartnerError where
  | size | agreement | peer | mic | order

def admitPartner (agreement : Option PartnerAgreement) (r : PartnerRequest)
    (_tenantHint : Option String) : Except PartnerError Tenant :=
  if r.size > 20480 then .error .size else
    match agreement with
    | none => .error .agreement
    | some a =>
      if a.id ≠ r.id then .error .agreement else
        match partnerTenant a.tenant with
        | none => .error .agreement
        | some tenant =>
          if ¬ partnerPeer a r then .error .peer
          else if r.claimedMic ≠ r.measuredMic then .error .mic
          else if r.orderValid then .ok tenant else .error .order

theorem partner_verified_binds_agreement (a : PartnerAgreement) (r : PartnerRequest)
    (hint : Option String) (t : Tenant) :
    admitPartner (some a) r hint = .ok t ↔
      r.size ≤ 20480 ∧ a.id = r.id ∧ partnerTenant a.tenant = some t ∧
        partnerPeer a r ∧ r.claimedMic = r.measuredMic ∧ r.orderValid = true := by
  constructor
  · intro accepted
    unfold admitPartner at accepted
    dsimp only at accepted
    split at accepted
    · cases accepted
    next size =>
      split at accepted
      · cases accepted
      next id =>
        cases tenant : partnerTenant a.tenant with
        | none => rw [tenant] at accepted; cases accepted
        | some bound =>
          rw [tenant] at accepted
          dsimp only at accepted
          split at accepted
          · cases accepted
          next peer =>
            split at accepted
            · cases accepted
            next mic =>
              split at accepted
              next valid =>
                cases Except.ok.inj accepted
                exact ⟨Nat.le_of_not_gt size, Decidable.not_not.mp id, rfl,
                  Decidable.not_not.mp peer, Decidable.not_not.mp mic, valid⟩
              · cases accepted
  · rintro ⟨size, id, tenant, peer, mic, valid⟩
    unfold admitPartner
    dsimp only
    rw [if_neg (Nat.not_lt_of_ge size), if_neg (not_not_intro id), tenant]
    dsimp only
    rw [if_neg (not_not_intro peer), if_neg (not_not_intro mic), if_pos valid]

theorem partner_hint_has_no_authority (agreement : Option PartnerAgreement) (r : PartnerRequest)
    (left right : Option String) :
    admitPartner agreement r left = admitPartner agreement r right := rfl

theorem partner_oversized_rejected (agreement : Option PartnerAgreement) (r : PartnerRequest)
    (hint : Option String) (over : 20480 < r.size) :
    admitPartner agreement r hint = .error .size := by
  unfold admitPartner
  rw [if_pos over]

inductive Receipt where
  | stored | duplicate | quarantined
  deriving DecidableEq

inductive ReceiptFailure where
  | invalid | oversized | internal
  deriving DecidableEq

def receiptResponse : Except ReceiptFailure (Receipt × Option String) → Nat × Option String
  | .ok (.stored, some mdn) | .ok (.duplicate, some mdn) => (200, some mdn)
  | .ok (.quarantined, none) => (409, none)
  | .error .invalid => (400, none)
  | .error .oversized => (413, none)
  | _ => (500, none)

theorem as2_positive_response_iff (result : Except ReceiptFailure (Receipt × Option String))
    (mdn : String) :
    receiptResponse result = (200, some mdn) ↔
      result = .ok (.stored, some mdn) ∨ result = .ok (.duplicate, some mdn) := by
  constructor
  · intro h
    cases result with
    | error e =>
      cases e
      all_goals
        first
        | exact False.elim ((by decide : (400 : Nat) ≠ 200) (congrArg Prod.fst h))
        | exact False.elim ((by decide : (413 : Nat) ≠ 200) (congrArg Prod.fst h))
        | exact False.elim ((by decide : (500 : Nat) ≠ 200) (congrArg Prod.fst h))
    | ok value =>
      obtain ⟨receipt, body⟩ := value
      cases body with
      | none =>
        cases receipt
        all_goals first
          | exact False.elim ((by decide : (409 : Nat) ≠ 200) (congrArg Prod.fst h))
          | exact False.elim ((by decide : (500 : Nat) ≠ 200) (congrArg Prod.fst h))
      | some body =>
        cases receipt with
        | stored =>
          have same : some body = some mdn := congrArg Prod.snd h
          rw [same]
          exact Or.inl rfl
        | duplicate =>
          have same : some body = some mdn := congrArg Prod.snd h
          rw [same]
          exact Or.inr rfl
        | quarantined =>
          exact False.elim ((by decide : (500 : Nat) ≠ 200) (congrArg Prod.fst h))
  · rintro (h | h) <;> rw [h] <;> rfl

theorem as2_quarantined_no_receipt (mdn : Option String) :
    (receiptResponse (.ok (.quarantined, mdn))).2 = none := by
  cases mdn <;> rfl

inductive MdnError where
  | wrongIdentity | invalidIdentifiers
  deriving DecidableEq

def mdnIdentifiers (sender originalId responseId : String) : Prop :=
  validAs2Id sender = true ∧ validMessageId originalId = true ∧
    validMessageId responseId = true ∧ responseId ≠ originalId

instance (sender originalId responseId : String) :
    Decidable (mdnIdentifiers sender originalId responseId) :=
  inferInstanceAs (Decidable (_ ∧ _))

def mdnHeaderValues (sender recipient responseId : String) : List String :=
  ["multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"edi-framework-signed\"",
    "1.0", "1.0", recipient, sender, responseId]

def mdnHeaders (boundTenant tenant : Tenant)
    (boundRecipient sender recipient originalId responseId : String) :
    Except MdnError (List String) :=
  if tenant = boundTenant ∧ recipient = boundRecipient then
    if mdnIdentifiers sender originalId responseId then
      .ok (mdnHeaderValues sender recipient responseId)
    else .error .invalidIdentifiers
  else .error .wrongIdentity

theorem as2_mdn_headers_iff (boundTenant tenant : Tenant)
    (boundRecipient sender recipient originalId responseId : String) (headers : List String) :
    mdnHeaders boundTenant tenant boundRecipient sender recipient originalId responseId = .ok headers ↔
      tenant = boundTenant ∧ recipient = boundRecipient ∧
        mdnIdentifiers sender originalId responseId ∧
        headers = mdnHeaderValues sender recipient responseId := by
  unfold mdnHeaders
  split
  · rename_i bound
    split
    · rename_i valid
      exact ⟨fun h => ⟨bound.1, bound.2, valid, (Except.ok.inj h).symm⟩,
        fun h => congrArg Except.ok h.2.2.2.symm⟩
    · rename_i invalid
      constructor
      · intro h; cases h
      · exact fun h => False.elim (invalid h.2.2.1)
  · rename_i unbound
    constructor
    · intro h; cases h
    · exact fun h => False.elim (unbound ⟨h.1, h.2.1⟩)

def mdnReport (recipient originalId mic : String) : String :=
  String.intercalate "\r\n" [
    "Content-Type: multipart/report; report-type=disposition-notification;",
    " boundary=\"edi-framework-report\"", "", "--edi-framework-report",
    "Content-Type: text/plain; charset=us-ascii", "",
    "EDI payload received and durably recorded.", "--edi-framework-report",
    "Content-Type: message/disposition-notification", "",
    "Reporting-UA: edi-framework",
    "Original-Recipient: rfc822; " ++ recipient, "Final-Recipient: rfc822; " ++ recipient,
    "Original-Message-ID: " ++ originalId,
    "Disposition: automatic-action/MDN-sent-automatically; processed",
    "Received-content-MIC: " ++ mic ++ ", sha-256", "", "--edi-framework-report--"
  ]

end LocalAdmission

open Lean LocalAdmission

private def bytesFromHex (source : String) : Option ByteArray :=
  let nibble := fun (c : Char) =>
    if c.isDigit then some (c.toNat - '0'.toNat)
    else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10) else none
  let rec loop (acc : ByteArray) : List Char → Option ByteArray
    | a :: b :: tail => do loop (acc.push (UInt8.ofNat ((← nibble a) * 16 + (← nibble b)))) tail
    | [] => some acc
    | [_] => none
  loop ByteArray.empty source.toList

private def tenantOf : String → Except String Tenant
  | "a" => .ok .a
  | "b" => .ok .b
  | _ => .error "invalid tenant vector"

private def oracle : List String → Except String Json
  | ["broker-in", partition, id, raw] => do
    let tenant ← tenantOf partition
    let some bytes := bytesFromHex raw | .error "invalid broker vector"
    return match decodeBroker tenant id bytes with
    | .ok key => toJson [tenant.role, key]
    | .error .invalid => toJson "invalid"
    | .error .foreignTenant => toJson "foreign"
  | ["broker-out", partition, key] => do
    let tenant ← tenantOf partition
    return toJson [brokerId tenant key, brokerBody tenant key]
  | ["as2-id", value] => .ok (toJson (validAs2Id value))
  | ["message-id", value] => .ok (toJson (validMessageId value))
  | ["as2-headers", route, headers] => do
    let route : Option Route ← Json.parse route >>= fromJson?
    let headers : Headers ← Json.parse headers >>= fromJson?
    return match admitAs2 route headers with
    | .error status => toJson status
    | .ok (.edifact, id) => toJson ["edifact", id]
    | .ok (.x12, id) => toJson ["x12", id]
  | ["as2-agreement", lookup, request, tenantHint] => do
    let a : Option PartnerAgreement ← Json.parse lookup >>= fromJson?
    let r : PartnerRequest ← Json.parse request >>= fromJson?
    let hint : Option String ← Json.parse tenantHint >>= fromJson?
    let negativeMdn := Json.arr #[toJson r.recipient, toJson r.sender, toJson r.messageId,
      toJson r.measuredMic, toJson false]
    return match admitPartner a r hint with
    | .ok tenant => toJson ["ok", tenant.role, r.id, r.measuredMic]
    | .error .size => toJson ["size"]
    | .error .agreement => toJson ["agreement"]
    | .error .peer => Json.arr #[toJson "peer", negativeMdn]
    | .error .mic => Json.arr #[toJson "mic", negativeMdn]
    | .error .order => toJson ["order"]
  | ["as2-receipt", kind, body] => do
    let mdn : Option String ← Json.parse body >>= fromJson?
    let result ← match kind with
      | "stored" => pure (.ok (.stored, mdn))
      | "duplicate" => pure (.ok (.duplicate, mdn))
      | "quarantined" => pure (.ok (.quarantined, mdn))
      | "invalid" => pure (.error .invalid)
      | "oversized" => pure (.error .oversized)
      | "internal" => pure (.error .internal)
      | _ => .error "invalid typed receipt vector"
    return toJson (receiptResponse result)
  | ["as2-mdn-headers", bound, tenant, boundRecipient, sender, recipient, originalId, responseId] => do
    let bound ← tenantOf bound
    let tenant ← tenantOf tenant
    return match mdnHeaders bound tenant boundRecipient sender recipient originalId responseId with
    | .ok headers => toJson headers
    | .error .wrongIdentity => toJson "wrong-identity"
    | .error .invalidIdentifiers => toJson "invalid"
  | ["as2-mdn-report", recipient, originalId, mic] =>
    .ok (toJson (mdnReport recipient originalId mic))
  | _ => .error "invalid admission vector"

def main (args : List String) : IO UInt32 := do
  for input in args do
    let params : List String ←
      match Json.parse input >>= fromJson? with
      | .ok result => pure result
      | .error error => IO.eprintln error; return 2
    match oracle params with
    | .ok response => IO.println response.compress
    | .error error => IO.eprintln error; return 2
  return 0
