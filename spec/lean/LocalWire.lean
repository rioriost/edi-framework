import Lean.Data.Json

/- Executable contracts for the bounded order-v1 reference wire profiles in
   docs/admin/en/04-protocols-ai-and-release-governance.md §4.1.
   Proofs are about this model; the Rust trace independently compares public APIs. -/
namespace LocalWire

def maxBytes : Nat := 20480
def minQuantity : Int := -2147483648
def maxQuantity : Int := 2147483647
def minAmount : Int := -9223372036854775808
def maxAmount : Int := 9223372036854775807

inductive Rejection where
  | tooLarge | syntax | header | json | messageKey | orderId | quantity | unitPrice | currency | total
  deriving Repr, DecidableEq

structure Fields where
  message_key : String
  order_id : String
  quantity : Int
  unit_price_minor : Int
  currency : String
  deriving Repr, DecidableEq, Lean.FromJson

structure Order extends Fields where
  total_minor : Int
  deriving Repr, DecidableEq

private def charIn (lo hi c : Char) : Bool :=
  lo.toNat ≤ c.toNat && c.toNat ≤ hi.toNat

private def asciiDigits := charIn '0' '9'
private def asciiUpper := charIn 'A' 'Z'
private def asciiAlnum (c : Char) : Bool :=
  asciiDigits c || asciiUpper c || charIn 'a' 'z' c

def validKey (s : String) : Bool :=
  !s.isEmpty && s.utf8ByteSize ≤ 64 &&
    s.toList.all (fun c => asciiAlnum c || c == '-' || c == '_')

def validCurrency (s : String) : Bool :=
  s.utf8ByteSize == 3 && s.toList.all asciiUpper

def canonical (f : Fields) : Order :=
  { toFields := f, total_minor := f.quantity * f.unit_price_minor }

def normalize (f : Fields) : Except Rejection Order :=
  if validKey f.message_key = false then .error .messageKey
  else if validKey f.order_id = false then .error .orderId
  else if f.quantity ≤ 0 then .error .quantity
  else if f.unit_price_minor < 0 then .error .unitPrice
  else if validCurrency f.currency = false then .error .currency
  else if f.quantity > maxQuantity ∨ f.unit_price_minor > maxAmount then .error .json
  else if f.quantity * f.unit_price_minor > maxAmount then .error .total
  else .ok (canonical f)

abbrev CoreValid (f : Fields) : Prop :=
  validKey f.message_key = true ∧ validKey f.order_id = true ∧ ¬ f.quantity ≤ 0 ∧
    ¬ f.unit_price_minor < 0 ∧ validCurrency f.currency = true ∧
    ¬ f.quantity > maxQuantity ∧ ¬ f.unit_price_minor > maxAmount ∧
    ¬ f.quantity * f.unit_price_minor > maxAmount

private theorem true_of_not_false (b : Bool) (h : b ≠ false) : b = true := by
  cases b with
  | false => exact (h rfl).elim
  | true => rfl

theorem normalize_eq_ok_iff (f : Fields) (order : Order) :
    normalize f = .ok order ↔ CoreValid f ∧ order = canonical f := by
  unfold normalize
  split <;> rename_i hKey
  · exact ⟨(fun h => nomatch h), fun h => (Bool.noConfusion (hKey.symm.trans h.1.1))⟩
  split <;> rename_i hId
  · exact ⟨(fun h => nomatch h), fun h => (Bool.noConfusion (hId.symm.trans h.1.2.1))⟩
  split <;> rename_i hQty
  · exact ⟨(fun h => nomatch h), fun h => (h.1.2.2.1 hQty).elim⟩
  split <;> rename_i hPrice
  · exact ⟨(fun h => nomatch h), fun h => (h.1.2.2.2.1 hPrice).elim⟩
  split <;> rename_i hCurr
  · exact ⟨(fun h => nomatch h), fun h => (Bool.noConfusion (hCurr.symm.trans h.1.2.2.2.2.1))⟩
  split <;> rename_i hRanges
  · exact ⟨(fun h => nomatch h), fun h =>
      hRanges.elim
        (fun hq => (h.1.2.2.2.2.2.1 hq).elim)
        (fun hp => (h.1.2.2.2.2.2.2.1 hp).elim)⟩
  split <;> rename_i hTotal
  · exact ⟨(fun h => nomatch h), fun h => (h.1.2.2.2.2.2.2.2 hTotal).elim⟩
  · refine ⟨fun h => ⟨⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩,
        (Except.ok.inj h).symm⟩, fun h => congrArg Except.ok h.2.symm⟩
    · exact true_of_not_false _ hKey
    · exact true_of_not_false _ hId
    · exact hQty
    · exact hPrice
    · exact true_of_not_false _ hCurr
    · exact fun h => hRanges (Or.inl h)
    · exact fun h => hRanges (Or.inr h)
    · exact hTotal

private def require (valid : Bool) : Except Rejection Unit :=
  if valid then .ok () else .error .syntax

def orReject (o : Option α) (error : ε) : Except ε α :=
  match o with
  | some value => .ok value
  | none => .error error

private def asWire (o : Option α) : Except Rejection α :=
  orReject o .syntax

private def width (low high : Nat) (s : String) : Bool :=
  low ≤ s.utf8ByteSize && s.utf8ByteSize ≤ high

private def digits (s : String) : Bool :=
  !s.isEmpty && s.toList.all asciiDigits

private def decimalNat (s : String) : Option Nat :=
  if digits s then some (s.toList.foldl (fun n c => n * 10 + (c.toNat - 48)) 0)
  else none

private def fixedDigits (n : Nat) (s : String) : Bool := width n n s && digits s
private def fixedKey (low high : Nat) (s : String) : Bool := width low high s && validKey s

private def signedIn (low high : Int) (s : String) : Option Int := do
  let (negative, magnitude) := match s.toList with
    | '-' :: tail => (true, String.mk tail)
    | '+' :: tail => (false, String.mk tail)
    | _ => (false, s)
  let n ← decimalNat magnitude
  let value := if negative then -(Int.ofNat n) else Int.ofNat n
  if low ≤ value ∧ value ≤ high then some value else none

private def wireSpace (c : Char) : Bool :=
  c == ' ' || c == '\t' || c == '\r' || c == '\n'

private def leftTrim (s : String) : String :=
  String.mk (s.toList.dropWhile wireSpace)

def split (delim : Char) (s : String) : List String :=
  let (last, completed) := s.toList.foldl (fun (part, rest) c =>
    if c == delim then ([], String.mk part.reverse :: rest) else (c :: part, rest))
    ([], [])
  (String.mk last.reverse :: completed).reverse

def splitFrame (text : String) (delim : Char) (count : Nat) :
    Except Rejection (List String) := do
  let text := String.mk ((text.toList.reverse.dropWhile wireSpace).reverse)
  let parts := (split delim text).reverse
  let "" :: segments := parts | .error .syntax
  let segments := segments.reverse.map leftTrim
  require (segments.length == count && !(segments.any String.isEmpty))
  return segments

def enforceSize (size : Nat) (action : Unit → Except Rejection α) : Except Rejection α :=
  if size > maxBytes then .error .tooLarge else action ()

theorem enforceSize_over_limit {α : Type} (size : Nat) (action : Unit → Except Rejection α)
    (excess : maxBytes < size) : enforceSize size action = .error .tooLarge :=
  if_pos excess

def trailer (element : Char) (tag count reference last : String) : Bool :=
  decide (split element last = [tag, count, reference])

theorem trailer_eq_true_iff (element : Char) (tag count reference last : String) :
    trailer element tag count reference last = true ↔
      split element last = [tag, count, reference] :=
  ⟨of_decide_eq_true, decide_eq_true⟩

private def stripHead : List Char → List Char → Option (List Char)
  | [], input => some input
  | p :: ps, c :: cs => if p == c then stripHead ps cs else none
  | _ :: _, [] => none

private def prefixed (pre field : String) : Option String :=
  (stripHead pre.toList field.toList).map String.mk

private def suffixed (suffix field : String) : Option String :=
  (stripHead suffix.toList.reverse field.toList.reverse).map (fun cs => String.mk cs.reverse)

def edifactFields (segments : List String) : Except Rejection Fields := do
  let [unb, unh, bgm, cux, qty, pri, unt, unz] := segments | .error .syntax
  let ["UNB", "UNOA:3", sender, recipient, stamp, reference] := split '+' unb
    | .error .syntax
  let [date, time] := split ':' stamp | .error .syntax
  require (validKey sender && validKey recipient && validKey reference && digits date && digits time)
  let ["UNH", message, "ORDERS:D:96A:UN"] := split '+' unh | .error .syntax
  let ["BGM", "220", order, "9"] := split '+' bgm | .error .syntax
  let currency ← asWire ((prefixed "CUX+2:" cux).bind (suffixed ":9"))
  let quantity ← asWire ((prefixed "QTY+21:" qty).bind (signedIn minQuantity maxQuantity))
  let price ← asWire ((prefixed "PRI+AAA:" pri).bind (signedIn minAmount maxAmount))
  require (trailer '+' "UNT" "6" message unt && trailer '+' "UNZ" "1" reference unz)
  return ⟨message, order, quantity, price, currency⟩

def parseEdifactText (text : String) : Except Rejection Order := do
  let segments ← splitFrame text '\'' 8
  normalize (← edifactFields segments)

def parseEdifact (raw : ByteArray) : Except Rejection Order :=
  enforceSize raw.size fun _ => (asWire (String.fromUTF8? raw)).bind parseEdifactText

def x12Scale (currency : String) : Option Nat :=
  match currency with
  | "JPY" => some 0
  | "USD" | "EUR" | "GBP" | "CHF" | "CAD" | "AUD" | "SGD" => some 2
  | _ => none

def scaledMinor (scale units fractionalDigits fraction : Nat) : Nat :=
  units * 10 ^ scale + fraction * 10 ^ (scale - fractionalDigits)

def exactMinor (scale units fractionalDigits fraction : Nat) : Option Nat :=
  if fractionalDigits ≤ scale ∧
      (scaledMinor scale units fractionalDigits fraction : Int) ≤ maxAmount
  then some (scaledMinor scale units fractionalDigits fraction)
  else none

theorem exactMinor_eq_some_iff (scale units fractionalDigits fraction result : Nat) :
    exactMinor scale units fractionalDigits fraction = some result ↔
      fractionalDigits ≤ scale ∧
      (result : Int) ≤ maxAmount ∧
      result = units * 10 ^ scale + fraction * 10 ^ (scale - fractionalDigits) := by
  unfold exactMinor
  by_cases h : fractionalDigits ≤ scale ∧
      (scaledMinor scale units fractionalDigits fraction : Int) ≤ maxAmount
  · rw [if_pos h]
    constructor
    · intro eq
      have value := (Option.some.inj eq).symm
      exact ⟨h.1, value ▸ h.2, value⟩
    · intro eq
      exact congrArg some eq.2.2.symm
  · rw [if_neg h]
    refine ⟨(fun eq => nomatch eq), fun eq => h ⟨eq.1, ?_⟩ |>.elim⟩
    have same : result = scaledMinor scale units fractionalDigits fraction := eq.2.2
    rw [← same]
    exact eq.2.1

def x12Price (currency field : String) : Option Int := do
  let scale ← x12Scale currency
  match split '.' field with
  | [whole] => return Int.ofNat (← exactMinor scale (← decimalNat whole) 0 0)
  | [whole, fraction] =>
    return Int.ofNat (← exactMinor scale (← decimalNat whole) fraction.utf8ByteSize
      (← decimalNat fraction))
  | _ => none

inductive Version where
  | v4010 | v5010
  deriving Repr, DecidableEq

private def punctuation (s : String) : Bool :=
  match s.toList with
  | [c] => charIn '!' '~' c && !asciiAlnum c
  | _ => false

private def x12Version (isa repetition component : String) : Option Version :=
  match isa, repetition with
  | "00401", "U" => some .v4010
  | "00501", sep =>
    if punctuation sep && sep != component then some .v5010 else none
  | _, _ => none

private def groupVersion : Version → String
  | .v4010 => "004010"
  | .v5010 => "005010"

private def rightTrimSpace (s : String) : String :=
  String.mk ((s.toList.reverse.dropWhile (· == ' ')).reverse)

private def isaParty (qualifier padded : String) : Bool :=
  width 2 2 qualifier && qualifier.toList.all asciiAlnum &&
    width 15 15 padded && validKey (rightTrimSpace padded)

private def x12Isa (isa : String) : Except Rejection (Version × String) := do
  let ["ISA", "00", "          ", "00", "          ", senderQ, sender, recipientQ, recipient,
      date, time, repetition, version, control, ack, use, component] := split '*' isa
    | .error .syntax
  require (width 105 105 isa && isaParty senderQ sender && isaParty recipientQ recipient &&
    fixedDigits 6 date && fixedDigits 4 time && fixedDigits 9 control &&
    (ack == "0" || ack == "1") && (use == "P" || use == "T") && punctuation component)
  return (← asWire (x12Version version repetition component), control)

private def x12Gs (version : Version) (gs : String) : Except Rejection String := do
  let ["GS", "PO", sender, recipient, date, time, control, "X", release] := split '*' gs
    | .error .syntax
  require (fixedKey 2 15 sender && fixedKey 2 15 recipient && fixedDigits 8 date &&
    [4, 6, 7, 8].contains time.utf8ByteSize && digits time &&
    width 1 9 control && digits control && release == groupVersion version)
  return control

private def x12St (version : Version) (st : String) : Except Rejection String := do
  let key ← match split '*' st with
    | ["ST", "850", key] => .ok key
    | ["ST", "850", key, implVersion] =>
      if version = .v5010 ∧ implVersion = "005010" then .ok key else .error .syntax
    | _ => .error .syntax
  require (fixedKey 4 9 key)
  return key

def x12Fields (segments : List String) : Except Rejection Fields := do
  let [isa, gs, st, beg, cur, po1, "CTT*1", se, ge, iea] := segments | .error .syntax
  let (version, interchange) ← x12Isa isa
  let group ← x12Gs version gs
  let key ← x12St version st
  let ["BEG", "00", "SA", order, "", date] := split '*' beg | .error .syntax
  require (fixedDigits 8 date)
  let ["CUR", "BY", currency] := split '*' cur | .error .syntax
  let ["PO1", "1", quantity, "EA", price] := split '*' po1 | .error .syntax
  let quantity ← asWire (signedIn minQuantity maxQuantity quantity)
  let price ← asWire (x12Price currency price)
  require (trailer '*' "SE" "6" key se && trailer '*' "GE" "1" group ge &&
    trailer '*' "IEA" "1" interchange iea)
  return ⟨key, order, quantity, price, currency⟩

def parseX12Text (text : String) : Except Rejection Order := do
  let segments ← splitFrame text '~' 10
  normalize (← x12Fields segments)

def parseX12 (raw : ByteArray) : Except Rejection Order :=
  enforceSize raw.size fun _ => (asWire (String.fromUTF8? raw)).bind parseX12Text

def parseDetected (raw : ByteArray) : Except Rejection Order :=
  enforceSize raw.size fun _ =>
    -- Byte dispatch recognizes form feed, but the wire parsers' whitespace rules do not.
    let first := raw.data.toList.dropWhile (fun b => b == 32 || b == 9 || b == 10 || b == 12 || b == 13)
    match first with
    | 85 :: 78 :: 66 :: 43 :: _ => parseEdifact raw
    | 73 :: 83 :: 65 :: 42 :: _ => parseX12 raw
    | _ => .error .header

private theorem normalize_bound (mapped : Except Rejection Fields) (order : Order)
    (h : mapped.bind normalize = .ok order) :
    ∃ f, mapped = .ok f ∧ CoreValid f ∧ order = canonical f := by
  cases mapped with
  | error e => cases h
  | ok fields => exact ⟨fields, rfl, (normalize_eq_ok_iff fields order).mp h⟩

theorem parseEdifact_refines_order (text : String) (order : Order)
    (h : parseEdifactText text = .ok order) :
    ∃ segments f, splitFrame text '\'' 8 = .ok segments ∧ edifactFields segments = .ok f ∧
      CoreValid f ∧ order = canonical f := by
  unfold parseEdifactText at h
  cases frameRaw : splitFrame text '\'' 8 with
  | error e => rw [frameRaw] at h; cases h
  | ok segments =>
    rw [frameRaw] at h
    obtain ⟨f, fields, normalized⟩ := normalize_bound (edifactFields segments) order h
    exact ⟨segments, f, rfl, fields, normalized⟩

theorem parseX12_refines_order (text : String) (order : Order)
    (h : parseX12Text text = .ok order) :
    ∃ segments f, splitFrame text '~' 10 = .ok segments ∧ x12Fields segments = .ok f ∧
      CoreValid f ∧ order = canonical f := by
  unfold parseX12Text at h
  cases frameRaw : splitFrame text '~' 10 with
  | error e => rw [frameRaw] at h; cases h
  | ok segments =>
    rw [frameRaw] at h
    obtain ⟨f, fields, normalized⟩ := normalize_bound (x12Fields segments) order h
    exact ⟨segments, f, rfl, fields, normalized⟩

def spaces (n : Nat) : String := String.mk (List.replicate n ' ')

def padWire (body : String) (target : Nat) : Except Rejection String :=
  if target > maxBytes then .error .tooLarge
  else if target < body.utf8ByteSize then .error .syntax
  else .ok (body ++ spaces (target - body.utf8ByteSize))

theorem padWire_eq_ok_iff (body wire : String) (target : Nat) :
    padWire body target = .ok wire ↔
      body.utf8ByteSize ≤ target ∧ target ≤ maxBytes ∧
      wire = body ++ spaces (target - body.utf8ByteSize) := by
  unfold padWire
  by_cases huge : maxBytes < target
  · rw [if_pos huge]
    exact ⟨(fun eq => nomatch eq), fun h => (Nat.not_lt_of_ge h.2.1 huge).elim⟩
  · rw [if_neg huge]
    by_cases small : target < body.utf8ByteSize
    · rw [if_pos small]
      exact ⟨(fun eq => nomatch eq), fun h => (Nat.not_lt_of_ge h.1 small).elim⟩
    · rw [if_neg small]
      exact ⟨fun eq => ⟨Nat.le_of_not_lt small, Nat.le_of_not_lt huge, (Except.ok.inj eq).symm⟩,
        fun h => congrArg Except.ok h.2.2.symm⟩

private def padded (body : String) (pad : Option Nat) : Except Rejection String :=
  padWire body (pad.getD body.utf8ByteSize)

def checkOutbound (f : Fields) (total : Int) : Except Rejection Unit :=
  match normalize f with
  | .error _ => .error .syntax
  | .ok order => if order.total_minor = total then .ok () else .error .syntax

theorem checkOutbound_eq_ok_iff (f : Fields) (total : Int) :
    checkOutbound f total = .ok () ↔
      CoreValid f ∧ total = f.quantity * f.unit_price_minor := by
  unfold checkOutbound
  cases normalized : normalize f with
  | error e =>
    constructor
    · intro impossible; cases impossible
    · intro accepted
      have valid := (normalize_eq_ok_iff f (canonical f)).mpr ⟨accepted.1, rfl⟩
      rw [normalized] at valid
      cases valid
  | ok order =>
    obtain ⟨valid, rfl⟩ := (normalize_eq_ok_iff f order).mp normalized
    change (if (canonical f).total_minor = total then Except.ok () else
      Except.error Rejection.syntax) = Except.ok () ↔ _
    by_cases exactTotal : (canonical f).total_minor = total
    · rw [if_pos exactTotal]
      exact ⟨fun _ => ⟨valid, exactTotal.symm⟩, fun _ => rfl⟩
    · rw [if_neg exactTotal]
      exact ⟨(fun h => nomatch h), fun h => (exactTotal h.2.symm).elim⟩

structure EdifactEnvelope where
  sender : String
  recipient : String
  reference : String
  deriving Lean.FromJson

def formatEdifact (e : EdifactEnvelope) (f : Fields) (total : Int) (pad : Option Nat) :
    Except Rejection String := do
  require (validKey e.sender && validKey e.recipient && validKey e.reference)
  checkOutbound f total
  padded (String.intercalate "'\n"
    [s!"UNB+UNOA:3+{e.sender}+{e.recipient}+261206:1200+{e.reference}",
     s!"UNH+{f.message_key}+ORDERS:D:96A:UN", s!"BGM+220+{f.order_id}+9",
     s!"CUX+2:{f.currency}:9", s!"QTY+21:{f.quantity}", s!"PRI+AAA:{f.unit_price_minor}",
     s!"UNT+6+{f.message_key}", s!"UNZ+1+{e.reference}'"]) pad

structure X12Envelope where
  v5010 : Bool
  interchange_sender : String
  interchange_recipient : String
  interchange_control : String
  group_sender : String
  group_recipient : String
  group_control : String
  date : String
  time : String
  deriving Lean.FromJson

def defaultX12Envelope (sender recipient control : String) : X12Envelope :=
  ⟨false, sender, recipient, control, sender, recipient, control, "20261206", "1200"⟩

private def priceText (scale : Nat) (price : Int) : String :=
  if scale = 0 then toString price
  else
    let digits := toString (price % 100)
    s!"{price / 100}.{String.mk (List.replicate (2 - digits.length) '0')}{digits}"

private def padIsa (id : String) : String := id ++ spaces (15 - id.length)

def formatX12 (e : X12Envelope) (f : Fields) (total : Int) (pad : Option Nat) :
    Except Rejection String := do
  require (fixedKey 1 15 e.interchange_sender && fixedKey 1 15 e.interchange_recipient &&
    fixedDigits 9 e.interchange_control && fixedKey 2 15 e.group_sender &&
    fixedKey 2 15 e.group_recipient && width 1 9 e.group_control && digits e.group_control &&
    fixedDigits 8 e.date && fixedDigits 4 e.time && fixedKey 4 9 f.message_key)
  checkOutbound f total
  let scale ← asWire (x12Scale f.currency)
  let version : Version := if e.v5010 then .v5010 else .v4010
  let isaRelease := if e.v5010 then "^*00501" else "U*00401"
  let isaDate := e.date.drop 2
  let sender := padIsa e.interchange_sender
  let recipient := padIsa e.interchange_recipient
  padded (String.intercalate "~\n"
    [s!"ISA*00*          *00*          *ZZ*{sender}*ZZ*{recipient}*{isaDate}*{e.time}*{isaRelease}*{e.interchange_control}*0*P*>",
     s!"GS*PO*{e.group_sender}*{e.group_recipient}*{e.date}*{e.time}*{e.group_control}*X*{groupVersion version}",
     s!"ST*850*{f.message_key}", s!"BEG*00*SA*{f.order_id}**{e.date}", s!"CUR*BY*{f.currency}",
     s!"PO1*1*{f.quantity}*EA*{priceText scale f.unit_price_minor}", "CTT*1",
     s!"SE*6*{f.message_key}", s!"GE*1*{e.group_control}", s!"IEA*1*{e.interchange_control}~"]) pad

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def hexQuad : Parser Nat := do
  let a ← Lean.Json.Parser.hexChar
  let b ← Lean.Json.Parser.hexChar
  let c ← Lean.Json.Parser.hexChar
  let d ← Lean.Json.Parser.hexChar
  return a * 4096 + b * 256 + c * 16 + d

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def jsonEscape : Parser Char := do
  if (← peek!) != 'u' then Lean.Json.Parser.escapedChar
  else
    skip
    let code ← hexQuad
    if 0xd800 ≤ code ∧ code < 0xdc00 then
      skipString "\\u"
      let low ← hexQuad
      if 0xdc00 ≤ low ∧ low < 0xe000 then
        return Char.ofNat (0x10000 + (code - 0xd800) * 1024 + (low - 0xdc00))
      else fail "expected low surrogate"
    else if 0xdc00 ≤ code ∧ code < 0xe000 then fail "unexpected low surrogate"
    else return Char.ofNat code

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def jsonString : Parser String := do
  skipChar '"'
  let value ← manyChars (do
    let c ← satisfy (fun c => c != '"')
    if c == '\\' then jsonEscape
    else if c.toNat ≥ 0x20 then return c
    else fail "unescaped control byte")
  skipChar '"'
  return value

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def jsonInteger (low high : Int) : Parser Int := do
  let negative := (← peek!) == '-'
  if negative then skip
  let lexeme ← manyChars (satisfy Char.isDigit)
  if lexeme.isEmpty || (lexeme.startsWith "0" && (lexeme.length != 1 || negative)) then
    fail "expected integer lexeme"
  match signedIn low high (if negative then "-" ++ lexeme else lexeme) with
  | some number => return number
  | none => fail "out-of-range integer"

private structure OrderMembers where
  key : Option String := none
  id : Option String := none
  qty : Option Int := none
  price : Option Int := none
  currency : Option String := none

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def jsonMember (members : OrderMembers) : Parser OrderMembers := do
  let name ← jsonString
  ws
  skipChar ':'
  ws
  match name with
  | "message_key" =>
    if members.key.isSome then fail "duplicate message key"
    else return { members with key := some (← jsonString) }
  | "order_id" =>
    if members.id.isSome then fail "duplicate order ID"
    else return { members with id := some (← jsonString) }
  | "quantity" =>
    if members.qty.isSome then fail "duplicate quantity"
    else return { members with qty := some (← jsonInteger minQuantity maxQuantity) }
  | "unit_price_minor" =>
    if members.price.isSome then fail "duplicate unit price"
    else return { members with price := some (← jsonInteger minAmount maxAmount) }
  | "currency" =>
    if members.currency.isSome then fail "duplicate currency"
    else return { members with currency := some (← jsonString) }
  | _ => fail "unexpected order member"

open Std.Internal.Parsec Std.Internal.Parsec.String in
private def jsonFields : Parser Fields := do
  ws
  skipChar '{'
  let mut members : OrderMembers := {}
  for i in [0:5] do
    ws
    if i != 0 then skipChar ','; ws
    members ← jsonMember members
    ws
  skipChar '}'
  ws
  eof
  match members with
  | ⟨some key, some id, some quantity, some price, some currency⟩ =>
    return ⟨key, id, quantity, price, currency⟩
  | _ => fail "missing order member"

def parseJsonOrder (raw : ByteArray) : Except Rejection Order :=
  enforceSize raw.size fun _ => do
    let s ← orReject (String.fromUTF8? raw) .json
    let fields ← (Std.Internal.Parsec.String.Parser.run jsonFields s).mapError (fun _ => .json)
    normalize fields

end LocalWire

open LocalWire Lean

private def hexNibble (c : Char) : Option Nat :=
  if c.isDigit then some (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then some (c.toNat - 'a'.toNat + 10)
  else none

private def hexBytes (cs : List Char) (bytes : ByteArray := ByteArray.empty) : Option ByteArray :=
  match cs with
  | [] => some bytes
  | a :: b :: tail => do
    let value := (← hexNibble a) * 16 + (← hexNibble b)
    hexBytes tail (bytes.push (UInt8.ofNat value))
  | [_] => none

private def rejectionName : Rejection → String
  | .tooLarge => "size"
  | .syntax => "syntax"
  | .header => "header"
  | .json => "json"
  | .messageKey => "message_key"
  | .orderId => "order_id"
  | .quantity => "quantity"
  | .unitPrice => "unit_price"
  | .currency => "currency"
  | .total => "total"

private def resultJson (encode : α → Json) : Except Rejection α → Json
  | .ok value => Json.arr #[toJson "ok", encode value]
  | .error error => Json.arr #[toJson (rejectionName error)]

private def orderJson (order : Order) : Json :=
  Json.arr #[toJson order.message_key, toJson order.order_id, toJson order.quantity,
    toJson order.unit_price_minor, toJson order.total_minor, toJson order.currency,
    toJson (String.intercalate "," [
      "{\"message_key\":" ++ (toJson order.message_key).compress,
      "\"order_id\":" ++ (toJson order.order_id).compress,
      s!"\"quantity\":{order.quantity}", s!"\"unit_price_minor\":{order.unit_price_minor}",
      s!"\"total_minor\":{order.total_minor}", "\"currency\":" ++ (toJson order.currency).compress ++ "}"])]

private structure FormatInput (Envelope : Type) where
  envelope : Envelope
  fields : Fields
  total : Int
  pad : Option Nat
  deriving FromJson

private def decodeFormat (body : String) (Envelope : Type) [FromJson Envelope] :
    Except String (FormatInput Envelope) :=
  Json.parse body >>= fromJson?

private def oracle (command body : String) : Except String Json := do
  match command with
  | "ed" | "x12" | "auto" | "json" | "key" =>
    let bytes ← orReject (hexBytes body.toList) "invalid wire vector"
    if command == "key" then
      let key ← orReject (String.fromUTF8? bytes) "invalid key vector"
      return toJson (validKey key)
    else
      let result := if command == "ed" then parseEdifact bytes
        else if command == "x12" then parseX12 bytes
        else if command == "auto" then parseDetected bytes else parseJsonOrder bytes
      return resultJson orderJson result
  | "ed-out" =>
    let input ← decodeFormat body EdifactEnvelope
    return resultJson toJson (formatEdifact input.envelope input.fields input.total input.pad)
  | "x12-out" | "x12-default" =>
    let input ← decodeFormat body X12Envelope
    let e := input.envelope
    let envelope := if command == "x12-default" then
      defaultX12Envelope e.interchange_sender e.interchange_recipient e.interchange_control else e
    return resultJson toJson (formatX12 envelope input.fields input.total input.pad)
  | _ => .error "unknown wire oracle operation"

def main : IO UInt32 := do
  let input ← IO.getStdin
  let output ← IO.getStdout
  repeat
    let line ← input.getLine
    if line.isEmpty then return 0
    let [command, body] := (line.dropRight 1).splitOn "\t"
      | IO.eprintln "expected command and payload"; return 2
    match oracle command body with
    | .ok response => output.putStrLn response.compress
    | .error problem => IO.eprintln problem; return 2
  return 0
