import Tests.Harness

/-! Every way a document can be rejected, with the expected code and location. -/

namespace Tests
open ConfigGuard

/-- A valid document in which the given fields replace or extend the defaults. -/
private def document (fields : List (String × String)) : String :=
  let defaults := [("schemaVersion", "1"), ("name", "\"t\""), ("defaultAction", "\"deny\""),
    ("rules", "[]")]
  let kept := defaults.filter fun (k, _) => !fields.any (·.1 == k)
  "{" ++ ",".intercalate ((kept ++ fields).map fun (k, v) => s!"\"{k}\":{v}") ++ "}"

private def rule (fields : List (String × String)) : String :=
  let defaults := [("id", "\"r\""), ("action", "\"allow\""), ("protocol", "\"tcp\""),
    ("source", "\"any\""), ("destination", "\"any\"")]
  let kept := defaults.filter fun (k, _) => !fields.any (·.1 == k)
  "{" ++ ",".intercalate ((kept ++ fields).map fun (k, v) => s!"\"{k}\":{v}") ++ "}"

private def withRule (fields : List (String × String)) : String :=
  document [("rules", s!"[{rule fields}]")]

/-- A policy about both families. -/
private def withBoth (fields : List (String × String)) : String :=
  document [("families", "[\"ipv4\",\"ipv6\"]"), ("rules", s!"[{rule fields}]")]

private def many (n : Nat) (f : Nat → String) : String :=
  "[" ++ ",".intercalate ((List.range n).map f) ++ "]"

def rejected : TestM Unit := do
  let zone := "{\"name\":\"z\",\"trust\":\"trusted\",\"addresses\":\"10.0.0.0/8\"}"
  let cases : List (String × String × String) := [
    ("{", "unexpected_end", ""),
    ("[]", "missing_field", ""),
    (document [("schemaVersion", "2")], "unsupported_schema_version", "/schemaVersion"),
    (document [("schemaVersion", "\"1\"")], "unsupported_schema_version", "/schemaVersion"),
    (document [("extra", "1")], "unknown_field", ""),
    (document [("name", "5")], "wrong_type", "/name"),
    (document [("name", "\"\\u0000\"")], "control_character", "/name"),
    (document [("name", "\"" ++ "".pushn 'x' 121 ++ "\"")], "too_long", "/name"),
    (document [("partial", "0")], "wrong_type", "/partial"),
    (document [("defaultAction", "\"drop\"")], "invalid_value", "/defaultAction"),
    (document [("rules", "{}")], "wrong_type", "/rules"),
    (document [("rules", "[1]")], "wrong_type", "/rules/0"),
    (document [("rules", many 1001 fun i => rule [("id", s!"\"r{i}\"")])], "too_many_items", "/rules"),
    (document [("rules", many 2 fun _ => rule [])], "duplicate_id", "/rules/1/id"),
    (document [("rules", s!"[{rule [("id", "\"a\""), ("priority", "1")]},{rule []}]")],
      "missing_priority", "/rules/1"),
    (document [("rules", s!"[{rule [("id", "\"a\""), ("priority", "1")]},{rule [("priority", "1")]}]")],
      "duplicate_priority", "/rules/1/priority"),
    (document [("rules", many 1000 fun i => rule [("id", s!"\"r{i}\""),
      ("destinationPorts", "[1,3,5,7,9]")])], "too_complex", "/rules"),
    (document [("zones", s!"[{zone},{zone}]")], "duplicate_name", "/zones/1/name"),
    (document [("zones", "[{\"name\":\"z\",\"trust\":\"high\",\"addresses\":\"any\"}]")],
      "invalid_value", "/zones/0/trust"),
    (document [("zones", "[{\"name\":\"z\",\"trust\":\"trusted\",\"addresses\":[]}]")],
      "empty_list", "/zones/0/addresses"),
    (withRule [("id", "\"\"")], "invalid_identifier", "/rules/0/id"),
    (withRule [("id", "\"<img>\"")], "invalid_identifier", "/rules/0/id"),
    (withRule [("actoin", "\"deny\"")], "unknown_field", "/rules/0"),
    (withRule [("priority", "-1")], "invalid_value", "/rules/0/priority"),
    (withRule [("protocol", "\"sctp\"")], "invalid_value", "/rules/0/protocol"),
    (withRule [("protocol", "256")], "invalid_value", "/rules/0/protocol"),
    (withRule [("protocol", "\"9-7\"")], "invalid_value", "/rules/0/protocol"),
    (withRule [("protocol", "47"), ("destinationPorts", "80")], "ports_without_tcp_or_udp",
      "/rules/0"),
    (withRule [("conditional", "1")], "wrong_type", "/rules/0/conditional"),
    (withRule [("conditional", "true"), ("condition", "1")], "wrong_type", "/rules/0/condition"),
    (withRule [("condition", "\"x\"")], "condition_without_conditional", "/rules/0/condition"),
    (document [("invariants", s!"[{rule [("conditional", "true")]}]")], "unknown_field",
      "/invariants/0"),
    (withRule [("protocol", "[]")], "empty_list", "/rules/0/protocol"),
    (withRule [("source", "null")], "wrong_type", "/rules/0/source"),
    (withRule [("source", "\"zone:nope\"")], "unknown_zone", "/rules/0/source"),
    (withRule [("source", "\"example.com\"")], "invalid_address", "/rules/0/source"),
    (withRule [("source", "\"2001:db8::/32\"")], "undeclared_family", "/rules/0/source"),
    (withRule [("source", "\"::1-::2\"")], "undeclared_family", "/rules/0/source"),
    (document [("families", "\"ipv6\""), ("rules", s!"[{rule [("source", "\"10.0.0.1\"")]}]")],
      "undeclared_family", "/rules/0/source"),
    (document [("families", "[]")], "empty_list", "/families"),
    (document [("families", "\"ipv5\"")], "invalid_value", "/families"),
    (document [("families", "[\"ipv4\",6]")], "invalid_value", "/families/1"),
    (document [("families", "[\"ipv6\",\"ipv6\"]")], "duplicate_family", "/families"),
    (withBoth [("source", "\"10.0.0.1\""), ("destination", "\"::1\"")], "family_mismatch", "/rules/0"),
    (withBoth [("source", "[\"10.0.0.1\",\"10.0.0.2\"]"), ("destination", "\"::/0\"")],
      "family_mismatch", "/rules/0"),
    (withBoth [("source", "\"2001:db8::1/64\"")], "cidr_host_bits_set", "/rules/0/source"),
    (withBoth [("source", "\"::9-::1\"")], "inverted_range", "/rules/0/source"),
    (withBoth [("source", "\"10.0.0.1-::1\"")], "invalid_address", "/rules/0/source"),
    (withBoth [("source", "\"fe80::1%eth0\"")], "invalid_address", "/rules/0/source"),
    (withRule [("source", "[\"any\",\"10.0.0.1/24\"]")], "cidr_host_bits_set", "/rules/0/source/1"),
    (withRule [("source", "\"10.0.0.0/33\"")], "invalid_address", "/rules/0/source"),
    (withRule [("source", "\"10.0.0.0/08\"")], "invalid_address", "/rules/0/source"),
    (withRule [("source", "\"10.0.0.9-10.0.0.1\"")], "inverted_range", "/rules/0/source"),
    (withRule [("destinationPorts", "65536")], "invalid_port", "/rules/0/destinationPorts"),
    (withRule [("destinationPorts", "-1")], "invalid_port", "/rules/0/destinationPorts"),
    (withRule [("destinationPorts", "\"http\"")], "invalid_port", "/rules/0/destinationPorts"),
    (withRule [("destinationPorts", "\"90-80\"")], "inverted_range", "/rules/0/destinationPorts"),
    (withRule [("protocol", "\"icmp\""), ("destinationPorts", "80")], "ports_without_tcp_or_udp",
      "/rules/0"),
    (withRule [("protocol", "\"any\""), ("sourcePorts", "80")], "ports_without_tcp_or_udp",
      "/rules/0"),
    (withRule [("source", many 64 fun i => s!"\"10.0.0.{i}\""),
      ("destination", many 17 fun i => s!"\"10.0.0.{i}\"")], "too_complex", "/rules/0"),
    (document [("invariants", s!"[{rule []}]")], "unknown_field", "/invariants/0"),
    ("".pushn ' ' (Limits.bytes + 1), "document_too_large", "")]
  for (doc, code, path) in cases do
    let name := s!"{code} {path}"
    match readPolicy doc.toUTF8 with
    | .ok _ => check name false s!"accepted {doc.take 200}"
    | .error issues =>
      check name (issues.any fun i => i.code == code && i.path == path) (repr issues.toList |>.pretty)
  match readPolicy (document [("rules", many 60 fun _ => "1")]).toUTF8 with
  | .error issues => equal "the number of issues is limited" issues.size Limits.issues
  | .ok _ => check "the number of issues is limited" false

def accepted : TestM Unit := do
  let ids (doc : String) : List String :=
    match readPolicy doc.toUTF8 with
    | .ok p => p.rules.map (·.id)
    | .error issues => issues.toList.map (·.code)
  equal "no rules" (ids (document [])) []
  equal "listed order" (ids (document [("rules", many 3 fun i => rule [("id", s!"\"r{i}\"")])]))
    ["r0", "r1", "r2"]
  equal "priority order" (ids (document [("rules", s!"[{rule [("id", "\"c\""), ("priority", "30")]},\
    {rule [("id", "\"a\""), ("priority", "0")]},{rule [("id", "\"b\""), ("priority", "7")]}]")]))
    ["a", "b", "c"]
  let matcher (fields : List (String × String)) : Option Matcher :=
    match readPolicy (withRule fields).toUTF8 with
    | .ok { rules := [r], .. } => some r.matcher
    | _ => none
  let base : Matcher := {
    protocols := [⟨6, 6⟩], source := [⟨0, 4294967295⟩], destination := [⟨0, 4294967295⟩]
    sourcePorts := [⟨0, 65535⟩], destinationPorts := [⟨0, 65535⟩] }
  equal "defaults" (matcher []) (some base)
  equal "one address" (matcher [("source", "\"10.0.0.1\"")])
    (some { base with source := [⟨167772161, 167772161⟩] })
  equal "address range" (matcher [("source", "\"10.0.0.0-10.0.0.9\"")])
    (some { base with source := [⟨167772160, 167772169⟩] })
  equal "port forms" (matcher [("destinationPorts", "[0, 65535, \"80\", \"1-2\", \"any\"]")]) none
  equal "ports" (matcher [("destinationPorts", "[0, 65535, \"1-2\", \"any\"]")])
    (some { base with destinationPorts := [⟨0, 0⟩, ⟨65535, 65535⟩, ⟨1, 2⟩, ⟨0, 65535⟩] })
  equal "protocols" (matcher [("protocol", "[\"any\",\"icmp\"]")])
    (some { base with protocols := [⟨0, 255⟩, ⟨1, 1⟩] })
  equal "protocol numbers" (matcher [("protocol", "[47,\"7-16\"]")])
    (some { base with protocols := [⟨47, 47⟩, ⟨7, 16⟩] })
  let sources (families source : String) : Option (List Interval) :=
    match readPolicy (document [("families", families),
        ("rules", s!"[{rule [("source", source)]}]")]).toUTF8 with
    | .ok { rules := [r], .. } => some r.matcher.source
    | _ => none
  equal "any IPv4 address" (sources "[\"ipv4\"]" "\"any\"") (some [⟨0, 4294967295⟩])
  equal "any IPv6 address" (sources "\"ipv6\"" "\"any\"") (some [⟨firstIPv6, maxAddress⟩])
  equal "any address" (sources "[\"ipv6\",\"ipv4\"]" "\"any\"") (some [⟨0, maxAddress⟩])
  equal "addresses of both families" (sources "[\"ipv4\",\"ipv6\"]" "[\"0.0.0.0/0\",\"::1-::2\"]")
    (some [⟨0, 4294967295⟩, ⟨firstIPv6 + 1, firstIPv6 + 2⟩])
  equal "ICMP for IPv6" (matcher [("protocol", "\"icmpv6\"")]) (some { base with protocols := [⟨58, 58⟩] })
  let zone := "".pushn 'z' Limits.idLength
  equal "long zone name" ((readPolicy (document [
      ("zones", s!"[\{\"name\":\"{zone}\",\"trust\":\"trusted\",\"addresses\":\"any\"}]"),
      ("rules", s!"[{rule [("source", s!"\"zone:{zone}\"")]}]")]).toUTF8).toOption.isSome) true
  -- A rule that allows one family completely is worth a warning, even if the other is restricted.
  let broad (rules : List (String × String)) : List String :=
    match readPolicy (withBoth rules).toUTF8 with
    | .ok p => (analyze p).findings.filterMap fun f =>
        if f.code == "allow_everything" then some f.title else none
    | .error issues => issues.toList.map (·.code)
  equal "allows everything" (broad [("protocol", "\"any\"")]) ["Rule 'r' allows all traffic"]
  equal "allows one family" (broad [("protocol", "\"any\""), ("destination", "[\"::/0\",\"10.0.0.1\"]")])
    ["Rule 'r' allows all IPv6 traffic"]
  let conditional (value : String) : Option Bool :=
    match readPolicy (withRule [("conditional", value)]).toUTF8 with
    | .ok { rules := [r], .. } => some r.conditional
    | _ => none
  equal "conditional" (conditional "true") (some true)
  equal "not conditional" (conditional "false") (some false)
  let versions (text : String) : List (String × String) :=
    match readVersions text.toUTF8 with
    | .ok (a, b) => [(a.name, b.name)]
    | .error issues => issues.toList.map fun i => (i.code, i.path)
  let named (name : String) : String := document [("name", s!"\"{name}\"")]
  equal "versions" (versions s!"\{\"after\": {named "b"}, \"before\": {named "a"}}") [("a", "b")]
  equal "problems in versions"
    (versions s!"\{\"before\": {document [("rules", "1")]}, \"after\": {document [("name", "1")]}}")
    [("wrong_type", "/before/rules"), ("wrong_type", "/after/name")]
  equal "different families" (versions s!"\{\"before\": {named "a"}, \"after\": \
    {document [("families", "\"ipv6\"")]}}") [("different_families", "/after/families")]
  equal "missing version" (versions s!"\{\"before\": {named "a"}}") [("missing_field", "")]
  equal "large versions" (versions ("".pushn ' ' (Limits.comparisonBytes + 1)))
    [("document_too_large", "")]
  let advice (partially : String) : List Bool :=
    let rules := many 2 fun i => rule [("id", s!"\"r{i}\"")]
    match readPolicy (document [("partial", partially), ("rules", rules)]).toUTF8 with
    | .ok p => (analyze p).findings.filterMap fun f =>
        if f.kind = .defect then some ((f.remediation.splitOn "check first").length > 1) else none
    | .error _ => []
  equal "advice for a partial policy" (advice "true") [true]
  equal "advice for a complete policy" (advice "false") [false]

end Tests
