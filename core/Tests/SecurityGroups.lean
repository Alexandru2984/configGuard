import Tests.Golden
import Tests.Properties

/-!
The importer for AWS security groups. Reviewed output for a sample, every way a text can be rejected, the
meaning of single rules, and random groups compared with a direct reading of the rule of AWS: a packet is
allowed if any rule of any group allows it.
-/

namespace Tests
open ConfigGuard

private def web : String := "sg-0b1f3a5c7d9e20002"
private def database : String := "sg-0b1f3a5c7d9e20003"
private def admin : String := "sg-0b1f3a5c7d9e20004"

/-- The sample imports: name of the output and what to select. -/
private def samples : List (String × Import.Selection) := [
  ("web", {}),
  ("web-admin", { groups := [web, admin] }),
  ("web-ipv6", { family := some .ipv6 }),
  ("database-out", { groups := [database], chain := some "outbound" })]

def groupSamples (dir : System.FilePath) (update : Bool) : TestM Unit := do
  let compare (name : String) (json : Json) : TestM Unit := do
    let expected := dir / "aws" / "expected" / s!"{name}.json"
    let actual := json.render ++ "\n"
    if update then IO.FS.writeFile expected actual
    check s!"{name} matches {expected}"
      ((← expected.pathExists) && (← IO.FS.readFile expected) == actual)
  let text ← IO.FS.readFile (dir / "aws" / "security-groups.json")
  let lines := (text.splitOn "\n").toArray
  for (name, selection) in samples do
    match SecurityGroups.read text selection with
    | .error issues => check name false (repr issues |>.pretty)
    | .ok i =>
      compare name (Render.imported i)
      compare s!"{name}-report" (withoutWork (Render.report (analyze i.policy)))
      for (rule, line) in i.policy.rules.zip i.lines do
        -- The line has the source or destination, which the description names.
        let value := ((lines.getD (line - 1) "").splitOn "\"").getD 3 ""
        check s!"line {line} belongs to {rule.id} of {name}"
          (value.length > 3 && (rule.description.splitOn value).length > 1) rule.description

/-! ## Single rules -/

private def listing (groups : List String) : String :=
  s!"\{\"SecurityGroups\": [{", ".intercalate groups}]}"

private def group (id : String) (inbound : List String) (outbound : List String := []) : String :=
  s!"\{\"GroupId\": \"{id}\", \"GroupName\": \"name of {id}\", \"Description\": \"\", \"IpPermissions\": \
    [{", ".intercalate inbound}], \"IpPermissionsEgress\": [{", ".intercalate outbound}]}"

private def anywhere : String := "\"IpRanges\": [{\"CidrIp\": \"0.0.0.0/0\"}]"

private def tcp (ports peers : String) : String := s!"\{\"IpProtocol\": \"tcp\", {ports}, {peers}}"

private def ssh (peers : String) : String := tcp "\"FromPort\": 22, \"ToPort\": 22" peers

def groupsRejected : TestM Unit := do
  let one (rule : String) : String := listing ["\n" ++ group "sg-1" ["\n" ++ rule]]
  let cases : List (String × String × Option Nat) := [
    ("", "unexpected_end", some 1),
    ("{\"SecurityGroups\": [", "unexpected_end", some 1),
    ("{\"SecurityGroups\": [],\n \"SecurityGroups\": []}", "duplicate_key", some 2),
    ("[]", "no_security_groups", none),
    ("{\"SecurityGroupRules\": []}", "no_security_groups", none),
    ("{\"SecurityGroups\": {}}", "no_security_groups", none),
    (listing [], "no_security_groups", none),
    (listing ["\n{\"GroupName\": \"a\"}"], "invalid_group", some 2),
    (listing ["\n{\"GroupId\": \"sg-1\"}"], "invalid_group", some 2),
    (listing ["\n{\"GroupId\": \"\", \"GroupName\": \"a\"}"], "invalid_group", some 2),
    (listing [group "sg-1" [], "\n" ++ group "sg-1" []], "invalid_group", some 2),
    (listing ["\n{\"GroupId\": \"sg-1\", \"GroupName\": \"a\"}"], "invalid_group", some 2),
    (listing ["\n{\"GroupId\": \"sg-1\", \"GroupName\": \"a\", \"IpPermissions\": {}}"], "invalid_rule", some 2),
    (listing ["\n{\"GroupId\": \"sg-1\", \"GroupName\": \"a\", \"IpPermissions\": [1]}"], "invalid_rule", some 2),
    (one "{\"FromPort\": 1}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": 6}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"tcp\"}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"tcp\", \"FromPort\": 22}", "invalid_rule", some 3),
    (one (tcp "\"FromPort\": \"22\", \"ToPort\": 22" anywhere), "invalid_rule", some 3),
    (one (tcp "\"FromPort\": 23, \"ToPort\": 22" anywhere), "invalid_rule", some 3),
    (one (tcp "\"FromPort\": 0, \"ToPort\": 65536" anywhere), "invalid_rule", some 3),
    (one (tcp "\"FromPort\": -1, \"ToPort\": -1" anywhere), "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"icmp\"}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"icmp\", \"FromPort\": -1, \"ToPort\": 0}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"icmp\", \"FromPort\": 256, \"ToPort\": 0}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"icmpv6\", \"FromPort\": 128}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"256\"}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"-2\"}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"TCP\"}", "invalid_rule", some 3),
    (one "{\"IpProtocol\": \"-1\", \"Action\": \"deny\"}", "invalid_rule", some 3),
    (one (ssh "\"IpRanges\": {}"), "invalid_rule", some 3),
    (one (ssh "\"IpRanges\": [{}]"), "invalid_rule", some 3),
    (one (ssh "\"IpRanges\": [\n{\"CidrIp\": \"10.0.0.0/33\"}]"), "invalid_rule", some 4),
    (one (ssh "\"IpRanges\": [\n{\"CidrIp\": \"::/0\"}]"), "invalid_rule", some 4),
    (one (ssh "\"Ipv6Ranges\": [\n{\"CidrIpv6\": \"0.0.0.0/0\"}]"), "invalid_rule", some 4),
    (one (ssh "\"IpRanges\": [\n{\"CidrIp\": \"10.0.0.0/8\", \"Except\": \"10.0.0.1/32\"}]"), "invalid_rule", some 4),
    (one (ssh "\"UserIdGroupPairs\": [\n{\"GroupName\": \"a\"}]"), "invalid_rule", some 4),
    (one (ssh "\"PrefixListIds\": [\n{\"CidrIp\": \"10.0.0.0/8\"}]"), "invalid_rule", some 4),
    (String.ofList (List.replicate (Limits.bytes + 1) ' '), "document_too_large", none),
    (String.ofList (List.replicate 100000 '['), "nesting_too_deep", some 1)]
  for (text, code, line) in cases do
    match SecurityGroups.read text with
    | .ok _ => check s!"reject {text.take 80}" false "accepted"
    | .error issues =>
      equal s!"code for {text.take 200}" (issues.toList.map (·.code)) [code]
      equal s!"line for {text.take 200}" (issues.toList.map (·.line)) [line]
  let two := listing [group "sg-1" [ssh anywhere], group "sg-2" [ssh "\"IpRanges\": [{\"CidrIp\": \"x\"}]"]]
  let answer (selection : Import.Selection) : Option String :=
    match SecurityGroups.read two selection with
    | .ok _ => none
    | .error issues => issues[0]?.map (·.code)
  for (selection, code) in ([
      ({}, none), ({ groups := ["sg-1", "sg-1"] }, none), ({ groups := ["sg-3"] }, some "unknown_group"),
      ({ groups := ["sg-1", ""] }, some "unknown_group"),
      -- Rules of groups that are not chosen do not matter.
      ({ groups := ["sg-1", "sg-2"] }, some "invalid_rule"), ({ chain := some "outbound" }, none),
      ({ chain := some "forward" }, some "unknown_chain"),
      ({ groups := (List.range 17).map toString }, some "too_many_groups")] :
        List (Import.Selection × Option String)) do
    equal s!"answer to {repr selection}" (answer selection) code

def groupRules : TestM Unit := do
  let any := Matcher.everything .ipv4
  let any6 := Matcher.everything .ipv6
  let port (n : Nat) (m : Matcher) : Matcher :=
    { m with protocols := [⟨6, 6⟩], destinationPorts := [⟨n, n⟩] }
  let special : List Interval := [⟨0, 16777215⟩, ⟨167772160, 184549375⟩, ⟨1681915904, 1686110207⟩,
    ⟨2130706432, 2147483647⟩, ⟨2851995648, 2852061183⟩, ⟨2886729728, 2887778303⟩, ⟨3232235520, 3232301055⟩,
    ⟨3758096384, 4294967295⟩]
  let imported (rule : String) (selection : Import.Selection := {}) : List (Matcher × Bool × String) :=
    match SecurityGroups.read (listing [group "sg-1" [rule] [rule]]) selection with
    | .ok i => i.policy.rules.map fun r => (r.matcher, r.conditional, r.condition)
    | .error issues => [(any, true, repr issues.toList |>.pretty)]
  let all (protocol : String) : String := s!"\{\"IpProtocol\": \"{protocol}\", {anywhere}}"
  let cases : List (String × List (Matcher × Bool × String)) := [
    (all "-1", [(any, false, "")]),
    (ssh anywhere, [(port 22 any, false, "")]),
    (tcp "\"FromPort\": 0, \"ToPort\": 65535" anywhere, [({ any with protocols := [⟨6, 6⟩] }, false, "")]),
    (s!"\{\"IpProtocol\": \"17\", \"FromPort\": 53, \"ToPort\": 60, {anywhere}}",
      [({ any with protocols := [⟨17, 17⟩], destinationPorts := [⟨53, 60⟩] }, false, "")]),
    -- AWS ignores the ports of other protocols.
    (all "50", [({ any with protocols := [⟨50, 50⟩] }, false, "")]),
    (s!"\{\"IpProtocol\": \"132\", \"FromPort\": 5, \"ToPort\": 5, {anywhere}}",
      [({ any with protocols := [⟨132, 132⟩] }, false, "")]),
    (s!"\{\"IpProtocol\": \"icmp\", \"FromPort\": -1, \"ToPort\": -1, {anywhere}}",
      [({ any with protocols := [⟨1, 1⟩] }, false, "")]),
    (s!"\{\"IpProtocol\": \"icmp\", \"FromPort\": 8, \"ToPort\": -1, {anywhere}}",
      [({ any with protocols := [⟨1, 1⟩] }, true, "icmp type 8")]),
    (s!"\{\"IpProtocol\": \"icmp\", \"FromPort\": 3, \"ToPort\": 4, {anywhere}}",
      [({ any with protocols := [⟨1, 1⟩] }, true, "icmp type 3 code 4")]),
    (ssh "\"IpRanges\": [{\"CidrIp\": \"100.68.0.18/18\"}]",
      [({ port 22 any with source := [⟨1682178048, 1682194431⟩] }, false, "")]),
    (ssh "\"Ipv6Ranges\": [{\"CidrIpv6\": \"::/0\"}]", []),
    (ssh "\"UserIdGroupPairs\": [{\"GroupId\": \"sg-9\", \"UserId\": \"1\"}]",
      [({ port 22 any with source := special }, true, "sg-9")]),
    (ssh "\"PrefixListIds\": [{\"PrefixListId\": \"pl-9\"}]", [(port 22 any, true, "pl-9")]),
    ("{\"IpProtocol\": \"icmp\", \"FromPort\": 8, \"ToPort\": 0, \"PrefixListIds\": [{\"PrefixListId\": \"pl-9\"}]}",
      [({ any with protocols := [⟨1, 1⟩] }, true, "icmp type 8 code 0, pl-9")]),
    (ssh "\"IpRanges\": []", [])]
  for (rule, expected) in cases do equal rule (imported rule) expected
  let six : Import.Selection := { family := some .ipv6 }
  equal "IPv6 range" (imported (ssh "\"Ipv6Ranges\": [{\"CidrIpv6\": \"::1/128\"}]") six)
    [({ port 22 any6 with source := [⟨firstIPv6 + 1, firstIPv6 + 1⟩] }, false, "")]
  equal "IPv4 range for IPv6" (imported (all "-1") six) []
  equal "members have any IPv6 address"
    (imported (ssh "\"UserIdGroupPairs\": [{\"GroupId\": \"sg-9\"}]") six) [(port 22 any6, true, "sg-9")]
  equal "ICMPv6 without a type"
    (imported "{\"IpProtocol\": \"icmpv6\", \"Ipv6Ranges\": [{\"CidrIpv6\": \"::/0\"}]}" six)
    [({ any6 with protocols := [⟨58, 58⟩] }, false, "")]
  equal "outbound rules are about the destination"
    (imported (ssh "\"IpRanges\": [{\"CidrIp\": \"10.0.0.1/32\"}]") { chain := some "outbound" })
    [({ port 22 any with destination := [⟨167772161, 167772161⟩] }, false, "")]
  -- The example of the AWS documentation, in its order of fields.
  let documented := "{\"SecurityGroups\": [{\"IpPermissionsEgress\": [{\"IpProtocol\": \"-1\", \"IpRanges\": \
    [{\"CidrIp\": \"0.0.0.0/0\"}], \"UserIdGroupPairs\": [], \"PrefixListIds\": []}], \"Description\": \
    \"My security group\", \"Tags\": [{\"Value\": \"SG1\", \"Key\": \"Name\"}], \"IpPermissions\": \
    [{\"IpProtocol\": \"-1\", \"IpRanges\": [], \"UserIdGroupPairs\": [{\"UserId\": \"123456789012\", \
    \"GroupId\": \"sg-903004f8\"}], \"PrefixListIds\": []}, {\"PrefixListIds\": [], \"FromPort\": 22, \
    \"IpRanges\": [{\"Description\": \"Access from NY office\", \"CidrIp\": \"203.0.113.0/24\"}], \"ToPort\": 22, \
    \"IpProtocol\": \"tcp\", \"UserIdGroupPairs\": []}], \"GroupName\": \"MySecurityGroup\", \"VpcId\": \
    \"vpc-1a2b3c4d\", \"OwnerId\": \"123456789012\", \"GroupId\": \"sg-903004f8\"}]}"
  equal "documented example"
    ((SecurityGroups.read documented).toOption.map fun i => i.policy.rules.map fun r => (r.id, r.description))
    (some [("MySecurityGroup-2", "tcp 22 from 203.0.113.0/24: Access from NY office"),
      ("MySecurityGroup-1", "all traffic from sg-903004f8 (MySecurityGroup)")])
  let named (groups : List String) (selection : List String) : Option (List String) :=
    (SecurityGroups.read (listing groups) { groups := selection }).toOption.map fun i =>
      i.policy.rules.map (·.id)
  equal "groups with the same name" (named [(group "sg-1" [ssh anywhere]).replace "name of sg-1" "a",
    (group "sg-2" [ssh anywhere]).replace "name of sg-2" "a"] ["sg-2", "sg-1"]) (some ["sg-2-1", "sg-1-1"])
  equal "the first group with rules"
    ((SecurityGroups.read (listing [group "sg-1" [], group "sg-2" [ssh anywhere]])).toOption.map (·.groups))
    (some ["sg-2"])
  equal "a group without rules" (named [group "sg-1" []] []) (some [])
  equal "a large group" (named [group "sg-1" (List.replicate 1000 (ssh anywhere))] [] |>.map (·.length)) (some 1000)
  equal "too many rules" (named [group "sg-1" (List.replicate 1001 (ssh anywhere))] []) none

/-! ## Random groups -/

/-- One rule as text and as the test that it stands for. `known` tells whether unknown conditions hold. -/
private structure Allowed where
  fields : List (String × Json)
  test : (known : Bool) → Packet → Bool

private def randomPermission (inbound : Bool) : Gen (Json × Allowed) := do
  let tcp (lo hi : Nat) (p : Packet) : Bool :=
    p.protocol == 6 && lo ≤ p.destinationPort && p.destinationPort ≤ hi
  let ported (name : String) (lo hi : Int) : List (String × Json) :=
    [("IpProtocol", name), ("FromPort", .num lo), ("ToPort", .num hi)]
  let traffic : Allowed ← match ← pick 9 with
    | 0 => pure ⟨[("IpProtocol", "-1")], fun _ _ => true⟩
    | 1 => pure ⟨ported "tcp" 22 22, fun _ => tcp 22 22⟩
    | 2 => pure ⟨ported "tcp" 1 1023, fun _ => tcp 1 1023⟩
    | 3 => pure ⟨ported "tcp" 0 65535, fun _ p => p.protocol == 6⟩
    | 4 => pure ⟨ported "udp" 22 80, fun _ p =>
        p.protocol == 17 && 22 ≤ p.destinationPort && p.destinationPort ≤ 80⟩
    | 5 => pure ⟨ported "icmp" (-1) (-1), fun _ p => p.protocol == 1⟩
    | 6 => pure ⟨ported "icmp" 8 0, fun known p => p.protocol == 1 && known⟩
    | 7 => pure ⟨[("IpProtocol", "icmpv6")], fun _ p => p.protocol == 58⟩
    | _ => pure ⟨[("IpProtocol", "50")], fun _ p => p.protocol == 50⟩
  let peer (p : Packet) : Nat := if inbound then p.source else p.destination
  let doc := firstIPv6 + 0x20010db8 * 2 ^ 96
  let v4 (text : String) (lo hi : Nat) : String × String × String × (Bool → Nat → Bool) :=
    ("IpRanges", "CidrIp", text, fun _ a => lo ≤ a && a ≤ hi)
  let v6 (text : String) (lo hi : Nat) : String × String × String × (Bool → Nat → Bool) :=
    ("Ipv6Ranges", "CidrIpv6", text, fun _ a => lo ≤ a && a ≤ hi)
  let isPrivate (a : Nat) : Bool :=
    [0x0a000000 / 2 ^ 24].contains (a / 2 ^ 24) || a / 2 ^ 20 == 0xac1 || a / 2 ^ 16 == 0xc0a8 ||
      a / 2 ^ 22 == 0x64400000 / 2 ^ 22 || [0, 127].contains (a / 2 ^ 24) || a / 2 ^ 16 == 0xa9fe ||
      a / 2 ^ 29 == 7
  let options := [v4 "0.0.0.0/0" 0 0xffffffff, v4 "10.0.0.0/8" 0x0a000000 0x0affffff,
    v4 "10.0.0.1/32" 0x0a000001 0x0a000001, v4 "203.0.113.0/24" 0xcb007100 0xcb0071ff,
    v6 "::/0" firstIPv6 maxAddress, v6 "2001:db8::/32" doc (doc + 2 ^ 96 - 1),
    ("PrefixListIds", "PrefixListId", "pl-1", fun known _ => known),
    ("UserIdGroupPairs", "GroupId", "sg-0", fun known a => known && (a ≥ firstIPv6 || isPrivate a))]
  let chosen ← (List.range ((← pick 3) + 1)).mapM fun _ => return options[← pick options.length]!
  let lists := ["IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"].map fun list =>
    let entries := (chosen.filter (·.1 == list)).map fun (_, key, value, _) => Json.obj #[(key, value)]
    (list, Json.arr entries.toArray)
  let fields := traffic.fields ++ lists
  let turn ← pick fields.length
  let fields := fields.drop turn ++ fields.take turn
  let test (known : Bool) (p : Packet) : Bool :=
    traffic.test known p && chosen.any fun (_, _, _, test) => test known (peer p)
  return (.obj fields.toArray, { fields, test })

def randomGroups (seed count : Nat) : TestM Unit := do
  let mut gen := mkStdGen seed
  let mut conditional := 0
  let mut useless := 0
  for i in [0:count] do
    let make : Gen (Family × Bool × List (List (Json × Allowed)) × List Nat) := do
      let family ← choose [Family.ipv4, .ipv6]
      let inbound := (← pick 4) != 0
      let groups ← (List.range 3).mapM fun _ => do
        (List.range (← pick 4)).mapM fun _ => randomPermission inbound
      return (family, inbound, groups, ← choose [[0], [1], [0, 1], [2, 0], [2, 1, 0]])
    let ((family, inbound, groups, chosen), next) := make.run gen
    gen := next
    let json (n : Nat) (rules : List (Json × Allowed)) : Json :=
      let mine := Json.arr (rules.map (·.1)).toArray
      let other := Json.arr #[.obj #[("IpProtocol", "x")]]
      .obj #[("GroupId", s!"sg-{n}"), ("IpPermissions", if inbound then mine else other),
        ("GroupName", s!"g{n}"), ("IpPermissionsEgress", if inbound then other else mine)]
    let text := (Json.obj #[("SecurityGroups", .arr (groups.mapIdx json).toArray)]).render
    let name := s!"groups {seed}/{i}"
    let selection : Import.Selection := {
      family, chain := some (if inbound then "inbound" else "outbound")
      groups := chosen.map fun n => s!"sg-{n}" }
    match SecurityGroups.read text selection with
    | .error issues => check name false s!"{repr issues.toList}\n{text}"
    | .ok imported =>
      let list := imported.policy.rules
      match readPolicy (Export.policy imported.policy).render.toUTF8 with
      | .error issues => check s!"{name} document" false (repr issues.toList |>.pretty)
      | .ok p => check s!"{name} document" (p.rules == list && p.defaultAction == .deny && p.families == family.only)
      let rules := chosen.flatMap (groups.getD · [])
      let packets := cells family.only (Matcher.everything family.only :: list.map (·.matcher))
      -- Unknown conditions can only add traffic, so these two worlds are the extreme ones.
      let wrong := packets.find? fun p =>
        let can := rules.any (·.2.test true p)
        let must := rules.any (·.2.test false p)
        evaluate .deny (favoring .allow list) p != (if can then .allow else .deny) ||
          evaluate .deny (favoring .deny list) p != (if must then .allow else .deny)
      check s!"{name} decisions" wrong.isNone s!"{repr wrong}\n{text}"
      if list.any (·.conditional) then conditional := conditional + 1
      if (analyze imported.policy).rules.any (·.2 != .effective) then useless := useless + 1
  check s!"seed {seed} produces conditional and exact imports"
    (conditional * 5 ≥ count && (count - conditional) * 5 ≥ count) s!"{conditional} of {count}"
  check s!"seed {seed} produces rules that others cover" (useless * 5 ≥ count) s!"{useless} of {count}"

end Tests
