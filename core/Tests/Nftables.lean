import Tests.Golden

/-!
The nftables importer. Reviewed output for the sample rule sets, every way a text can be rejected, the
meaning of single rules, and inputs that are made to take long.

`fixtures/nftables/kernel.json` has random rule sets as `nft` prints them, with what a Linux kernel did
with packets under these rules. `Tests/kernel` has the program that asks it.
-/

namespace Tests
open ConfigGuard

/-- The sample imports: name of the output, name of the rule set and what to select. -/
private def samples : List (String × String × Import.Selection) := [
  ("server", "server", {}),
  ("server-ipv6", "server", { family := some .ipv6 }),
  ("docker", "docker", {}),
  ("docker-out", "docker", { input := some "docker0", output := some "eth0" })]

def nftablesSamples (dir : System.FilePath) (update : Bool) : TestM Unit := do
  let compare (name : String) (json : Json) : TestM Unit := do
    let expected := dir / "nftables" / "expected" / s!"{name}.json"
    let actual := json.render ++ "\n"
    if update then IO.FS.writeFile expected actual
    check s!"{name} matches {expected}"
      ((← expected.pathExists) && (← IO.FS.readFile expected) == actual)
  for (name, source, selection) in samples do
    match Nftables.read (← IO.FS.readFile (dir / "nftables" / s!"{source}.nft")) selection with
    | .error issues => check name false (repr issues |>.pretty)
    | .ok i =>
      compare name (Render.imported i)
      compare s!"{name}-report" (withoutWork (Render.report (analyze i.policy)))

/-! ## Single rules -/

/-- A chain at the hook `input` in line 8 and rules from line 9 on. -/
private def input (rules : List String) : String :=
  "\n".intercalate (["table inet t {",
    "set nets { type ipv4_addr; flags interval; elements = { 10.0.0.0/8, 192.0.2.1 } }",
    "set seen { type ipv4_addr; flags dynamic,timeout; }",
    "set pairs { type ipv4_addr . inet_service; elements = { 10.0.0.1 . 22, 10.0.0.2 . 80 } }",
    "map ports { type inet_service : verdict; elements = { 22 : accept, 80 : drop } }",
    "map calls { type inet_service : verdict; flags timeout; }",
    "chain own { drop; }",
    "chain c { type filter hook input priority filter; policy drop;"] ++ rules ++ ["}", "}", ""])

def nftablesRejected : TestM Unit := do
  let cases : List (String × String × Option Nat) := [
    ("", "no_filter_chain", none),
    ("table inet t {\n}", "no_filter_chain", none),
    ("table inet t { chain c { accept; }; }", "no_filter_chain", none),
    ("table ip t { chain c { type nat hook output priority 0; policy accept; }; }", "no_filter_chain", none),
    ("table bridge t { chain c { type filter hook input priority 0; policy drop; }; }", "no_filter_chain", none),
    ("table ip t { flags dormant; chain c { type filter hook input priority 0; policy drop; }; }",
      "no_filter_chain", none),
    ("{\"nftables\": []}", "unknown_line", some 1),
    ("*filter\n:INPUT DROP", "unknown_line", some 1),
    ("define wan = eth0\n" ++ input [], "unknown_line", some 1),
    ("include \"/etc/nftables.d/*.nft\"\n" ++ input [], "unknown_line", some 1),
    ("add rule inet t c accept", "unknown_line", some 1),
    (input [] ++ "flush ruleset", "unknown_line", some 11),
    (input [] ++ "}", "unknown_line", some 11),
    ("table inet t {\npolicy drop\n}", "unknown_line", some 2),
    ("table inet t {\nchain c {\npolicy drop\n}\n}", "unknown_line", some 3),
    ("table inet t {\nchain c { accept \\ drop\n}\n}", "unknown_line", some 2),
    ("table inet t {\nchain c {\naccept", "unterminated_block", some 3),
    (input ["tcp dport { 22, 80 accept"], "unterminated_block", some 12),
    (input ["accept comment \"open"], "unterminated_string", some 9),
    ("table inet t {\nchain c {\ntype filter hook input priority soon\n}\n}", "invalid_hook", some 3),
    ("table inet t {\nchain c {\ntype filter hook input priority 0\npolicy reject\n}\n}",
      "invalid_policy", some 4),
    (input [] ++ "table inet t {\n}", "duplicate_table", some 12),
    ("table inet t {\nchain c {\n}\nchain c {\n}\n}", "duplicate_chain", some 5),
    (input ["jump other"], "unknown_chain", some 9),
    (input ["tcp dport vmap { 22 : jump other }"], "unknown_chain", some 9),
    (input ["jump c"], "invalid_target", some 9),
    ("table inet t {\nchain a {\njump b\n}\nchain b {\ngoto a\n}\nchain c {\n" ++
      "type filter hook input priority 0\njump a\n}\n}", "chain_loop", some 6),
    (input ["ip saddr 1.1.1.1 # handle 4", "counter # xt_unknown"], "hidden_text", some 10),
    (input ["ip saddr example.com accept"], "invalid_rule", some 9),
    (input ["ip saddr ::1 accept"], "invalid_rule", some 9),
    (input ["ip saddr 10.0.0.0/33 accept"], "invalid_rule", some 9),
    (input ["ip saddr 10.0.0.9-10.0.0.1 accept"], "invalid_rule", some 9),
    (input ["ip saddr @missing accept"], "invalid_rule", some 9),
    (input ["ip saddr $wan accept"], "invalid_rule", some 9),
    (input ["ip saddr accept"], "invalid_rule", some 9),
    (input ["ip saddr"], "invalid_rule", some 9),
    (input ["ip saddr set 10.0.0.1 accept"], "invalid_rule", some 9),
    (input ["tcp dport 70000 accept"], "invalid_rule", some 9),
    (input ["tcp dport 9-8 accept"], "invalid_rule", some 9),
    (input ["tcp dport ssh accept"], "invalid_rule", some 9),
    (input ["tcp dport { } accept"], "invalid_rule", some 9),
    (input ["tcp dport { 1, 2 . 3 } accept"], "invalid_rule", some 9),
    (input ["tcp dport { { 1 }, 2 } accept"], "invalid_rule", some 9),
    (input ["tcp dport vmap { 22 : allow }"], "invalid_rule", some 9),
    (input ["tcp dport vmap { 22 : accept } drop"], "invalid_rule", some 9),
    (input ["ip saddr . tcp dport { 10.0.0.1 } accept"], "invalid_rule", some 9),
    (input ["meta l4proto nope accept"], "invalid_rule", some 9),
    (input ["ct state old accept"], "invalid_rule", some 9),
    (input ["tcp flags { nope } accept"], "invalid_rule", some 9),
    (input ["accept drop"], "invalid_rule", some 9),
    (input ["accept tcp dport 22"], "invalid_rule", some 9),
    (input ["masquerade"], "invalid_rule", some 9),
    (input ["dnat ip to 10.0.0.1:80"], "invalid_rule", some 9),
    (input ["something new"], "invalid_rule", some 9),
    (input [" ".intercalate (List.replicate 300 "meta mark 1") ++ " drop"], "invalid_rule", some 9),
    (input (List.replicate 1001 "ip saddr 10.0.0.1 drop"), "too_complex", none),
    (input (List.replicate 5000 "counter"), "too_complex", none),
    ("".pushn '#' (Limits.bytes + 1), "document_too_large", none)]
  for (text, code, line) in cases do
    match Nftables.read text with
    | .ok i => check s!"{code}" false s!"accepted {(text.take 400)}: {repr (i.policy.rules.map (·.description))}"
    | .error issues =>
      check s!"{code} {repr line}" (issues.any fun i => i.code == code && i.line == line)
        s!"{repr issues.toList}\n{(text.take 400)}"
  let bad (selection : Import.Selection) (text : String := input []) : String :=
    match Nftables.read text selection with
    | .ok _ => ""
    | .error issues => issues[0]!.code
  equal "missing hook" (bad { chain := some "forward" }) "unknown_chain"
  equal "name of a chain" (bad { chain := some "c" }) "unknown_chain"
  equal "missing family" (bad { family := some .ipv6 }
    "table ip t { chain c { type filter hook input priority 0; policy drop; }; }") "no_rules_for_family"
  equal "long interface" (bad { input := some "abcdefghijklmnop" }) "invalid_interface"

/-- What single rules at the hook `input` mean, for packets that arrive on `eth0`. -/
def nftablesRules : TestM Unit := do
  let any := Matcher.everything .ipv4
  let tcp := { any with protocols := [⟨6, 6⟩] }
  let udp := { any with protocols := [⟨17, 17⟩] }
  let icmp := { any with protocols := [⟨1, 1⟩] }
  let to (m : Matcher) (ports : List (Nat × Nat)) : Matcher :=
    { m with destinationPorts := ports.map fun (lo, hi) => ⟨lo, hi⟩ }
  let ip (a b c d : Nat) : Nat := ((a * 256 + b) * 256 + c) * 256 + d
  let last := ip 255 255 255 255
  let ten : Interval := ⟨ip 10 0 0 0, ip 10 255 255 255⟩
  let one (m : Matcher) (a : Nat) : Matcher := { m with source := [⟨a, a⟩] }
  -- A rule that allows, one that denies, and both with a condition outside the model.
  let yes (m : Matcher) : Matcher × Action × Bool := (m, .allow, false)
  let no (m : Matcher) : Matcher × Action × Bool := (m, .deny, false)
  let maybe (m : Matcher) : Matcher × Action × Bool := (m, .allow, true)
  let maybeNot (m : Matcher) : Matcher × Action × Bool := (m, .deny, true)
  let imported (rule : String) (selection : Import.Selection) :
      Except (List Issue) (List (Matcher × Action × Bool)) :=
    match Nftables.read (input [rule]) selection with
    | .ok i => .ok (i.policy.rules.map fun r => (r.matcher, r.action, r.conditional))
    | .error issues => .error issues.toList
  let run (selection : Import.Selection) (cases : List (String × List (Matcher × Action × Bool))) :
      TestM Unit := do
    for (rule, expected) in cases do
      match imported rule selection with
      | .ok found => equal rule found expected
      | .error issues => check rule false (repr issues |>.pretty)
  run { input := some "eth0" } [
    ("accept", [yes any]),
    ("drop", [no any]),
    ("reject", [no any]),
    ("reject with icmpx admin-prohibited", [no any]),
    ("reject with icmp port-unreachable", [no any]),
    ("reject with icmpv6 port-unreachable", []),
    ("reject with tcp reset", [no tcp]),
    ("counter packets 5 bytes 9 accept comment \"drop\"", [yes any]),
    ("continue", []),
    ("return", []),
    ("counter", []),
    ("log prefix \"accept \" level info flags tcp sequence,options", []),
    ("log prefix \"x\" drop", [no any]),
    ("meta mark set 0x00000001 accept", [yes any]),
    ("ct mark set meta mark & 0x000000ff accept", [yes any]),
    ("tcp option maxseg size set rt mtu", []),
    ("notrack accept", [yes any]),
    -- Addresses.
    ("ip saddr 10.0.0.0/8 accept", [yes { any with source := [ten] }]),
    ("ip saddr != 10.0.0.0/8 accept",
      [yes { any with source := [⟨0, ip 9 255 255 255⟩, ⟨ip 11 0 0 0, last⟩] }]),
    ("ip daddr { 0.0.0.1-0.0.0.5, 0.0.0.6, 0.0.0.9 } accept",
      [yes { any with destination := [⟨1, 6⟩, ⟨9, 9⟩] }]),
    ("ip saddr @nets drop", [no { any with source := [ten, ⟨ip 192 0 2 1, ip 192 0 2 1⟩] }]),
    ("ip saddr @seen drop", [maybeNot any]),
    ("ip saddr != @seen drop", [maybeNot any]),
    ("ip6 saddr ::1 drop", []),
    -- Protocols.
    ("meta l4proto tcp accept", [yes tcp]),
    ("ip protocol { icmp, 6 } accept", [yes { any with protocols := [⟨1, 1⟩, ⟨6, 6⟩] }]),
    ("meta l4proto != { tcp, udp } accept",
      [yes { any with protocols := [⟨0, 5⟩, ⟨7, 16⟩, ⟨18, 255⟩] }]),
    ("ip6 nexthdr tcp accept", []),
    ("meta nfproto ipv4 accept", [yes any]),
    ("meta nfproto ipv6 accept", []),
    ("meta nfproto != ipv6 accept", [yes any]),
    -- Ports.
    ("tcp dport 22 accept", [yes (to tcp [(22, 22)])]),
    ("tcp dport { 22, 80-90, 91 } accept", [yes (to tcp [(22, 22), (80, 91)])]),
    ("tcp dport != 22 accept", [yes (to tcp [(0, 21), (23, 65535)])]),
    ("udp sport 53 accept", [yes { udp with sourcePorts := [⟨53, 53⟩] }]),
    ("tcp dport > 1023 accept", [yes (to tcp [(1024, 65535)])]),
    ("tcp dport < 1 accept", [yes (to tcp [(0, 0)])]),
    ("tcp dport < 0 accept", []),
    ("tcp dport >= 65535 accept", [yes (to tcp [(65535, 65535)])]),
    ("tcp dport > 65535 accept", []),
    ("tcp dport 22 tcp dport 23 accept", []),
    ("meta l4proto { tcp, udp } th dport 53 accept",
      [yes { to any [(53, 53)] with protocols := [⟨6, 6⟩, ⟨17, 17⟩] }]),
    ("th dport 53 accept", [yes { to any [(53, 53)] with protocols := [⟨6, 6⟩, ⟨17, 17⟩] },
      maybe { any with protocols := [⟨0, 5⟩, ⟨7, 16⟩, ⟨18, 255⟩] }]),
    ("sctp dport 5 accept", [maybe { any with protocols := [⟨132, 132⟩] }]),
    -- The state of new connections.
    ("ct state new accept", [yes any]),
    ("ct state established,related accept", []),
    ("ct state { new, invalid } accept", [yes any]),
    ("ct state != new accept", []),
    ("ct state != established | related accept", [yes any]),
    ("ct state != new | established accept", [yes any]),
    ("ct state != { new, established } accept", []),
    ("ct state ! established,related accept", [yes any]),
    ("ct state ! new,established accept", []),
    ("ct state vmap { invalid : drop, new : accept }", [yes any]),
    ("ct status dnat accept", [maybe any]),
    ("tcp flags syn accept", [yes tcp]),
    ("tcp flags == syn accept", [maybe tcp]),
    ("tcp flags != syn drop", [maybeNot tcp]),
    ("tcp flags ! syn accept", []),
    ("tcp flags syn / syn,ack accept", [yes tcp]),
    ("tcp flags != syn / fin,syn,rst,ack drop", []),
    ("tcp flags & (fin | syn | rst | ack) == syn accept", [yes tcp]),
    ("tcp flags & (fin | syn | rst | ack) != syn drop", []),
    ("tcp flags { syn, ack } accept", [maybe tcp]),
    -- Interfaces.
    ("iifname \"eth0\" accept", [yes any]),
    ("iifname eth0 accept", [yes any]),
    ("iifname \"eth*\" accept", [yes any]),
    ("iifname \"wg0\" accept", []),
    ("iifname != \"wg0\" accept", [yes any]),
    ("iif != { \"lo\", \"eth0\" } accept", []),
    ("iifname . tcp dport { \"eth0\" . 22, \"wg0\" . 80 } accept", [yes (to tcp [(22, 22)])]),
    ("iif 7 accept", [maybe any]),
    ("oifname \"eth0\" accept", []),
    ("oifname != \"eth0\" accept", [maybe any]),
    -- Combined fields and maps.
    ("ip saddr . tcp dport @pairs accept",
      [yes (one (to tcp [(22, 22)]) (ip 10 0 0 1)), yes (one (to tcp [(80, 80)]) (ip 10 0 0 2))]),
    ("ip saddr . tcp dport != @pairs accept", [maybe tcp]),
    ("tcp dport vmap @ports", [yes (to tcp [(22, 22)]), no (to tcp [(80, 80)])]),
    ("tcp dport vmap { 22 : accept, * : drop }",
      [yes (to tcp [(22, 22)]), no (to tcp [(0, 21), (23, 65535)])]),
    ("tcp dport vmap { * : accept }", [maybe tcp]),
    ("tcp dport vmap @calls", [maybe tcp, maybeNot tcp]),
    ("tcp dport vmap { 22 : jump own, 23 : continue }", [no (to tcp [(22, 22)])]),
    ("tcp dport 22 jump own", [no (to tcp [(22, 22)])]),
    -- Conditions outside the model.
    ("icmp type echo-request accept", [maybe icmp]),
    ("icmp type { echo-request, echo-reply } limit rate 5/second accept", [maybe icmp]),
    ("icmpv6 type echo-request accept", []),
    ("meta mark 0x00000001 accept", [maybe any]),
    ("mark and 0xff == 0x1 tcp dport 22 accept", [maybe (to tcp [(22, 22)])]),
    ("ip dscp cs1 ip saddr 10.0.0.0/8 accept", [maybe { any with source := [ten] }]),
    ("limit rate over 10 mbytes/second burst 5 mbytes tcp dport 22 drop", [maybeNot (to tcp [(22, 22)])]),
    ("ct count over 5 tcp dport 22 drop", [maybeNot (to tcp [(22, 22)])]),
    ("fib saddr . iif oif missing tcp dport 22 drop", [maybeNot (to tcp [(22, 22)])]),
    ("add @seen { ip saddr limit rate over 5/second } tcp dport 22 drop", [maybeNot (to tcp [(22, 22)])]),
    ("xt match \"recent\" tcp dport 22 drop", [maybeNot (to tcp [(22, 22)])]),
    ("tcp dport 22 something new { a, b } drop", [maybeNot (to tcp [(22, 22)])]),
    ("something new tcp dport 22 drop", [maybeNot any]),
    ("queue flags bypass to 1", [maybe any, maybeNot any])]
  let any6 := Matcher.everything .ipv6
  let block (first last : Nat) : Interval := ⟨firstIPv6 + first, firstIPv6 + last⟩
  let doc := 0x20010db8 * 2 ^ 96
  run { input := some "eth0", family := some .ipv6 } [
    ("accept", [yes any6]),
    ("ip6 saddr 2001:db8::/32 accept", [yes { any6 with source := [block doc (doc + 2 ^ 96 - 1)] }]),
    ("ip6 daddr != ::1 accept",
      [yes { any6 with destination := [block 0 0, block 2 (2 ^ 128 - 1)] }]),
    ("ip saddr 10.0.0.0/8 accept", []),
    ("ip protocol tcp accept", []),
    ("icmpv6 type echo-request accept", [maybe { any6 with protocols := [⟨58, 58⟩] }]),
    ("ip6 nexthdr tcp accept", [maybe { any6 with protocols := [⟨6, 6⟩] }]),
    ("ip6 nexthdr != tcp accept", [maybe any6]),
    ("reject with icmpv6 port-unreachable", [no any6]),
    ("reject with icmp port-unreachable", [])]

/-! ## Whole rule sets -/

/-- Several base chains, what is left out, and which interfaces are offered. -/
def nftablesChains : TestM Unit := do
  let base (table name hook priority policy : String) (rules : List String) : String :=
    s!"table {table} \{\nchain {name} \{\ntype filter hook {hook} priority {priority}; policy {policy};\n" ++
      "\n".intercalate rules ++ "\n}\n}\n"
  let ids (text : String) (selection : Import.Selection := {}) : List (String × Action) :=
    match Nftables.read text selection with
    | .ok i => i.policy.rules.map fun r => (r.id, r.action)
    | .error issues => [(repr issues.toList |>.pretty, .deny)]
  let first := base "inet a" "early" "input" "-10" "accept" ["tcp dport 23 drop", "tcp dport 22 accept"]
  let second := base "ip b" "late" "input" "filter + 5" "drop" ["tcp dport { 22, 23 } accept"]
  -- The chains run by priority, not in the order of the text.
  let expected := [("early-1", Action.deny), ("late-1", .allow)]
  equal "two chains" (ids (first ++ second)) expected
  equal "two chains, other order" (ids (second ++ first)) expected
  equal "only one is about IPv6" (ids (first ++ second) { family := some .ipv6 })
    [("early-1", .deny), ("early-2", .allow)]
  equal "a chain that never drops" (ids (base "ip c" "all" "input" "0" "accept" ["accept"] ++ second))
    [("late-1", .allow)]
  equal "equal names" (ids (base "ip a" "input" "input" "0" "accept" ["tcp dport 1 drop"] ++
    base "inet b" "input" "input" "1" "accept" ["tcp dport 2 drop"])) [("input-1", .deny), ("b.input-1", .deny)]
  equal "sleeping table" (ids ("table ip z {\nflags dormant\n" ++ (first.dropWhile (· != '\n')).toString ++ second))
    [("late-1", .allow)]
  equal "file for nft -f" (ids ("#!/usr/sbin/nft -f\nflush ruleset\ntable ip b\ndelete table ip b\n" ++ second))
    [("late-1", .allow)]
  -- Copies of a rule that only the combination covers are not findings, unlike rules without effect.
  let findings (text : String) : List (String × List String) × List (Nat × Import.Skip) :=
    match Nftables.read text with
    | .error issues => ([(repr issues.toList |>.pretty, [])], [])
    | .ok i => ((analyze i.policy).findings.filterMap fun f =>
        if f.severity == .info then none else some (f.code, f.rules), i.skipped)
  let wide := ["tcp dport 22 accept", "tcp dport 1-100 accept"]
  equal "copies" (findings (base "ip a" "one" "input" "0" "drop" wide ++
    base "ip b" "two" "input" "1" "drop" ["tcp dport 22 accept", "tcp dport 80 accept"])) ([], [])
  equal "no effect in the second chain" (findings (base "ip a" "one" "input" "0" "drop" wide ++
    base "ip b" "two" "input" "1" "drop" ["tcp dport 22 drop", "tcp dport 22 accept"]))
    ([("contradictory_rule", ["two-2", "two-1"]), ("contradictory_rule", ["two-2.2", "two-1"])], [])
  equal "no effect in the first chain" (findings (base "ip a" "one" "input" "0" "drop" (wide ++ ["tcp dport 80 accept"]) ++
    base "ip b" "two" "input" "1" "drop" ["ip saddr 10.0.0.1 accept"])) ([], [(6, .unreachable)])
  equal "a chain that does not drop is read" (findings (base "ip a" "one" "input" "0" "accept" ["tcp dport 22 accept"] ++
    base "ip b" "two" "input" "1" "drop" ["ip saddr 10.0.0.1 accept"])) ([], [])
  -- Which decisions are possible after calls.
  let nested := input ["jump mid", "accept"]
  let nested := nested.replace "chain own { drop; }" "chain own { tcp dport 1 return; tcp dport 2 accept; drop; }\n\
    chain mid { meta l4proto udp return; goto own; accept; }"
  match Nftables.read nested with
  | .error issues => check "nested calls" false (repr issues.toList |>.pretty)
  | .ok i =>
    let decide (protocol port : Nat) : Action := evaluate i.policy.defaultAction i.policy.rules
      { protocol, source := 1, destination := 1, sourcePort := 0, destinationPort := port }
    equal "nested calls" [decide 17 5, decide 6 1, decide 6 2, decide 6 3] [.allow, .allow, .allow, .deny]
  -- What is told about the text.
  let text := input ["iifname { \"eth1\", \"wg*\" } accept", "ct state established accept",
    "counter comment \"iifname\"", "ip6 saddr ::1 accept", "tcp dport 1 accept", "return", "drop"] ++
    base "ip n" "pre" "prerouting" "raw" "accept" ["drop"] ++
    "table ip nat {\nchain p {\ntype nat hook prerouting priority dstnat; policy accept;\ncounter\n}\n}\n"
  match Nftables.read text { input := some "" } with
  | .error issues => check "whole text" false (repr issues.toList |>.pretty)
  | .ok i =>
    equal "families" i.families [.ipv4, .ipv6]
    equal "chains" i.chains ["input"]
    equal "interfaces" i.interfaces ["eth1", "wg*"]
    equal "skipped" i.skipped [(9, .interface), (10, .state), (11, .effect), (12, .family), (15, .unreachable)]
    equal "lines" i.lines [13]
    for part in ["pre at prerouting", "nat"] do
      check s!"names {part}" ((i.policy.description.splitOn part).length > 1) i.policy.description
  -- Conditions tell two versions of a rule set apart.
  let conditions (rules : List String) : List String :=
    match Nftables.read (input rules) with
    | .ok i => i.policy.rules.map (·.condition)
    | .error issues => [repr issues.toList |>.pretty]
  equal "condition of a rule" (conditions ["tcp dport 22 meta mark 0x00000001 limit rate 3/minute drop"])
    ["meta mark 0x00000001 limit rate 3/minute"]
  equal "condition of a rule with hidden options" (conditions
    ["xt match \"recent\" drop", "xt match \"recent\" accept"])
    ["xt match \"recent\" in c-1", "xt match \"recent\" in c-2"]
  let large (last : String) : List String :=
    let entries := (List.range 1100).map fun i => s!"10.0.{i / 256}.{i % 256}"
    conditions [s!"ip saddr \{ {", ".intercalate (entries ++ [last])} } drop"]
  check "large sets differ" (large "1.1.1.1" != large "2.2.2.2" && large "1.1.1.1" == large "1.1.1.1")

/-! ## Inputs made to take long -/

def nftablesLimits : TestM Unit := do
  let timed (name text : String) (selection : Import.Selection := {}) : TestM Unit := do
    let start ← IO.monoMsNow
    let outcome ← match Nftables.read text selection with
      | .ok i => pure s!"{i.policy.rules.length} rules"
      | .error issues => pure issues[0]!.code
    let time := (← IO.monoMsNow) - start
    IO.println s!"  {name}: {text.utf8ByteSize} bytes, {outcome}, {time} ms"
    check name (time < 3000) s!"{time} ms"
  let fill (line : Nat → String) : List String := Id.run do
    let mut out := #[]
    let mut size := 8000
    for i in [0:Limits.bytes] do
      let s := line i
      size := size + s.utf8ByteSize + 2
      if size > Limits.bytes then break
      out := out.push s
    return out.toList
  let ports (n : Nat) : String := ", ".intercalate ((List.range n).map fun i => toString (2 * i))
  timed "one rule with many ports" (input [s!"tcp dport \{ {", ".intercalate (fill (toString <| · % 65536))} } drop"])
  timed "many rules" (input (fill fun _ => "drop"))
  timed "many conditions in one rule" (input [" ".intercalate (fill fun _ => "meta mark 1") ++ " drop"])
  timed "many unknown words" (input [" ".intercalate (fill fun _ => "x") ++ " drop"])
  timed "many unknown words without a verdict" (input (fill fun _ => "x"))
  timed "many open braces" (input [" ".intercalate (fill fun _ => "{")])
  timed "many tables" ("\n".intercalate (fill fun i => s!"table ip t{i} \{ }"))
  timed "many chains" ("\n".intercalate (["table ip t {"] ++ (fill fun i => s!"chain c{i} \{ }") ++ ["}"]))
  timed "many base chains" ("\n".intercalate (["table ip t {"] ++ (fill fun i =>
    s!"chain c{i} \{ type filter hook input priority 0; policy drop; tcp dport {i % 65536} accept; }") ++ ["}"]))
  timed "sets used often" ("\n".intercalate (["table ip t {", s!"set s \{ elements = \{ {ports 1024} }; }",
    "chain c { type filter hook input priority 0; policy drop;"] ++ (fill fun _ => "tcp dport @s accept") ++
    ["}", "}"]))
  timed "sets combined in one rule" ("\n".intercalate ["table ip t {", s!"set s \{ elements = \{ {ports 1024} }; }",
    "chain c { type filter hook input priority 0; policy drop;",
    " ".intercalate (List.replicate 2000 "tcp dport @s tcp sport @s") ++ " accept", "}", "}"])
  timed "maps combined with a set" ("\n".intercalate ["table ip t {", s!"set s \{ elements = \{ {ports 1024} }; }",
    "map m { elements = { " ++ ", ".intercalate ((List.range 1024).map fun i => s!"{2 * i} : accept") ++ " }; }",
    "chain c { type filter hook input priority 0; policy drop;", "tcp sport @s tcp dport vmap @m", "}", "}"])
  timed "calls that double" ("\n".intercalate (["table ip t {"] ++
    ((List.range 15).map fun i => s!"chain c{i} \{ jump c{i + 1}; jump c{i + 1}; }") ++
    ["chain c15 { drop; }", "chain c { type filter hook input priority 0; policy drop; jump c0; }", "}"]))
  timed "chains that multiply" ("\n".intercalate (["table ip t {"] ++ ((List.range 6).map fun c =>
    s!"chain c{c} \{ type filter hook input priority 0; policy drop; " ++
      " ".intercalate ((List.range 12).map fun i => s!"ip saddr 10.{c}.{i}.0/24 accept;") ++ " }") ++ ["}"]))
  timed "a long quoted text" (input ["log prefix \"" ++ "".pushn 'x' (Limits.bytes - 1000) ++ "\" drop"])

/-! ## The answers of a kernel -/

private def number (j : Json) (key : String) : Nat :=
  match j.field? key with
  | some (.num n) => n.toNat
  | _ => 0

private def string (j : Json) (key : String) : String :=
  match j.field? key with
  | some (.str s) => s
  | _ => ""

private def items (j : Json) (key : String) : List Json :=
  match j.field? key with
  | some (.arr items) => items.toList
  | _ => []

private def packetOf (j : Json) : Option Packet := do
  let source ← Address.parse (string j "source")
  let destination ← Address.parse (string j "destination")
  return { protocol := number j "protocol", source, destination
           sourcePort := number j "sourcePort", destinationPort := number j "destinationPort" }

/--
Whatever the kernel does with a packet, the imported policy must be able to do. A policy without
conditional rules only has one answer, so then the two must agree.
-/
def kernelAnswers (dir : System.FilePath) : TestM Unit := do
  let answers ← match Json.parse (← IO.FS.readBinFile (dir / "nftables" / "kernel.json")) with
    | .ok j => pure j
    | .error e => throw (IO.userError s!"kernel.json: {e.message}")
  let packets := (items answers "packets").map packetOf
  let mut compared := 0
  let mut settled := 0
  let mut exact := 0
  let mut combined := 0
  let mut index := 0
  for ruleset in items answers "rulesets" do
    let listing := string ruleset "listing"
    let passes := (string ruleset "passes").toList
    index := index + 1
    for family in [Family.ipv4, .ipv6] do
      let name := s!"rule set {index}, {family.name}"
      match Nftables.read listing { family := some family, chain := "output", output := "eth0" } with
      | .error issues =>
        -- Some rule sets are about the other family only.
        check name (issues.all (·.code == "no_rules_for_family")) s!"{repr issues.toList}\n{listing}"
      | .ok i =>
        let rules := i.policy.rules
        let default := i.policy.defaultAction
        if rules.all (!·.conditional) then exact := exact + 1
        if rules.any fun r => (r.description.splitOn " (after ").length > 1 then combined := combined + 1
        let mut wrong := none
        for (p?, passed) in packets.zip passes do
          let some p := p? | continue
          if Address.family p.source != family then continue
          let real : Action := if passed == '1' then .allow else .deny
          let can (a : Action) : Bool := evaluate default (favoring a rules) p == a
          compared := compared + 1
          if can .allow != can .deny then settled := settled + 1
          unless can real do wrong := some (p, real)
        check name wrong.isNone s!"{repr wrong}\n{listing}"
  IO.println s!"  {compared} packets under {index} rule sets, {settled} with one possible answer, \
    {exact} policies without conditional rules, {combined} from several chains"
  check "packets were compared" (compared > 10000)
  check "most answers are certain" (settled * 10 > compared * 7) s!"{settled} of {compared}"
  check "some policies are exact" (exact > 30) s!"{exact}"
  check "some policies combine chains" (combined > 20) s!"{combined}"

end Tests
