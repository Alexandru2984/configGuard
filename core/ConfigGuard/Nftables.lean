import ConfigGuard.Nftables.Rule

/-!
# Import of nftables rules

Reads the output of `nft list ruleset` and turns the chains at one hook into a policy.
`docs/nftables.md` documents the mapping.

As for iptables, the policy is about the first packet of new connections, on given interfaces.
Packets have to pass all chains at a hook, which `Chain.all` puts together. That and `Chain.toRules`
are proved correct; reading the text is ordinary code covered by tests, some of which contain the
answers of a real kernel.
-/

namespace ConfigGuard.Nftables

open Import

/-! ## Chains -/

private structure State extends Build where
  /-- Numbers the conditions outside the model. -/
  conditions : Nat := 0

private abbrev Builder := StateT State (Except Issue)

private def tooComplex (message : String) : Issue := { kind := .semantic, code := "too_complex", message }

private def visit (cost : Nat) : Builder Unit := do
  modify fun s => { s with visited := s.visited + cost }
  if (← get).visited > maxVisited then
    throw (tooComplex s!"Following all calls visits more than {maxVisited} rules.")

/-- Entries of the named sets that a rule looks at. -/
private def entries (env : Env) (toks : List Tok) : Nat :=
  toks.foldl (init := 0) fun n t => match t with
    | .word w => match (w.dropPrefix? "@").bind (env.sets[·.toString]?) with
      | some (.known elements) => n + elements.length
      | _ => n
    | _ => n

private def build (env : Env) (table : Table) :
    Nat → (path calls : List String) → (chain : String) → Builder Chain
  | 0, _, _, _ => throw (tooComplex s!"Chains call each other more than {maxDepth} levels deep.")
  | depth + 1, path, calls, chain => do
    let body := table.chains.getD chain {}
    let mut steps : Array (Chain → Chain) := #[]
    let mut position := 0
    for line in body.rules do
      position := position + 1
      let id := s!"{body.label}-{position}"
      let hidden := line.toks.getLast? matches some (.note _)
      let toks := if hidden then line.toks.dropLast else line.toks
      let whole := printable (render toks)
      let said := match toks.reverse with
        | .str _ :: .word "comment" :: rest => rest.reverse
        | _ => toks
      visit (1 + (toks.length + entries env toks) / 32)
      modify fun s => { s with lines := s.lines.insert id line.number }
      let fail {α : Type} (code message : String) : Builder α := throw (problem line.number code message)
      let ruling ← match readRule { env with rule := id } maxStatements { cases := [(env.all, [])] } said with
        | .ok ruling => pure ruling
        | .error message => fail "invalid_rule" message
      if hidden && ruling.all (·.2 == .pass) then
        fail "hidden_text" "The text behind '#' may be a part of the rule that this version of nft \
          cannot print. Import the output of iptables-save instead, or remove the comment."
      -- Targets are checked even if the rule is left out.
      for (_, verdict) in ruling do
        let name? := match verdict with
          | .jump name | .goto name => some name
          | _ => none
        if let some name := name? then
          let some target := table.chains[name]?
            | fail "unknown_chain" s!"The chain {quote name} is not in the table."
          if target.hook.isSome then fail "invalid_target" s!"The chain {quote name} cannot be called."
          if path.contains name then fail "chain_loop" s!"The chain {quote name} calls itself."
      let skip (why : Skip) : Builder Unit :=
        modify fun s => { s with skipped := s.skipped.insert line.number why }
      let active := ruling.filter (·.1.never.isNone)
      if active.isEmpty then
        skip ((ruling.findSome? (·.1.never)).getD .effect)
        continue
      if active.all (·.2 == .pass) then
        skip .effect
        continue
      let text := describe whole calls
      let mut part := 0
      for (draft, verdict) in active do
        let before := (← get).visited
        let inner ← match verdict with
          | .jump name | .goto name => build env table depth (name :: path) (id :: calls) name
          | _ => pure .done
        -- The called chain appears once for every case.
        visit ((draft.cases.length - 1) * (1 + (← get).visited - before))
        if (verdict matches .accept | .drop | .queue | .open) then
          modify fun s => { s with deciding := line.number :: s.deciding }
        for (matcher, texts) in draft.cases do
          let n := (← get).conditions
          modify fun s => { s with conditions := n + 3 }
          part := part + 1
          let c : Condition := {
            matcher, text := printable (" ".intercalate texts)
            unknown := if texts.isEmpty then none else some n }
          let gone : Condition := { c with text := if part = 1 then whole else s!"{whole} (part {part})" }
          let either (k : Nat) (outcome : String) : Condition :=
            { matcher, unknown := some (n + k), text := s!"{whole} {outcome}" }
          steps := steps.push fun rest => match verdict with
            | .accept => .decide c .allow id text rest
            | .drop => .decide c .deny id text rest
            | .back => .leave gone rest
            | .pass => rest
            | .jump _ => .call c inner rest
            | .goto _ => .call c inner (.leave gone rest)
            | .queue => .decide (either 0 "accepts") .allow id text
                (.decide (either 1 "drops") .deny id text rest)
            | .open => .decide (either 0 "accepts") .allow id text
                (.decide (either 1 "drops") .deny id text (.leave (either 2 "returns") rest))
    return steps.foldr (fun step rest => step rest) .done

private def size : Chain → Nat
  | .done => 0
  | .decide _ _ _ _ rest | .leave _ rest => 1 + size rest
  | .call _ body rest => 1 + size body + size rest

/-- How many rules of a chain decide in this way. -/
private def count (action : Action) : Chain → Nat
  | .done => 0
  | .decide _ a _ _ rest => (if a = action then 1 else 0) + count action rest
  | .leave _ rest => count action rest
  | .call _ body rest => count action body + count action rest

/-- The size that `Chain.all` leads to. A chain is repeated for every rule of an earlier one that allows. -/
private def sizeOfAll : List Chain.Base → Nat
  | [] => 0
  | [b] => size b.chain
  | b :: rest =>
    let next := sizeOfAll rest
    size b.chain + count .allow b.chain * (next + 2) + 1 + (if b.default = .allow then next else 0)

/-- Work for finding rules that a combination of chains makes pointless. -/
private def cleaningWork : Nat := 500000

/--
Drops rules that only the combination of chains covers. A rule of a later chain appears once for every
rule of an earlier one that allows, so some of its copies can be pointless although the rule is not. A
rule without any other copy stays, so that the analysis reports it. `policies` has the identifiers of
rules that stand for the policy of a chain.
-/
private def withoutCopies (policies : List String) (rules : List Rule) : List Rule :=
  let ids (rules : List Rule) : Std.HashSet String := .ofList (rules.map (·.id))
  let kept := ids (dropCovered (fun _ => true) cleaningWork [] rules)
  dropCovered (fun r => policies.contains r.id || kept.contains r.id) cleaningWork [] rules

/-! ## The choice of chains -/

private def hookNames : List String := ["input", "forward", "output"]

/-- Gives every chain a short name of its own for identifiers. -/
private def labelled (tables : Array Table) : Array Table := Id.run do
  let safe (s : String) : String := (s.take 40).toString.map fun c =>
    if c.isAlphanum || c == '-' || c == '_' || c == '.' then c else '_'
  let mut used : Std.HashSet String := {}
  let mut out := #[]
  for table in tables do
    let mut chains := table.chains
    for name in table.order do
      let candidates := [safe name, safe s!"{table.name}.{name}", safe s!"{table.family}.{table.name}.{name}"]
      let label := (candidates.find? (!used.contains ·)).getD s!"chain.{used.size}"
      used := used.insert label
      chains := chains.modify name ({ · with label })
    out := out.push { table with chains }
  return out

/-- Interfaces named by the rules and sets, in order of appearance. -/
private def interfacesOf (tables : Array Table) : List String := Id.run do
  let isKey (t : Tok) : Bool := ["iifname", "oifname", "iif", "oif"].any (t == .word ·)
  let mut out := #[]
  let add (out : Array String) (name : String) : Array String :=
    if out.contains name || name.isEmpty || name == "*" || name.length > maxInterface ||
      (names name "").isNone then out else out.push name
  -- Names stand behind a key, an operator or in a list, unlike other texts such as comments.
  let scan (out : Array String) (toks : List Tok) : Array String :=
    (toks.zip (toks.drop 1)).foldl (init := out) fun out (before, t) => match t with
      | .str name =>
        if isKey before || [Tok.word "==", .word "!=", .word ".", .sym '{', .sym ','].contains before
        then add out name else out
      | .word name =>
        if isKey before && !["==", "!=", ".", "vmap"].contains name && !name.startsWith "@"
        then add out name else out
      | _ => out
  for table in tables do
    for name in table.order do
      for line in (table.chains.getD name {}).rules do
        if line.toks.any isKey then out := scan out line.toks
    for (_, set) in table.sets.toArray.qsort (·.1 < ·.1) do
      if let .known elements := set then
        for e in elements do
          for part in e.parts do
            if let [.str name] := part then out := add out name
  return out.toList

/-- Imports the chains at one hook. -/
def read (text : String) (selection : Selection := {}) : Except (Array Issue) Imported :=
  Except.mapError (#[·]) do
    checkSize text
    let tables := (← readTables (← lex text)).filter (!·.dormant)
    let about (family : Family) : Array Table := tables.filter fun t =>
      t.family == "inet" || t.family == (match family with | .ipv4 => "ip" | .ipv6 => "ip6")
    let hooked (tables : Array Table) : List (Table × String × Hook) :=
      tables.toList.flatMap fun t => t.order.toList.filterMap fun name =>
        (t.chains.getD name {}).hook.map (t, name, ·)
    let hooksOf (family : Family) : List String := hookNames.filter fun hook =>
      (hooked (about family)).any fun (_, _, h) => h.name == hook && h.kind != "nat"
    let families := [Family.ipv4, .ipv6].filter fun f => !(hooksOf f).isEmpty
    if families.isEmpty then
      throw { kind := .semantic, code := "no_filter_chain"
              message := "The text has no chain that filters at the hook input, forward or output." }
    let family := selection.family.getD (families.headD .ipv4)
    unless families.contains family do
      throw { kind := .semantic, code := "no_rules_for_family"
              message := s!"The text has no {family.name} rules." }
    let hasRules (t : Table) (name : String) : Bool := (t.chains.getD name {}).rules.size > 0
    let all := hooked (about family)
    let filters (hook : String) (h : Hook) : Bool := h.name == hook && h.kind != "nat"
    let chains := hooksOf family
    let chain := selection.chain.getD <|
      (chains.find? fun c => all.any fun (t, name, h) => filters c h && hasRules t name).getD
        (chains.headD "input")
    unless chains.contains chain do
      throw { kind := .semantic, code := "unknown_chain"
              message := s!"The text has no {family.name} rules at the hook {quote chain}." }
    let interfaces := interfacesOf (about family)
    let external := (interfaces.find? looksExternal).getD ""
    let input ← interface <| if chain == "output" then "" else selection.input.getD external
    let output ← interface <| if chain == "input" then "" else selection.output.getD <|
      if chain == "output" then external
      else (interfaces.find? fun i => i != input && i != "lo").getD ""
    let mine := labelled <| (about family).filter fun t => (hooked #[t]).any (filters chain ·.2.2)
    let chosen := ((hooked mine).filter (filters chain ·.2.2)).mergeSort fun a b =>
      a.2.2.priority ≤ b.2.2.priority
    let (bases, state) ← (chosen.mapM fun (table, name, hook) => do
      let env : Env := { family, hook := chain, input, output, sets := table.sets }
      let tree ← build env table maxDepth [name] [] name
      let id := s!"{(table.chains.getD name {}).label}-policy"
      modify fun s => { s with lines := s.lines.insert id hook.line }
      let what := match hook.policy with | .allow => "accept" | .deny => "drop"
      return { chain := tree, default := hook.policy, id
               description := printable s!"policy {what} of {name} ({table.family} {table.name})" }
      : Builder (List Chain.Base)).run {}
    -- A chain that never drops a packet makes no difference.
    let strict := bases.filter fun b => b.default = .deny || count .deny b.chain > 0
    let first :: rest := if strict.isEmpty then bases.take 1 else strict
      | throw (tooComplex "There is no chain at this hook.")
    if sizeOfAll (first :: rest) > maxVisited then
      throw (tooComplex s!"Packets have to pass {rest.length + 1} chains at this hook. Their combinations \
        have more than {maxVisited} rules.")
    let result := Chain.all family.only first rest
    -- What a chain other than the last one allows does not become a rule.
    let reached := bases.flatMap fun b =>
      (dropCovered (·.action = .allow) cleaningWork [] (b.chain.toRules family.only)).map fun r =>
        state.lines.getD r.id 0
    let clean := if rest.isEmpty then id else withoutCopies (bases.map (·.id))
    let names := chosen.map fun (t, name, _) => s!"{name} ({t.family} {t.name})"
    let elsewhere := match chain with
      | "input" => ["ingress", "prerouting"]
      | "output" => ["postrouting", "egress"]
      | _ => ["ingress", "prerouting", "postrouting", "egress"]
    let ignored := all.filterMap fun (t, name, h) =>
      if h.kind != "nat" && elsewhere.contains h.name && (h.policy = .deny || hasRules t name) then
        some s!"{name} at {h.name}" else none
    let nat := if all.any fun (t, name, h) => h.kind == "nat" && hasRules t name then ["nat"] else []
    assemble {
      format := .nftables, families, family, chains, chain, input, output, interfaces
      direction := match chain with | "input" => .arriving | "output" => .leaving | _ => .through
      name := s!"nftables {chain}"
      origin := printable s!"the nftables {if names.length = 1 then "chain" else "chains"} \
        {", ".intercalate names}{if names.length = 1 then "" else ", which must all accept"}"
      ignored := ignored ++ nat } result.chain result.default state.toBuild reached clean

end ConfigGuard.Nftables
