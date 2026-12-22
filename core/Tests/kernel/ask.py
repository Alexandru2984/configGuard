"""Loads random rule sets into the running kernel and prints which packets it lets out.

Packets are sent through a raw socket. If a rule at the output hook drops one, the call fails with
EPERM, so the answer does not have to be observed elsewhere.
"""

import ipaddress
import json
import random
import re
import socket
import struct
import subprocess

RULESETS = 120
SO_MARK = 36
random.seed(re.search(r"seed=(\w+)", open("/proc/cmdline").read()).group(1))

ADDRESSES = {
    4: (["10.0.0.1", "10.0.0.2", "10.1.2.3", "192.0.2.1"], ["198.51.100.1", "198.51.100.7", "203.0.113.5"]),
    6: (["2001:db8::1", "2001:db8:1::5", "fd00::1"], ["2001:db8:2::1", "2001:db8:2::9", "2001:db8:3::1"]),
}
SETS = {
    4: ["10.0.0.0/24", "10.0.0.1", "10.0.0.2-10.1.2.3", "192.0.2.0/24", "198.51.100.0/29", "198.51.100.7",
        "203.0.113.0-203.0.113.9", "128.0.0.0/1"],
    6: ["2001:db8::/32", "2001:db8::1", "2001:db8:1::-2001:db8:2::1", "fd00::/8", "2001:db8:2::/64",
        "2001:db8:2::9", "2001:db8:3::1"],
}
PORTS = ["22", "53", "80", "443", "1000-2000", "1-1023", "8080", "5000-8080"]
VALUES = [22, 53, 80, 443, 1023, 1024, 5000, 8080]
# 253 is reserved for experiments, so the kernel knows nothing about its ports.
PROTOCOLS = {4: [6, 6, 6, 17, 17, 1, 253], 6: [6, 6, 6, 17, 17, 58, 253]}
NAMES = ["tcp", "udp", "icmp", "ipv6-icmp", "253"]


def chosen(items, most=4):
    return random.sample(items, random.randint(1, min(most, len(items))))


def disjoint(items):
    """Entries of a set must not overlap. Names never do."""
    out, seen = [], []
    for item in items:
        if item[0].isalpha() and ":" not in item:
            out.append(item)
            continue
        if "-" in item:
            lo, hi = item.split("-")
        else:
            lo = hi = item
        if "/" in item:
            net = ipaddress.ip_network(item)
            lo, hi = int(net[0]), int(net[-1])
        else:
            lo, hi = (int(x) if x.isdigit() else int(ipaddress.ip_address(x)) for x in (lo, hi))
        if all(hi < a or b < lo for a, b in seen):
            seen.append((lo, hi))
            out.append(item)
    return out


def oneof(key, values):
    """A key compared with some of the values."""
    form = random.randrange(5)
    if form == 0:
        return f"{key} != {random.choice(values)}"
    if form <= 2:
        return f"{key} {random.choice(values)}"
    negation = "!= " if form == 3 else ""
    return f"{key} {negation}{{ {', '.join(disjoint(chosen(values)))} }}"


def address(families):
    v = random.choice(families)
    word = "ip" if v == 4 else "ip6"
    side = random.choice(["saddr", "daddr"])
    if random.randrange(6) == 0:
        return f"{word} {side} {random.choice(['', '!= '])}@hosts{v}"
    return oneof(f"{word} {side}", SETS[v])


def port():
    kind = random.choice(["tcp", "tcp", "udp"])
    side = random.choice(["dport", "dport", "dport", "sport"])
    form = random.randrange(8)
    if form == 0:
        return f"{kind} {side} {random.choice(['<', '>', '<=', '>='])} {random.choice(VALUES)}"
    if form == 1:
        return f"{kind} {side} @ports"
    if form == 2:
        return f"meta l4proto {{ tcp, udp }} th {side} {random.choice(PORTS)}"
    return oneof(f"{kind} {side}", PORTS)


def protocol(families):
    form = random.randrange(5)
    if form == 0 and 4 in families:
        return oneof("ip protocol", ["tcp", "udp", "icmp"])
    if form == 1:
        return "meta nfproto " + random.choice([{4: "ipv4", 6: "ipv6"}[v] for v in families])
    return oneof("meta l4proto", NAMES)


def state():
    return random.choice(["ct state new", "ct state established,related", "ct state invalid", "ct state != new",
        "ct state { new, established }", "ct state != established,related", "ct state != { established, related }",
        "ct state ! established,new", "ct state != new,established", "tcp flags syn", "tcp flags != syn",
        "tcp flags & (fin|syn|rst|ack) == syn", "tcp flags & (fin|syn|rst|ack) != syn", "tcp flags ! ack",
        "tcp flags syn,ack", "tcp flags syn / syn,ack", "tcp flags { ack, syn|ack }", "tcp flags & (syn|ack) == 0"])


def interface():
    return random.choice(['oifname "eth0"', 'oifname != "eth0"', 'oifname "eth*"', 'oifname { "lo", "eth0" }',
        'oifname "lo"', 'oif != "lo"', 'iifname "eth0"', 'oifname "wg*"', 'oifname != { "lo", "wg0" }'])


def several(families):
    """Fields combined with dots."""
    v = random.choice(families)
    word = "ip" if v == 4 else "ip6"
    hosts, targets = ADDRESSES[v]
    key, make = random.choice([
        (f"{word} saddr . tcp dport", lambda: f"{random.choice(hosts)} . {random.choice(VALUES)}"),
        (f"{word} daddr . {word} saddr", lambda: f"{random.choice(targets)} . {random.choice(hosts)}"),
        ("meta l4proto . th dport", lambda: f"{random.choice(['tcp', 'udp', '253'])} . {random.choice(VALUES)}"),
        ("oifname . udp dport", lambda: f"\"{random.choice(['eth0', 'lo'])}\" . {random.choice(VALUES)}")])
    return key, sorted({make() for _ in range(random.randint(1, 4))})


def outside(families):
    """Conditions that a policy cannot express. The packets decide them with their mark and class."""
    if 4 in families and random.randrange(3) == 0:
        return "ip dscp cs1"
    return random.choice(["meta mark 1", "meta mark { 1, 2 }", "meta mark != 2", "meta mark & 0x1 == 0x1"])


def verdict(chain, depth):
    kinds = ["accept"] * 6 + ["drop"] * 4 + ["return", "return", "reject", "", "continue"]
    if depth < 3:
        kinds += [f"{random.choice(['jump', 'jump', 'goto'])} c{random.randint(depth + 1, 3)}"] * (6 if depth == 0 else 3)
    return random.choice(kinds)


def rule(families, chain, depth):
    parts = []
    for make, chance in [(lambda: address(families), 3), (port, 3), (lambda: protocol(families), 8), (state, 6),
            (interface, 8), (lambda: outside(families), 9)]:
        if random.randrange(chance) == 0:
            parts.append(make())
    if random.randrange(7) == 0:
        key, entries = several(families)
        parts.append(f"{key} {random.choice(['', '!= '])}{{ {', '.join(entries)} }}")
    if not parts and random.randrange(4):
        parts.append(random.choice([port, state, lambda: address(families)])())
    if random.randrange(5) == 0:
        parts.append("counter")
    end = lambda: verdict(chain, depth) or "drop"
    form = random.randrange(14)
    if form == 0:
        entries = disjoint(chosen(PORTS))
        if random.randrange(3) == 0:
            entries.append("*")
        parts.append("tcp dport vmap { " + ", ".join(f"{e} : {end()}" for e in entries).replace("reject", "drop") + " }")
    elif form == 1:
        parts.append("meta l4proto vmap { " + ", ".join(f"{e} : {end()}" for e in chosen(NAMES)).replace("reject", "drop") + " }")
    elif form == 2:
        key, entries = several(families)
        parts.append(f"{key} vmap {{ " + ", ".join(f"{e} : {end()}" for e in entries).replace("reject", "drop") + " }")
    elif form == 3:
        parts.append("ct state vmap { established : accept, related : accept, invalid : drop }")
    elif form == 4:
        parts.append("tcp dport vmap @services")
    elif form == 5:
        parts.append("meta mark vmap { 1 : accept, 2 : drop }")
    else:
        parts.append(verdict(chain, depth) or "counter")
    if random.randrange(8) == 0 and parts:
        parts.append('comment "a # b; } drop"')
    return " ".join(parts)


def table(family, name):
    families = {"ip": [4], "ip6": [6], "inet": [4, 6]}[family]
    lines = [f"table {family} {name} {{"]
    for v in families:
        lines.append(f"set hosts{v} {{ type ipv{v}_addr; flags interval; elements = {{ {', '.join(disjoint(chosen(SETS[v])))} }} }}")
    lines.append(f"set ports {{ type inet_service; flags interval; elements = {{ {', '.join(disjoint(chosen(PORTS)))} }} }}")
    lines.append("map services { type inet_service : verdict; flags interval; elements = { "
        + ", ".join(f"{e} : {random.choice(['accept', 'drop', 'jump c3', 'return'])}" for e in disjoint(chosen(PORTS))) + " } }")
    lines += [f"chain c{n} {{ }}" for n in (1, 2, 3)]
    for depth, chain in enumerate(["out", "c1", "c2", "c3"]):
        lines.append(f"chain {chain} {{")
        if depth == 0:
            lines.append(f"type filter hook output priority {random.choice(['filter', 'filter - 5', 'mangle', '7'])}; "
                f"policy {random.choice(['accept', 'drop'])};")
        lines += [rule(families, chain, depth) for _ in range(random.randint(1, 5))]
        lines.append("}")
    lines.append("}")
    return "\n".join(lines)


def ruleset():
    kinds = random.choice([["inet"], ["inet"], ["ip", "ip6"], ["inet", "ip"], ["inet", "inet"], ["ip", "ip"]])
    return "\n".join(table(family, f"t{i}") for i, family in enumerate(kinds))


def packets():
    out = []
    for v in (4, 6):
        for _ in range(90):
            sources, targets = ADDRESSES[v]
            protocol = random.choice(PROTOCOLS[v])
            ported = protocol in (6, 17)
            out.append({
                "protocol": protocol, "source": random.choice(sources), "destination": random.choice(targets),
                "sourcePort": random.choice([40000, 40001, 53]) if ported else 0,
                "destinationPort": random.choice(VALUES) if ported else 0,
                "mark": random.randrange(3), "class": random.randrange(2) * 8})
    return out


def payload(p):
    ports = struct.pack("!HH", p["sourcePort"], p["destinationPort"])
    if p["protocol"] == 6:
        return ports + struct.pack("!IIBBHHH", 1, 0, 5 << 4, 2, 1024, 0, 0)
    if p["protocol"] == 17:
        return ports + struct.pack("!HH", 8, 0)
    if p["protocol"] == 253:
        return struct.pack("!HHI", 40000, 53, 0)
    return struct.pack("!BBHHH", 8 if p["protocol"] == 1 else 128, 0, 0, 1, 1)


def passes(sockets, p):
    data = payload(p)
    source, target = ipaddress.ip_address(p["source"]), ipaddress.ip_address(p["destination"])
    if source.version == 4:
        header = struct.pack("!BBHHHBBH4s4s", 0x45, p["class"] << 2, 20 + len(data), 0, 0, 64, p["protocol"], 0,
            source.packed, target.packed)
        to = (p["destination"], 0)
    else:
        header = struct.pack("!IHBB16s16s", 6 << 28 | p["class"] << 22, len(data), p["protocol"], 64,
            source.packed, target.packed)
        to = (p["destination"], 0, 0, 0)
    s = sockets[source.version]
    s.setsockopt(socket.SOL_SOCKET, SO_MARK, p["mark"])
    try:
        s.sendto(header + data, to)
        return True
    except PermissionError:
        return False


def run(*command, text=None):
    return subprocess.run(command, input=text, capture_output=True, text=True)


def load(text):
    """Loads a rule set without the lines that contradict themselves, and returns how it is listed."""
    lines = text.split("\n")
    for _ in range(9):
        run("nft", "flush", "ruleset")
        errors = run("nft", "-f", "-", text="\n".join(lines)).stderr
        wrong = {int(n) - 1 for n in re.findall(r":(\d+):\d+-\d+: Error", errors)}
        if not errors:
            # This version of nft fails for some rules that it accepts.
            listed = run("nft", "list", "ruleset")
            return listed.stdout if listed.returncode == 0 else None
        lines = [line for n, line in enumerate(lines) if n not in wrong]
    return None


def main():
    sockets = {4: socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW),
        6: socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_RAW)}
    probes = packets()
    assert all(passes(sockets, p) for p in probes), "packets do not leave without rules"
    answers = []
    while len(answers) < RULESETS:
        listing = load(ruleset())
        if listing:
            answers.append({"listing": listing, "passes": "".join(str(int(passes(sockets, p))) for p in probes)})
    print(f'{{"kernel": "{run("uname", "-r").stdout.strip()}", "nft": "{run("nft", "--version").stdout.split()[1]}",')
    print('"packets": [\n' + ",\n".join(map(json.dumps, probes)) + "\n],")
    print('"rulesets": [\n' + ",\n".join(map(json.dumps, answers)) + "\n]}")


main()
