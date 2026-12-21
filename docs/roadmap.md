# Roadmap

Ideas in rough order of value. Nothing here is promised or partially implemented.

1. **IPv6.** The engine works on intervals of natural numbers and does not depend on address length.
   Needed are an address family per packet, parsing, and a decision about what `any` covers.
2. **More importers**, one at a time. Each needs a documented mapping to the canonical format and must
   reject what it cannot express, as the [iptables import](iptables.md) does. nftables is the natural
   next one.
3. **Proving the decoder**, at least that addresses and prefixes are read as written.
4. **Connection state**, as an explicit "reply traffic" model.
5. **Accounts and history**, only after their security model has been written down.
