# Roadmap

Ideas in rough order of value. Nothing here is promised or partially implemented.

1. **More importers**, one at a time. Each needs a documented mapping to the canonical format and must
   reject what it cannot express, as the [iptables import](iptables.md) does. nftables is the natural
   next one.
2. **Proving the decoder**, at least that addresses and prefixes are read as written.
3. **Connection state**, as an explicit "reply traffic" model.
4. **Accounts and history**, only after their security model has been written down.
