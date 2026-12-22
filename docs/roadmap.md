# Roadmap

Ideas in rough order of value. Nothing here is promised or partially implemented.

1. **More importers**, one at a time. Each needs a documented mapping to the canonical format and must
   reject what it cannot express, as the imports of [iptables](iptables.md) and [nftables](nftables.md)
   do.
2. **Proving more of the decoder.** Addresses and prefixes are
   [proved](formal-verification.md#reading-addresses) to be read as written. The rest of a policy is only
   tested.
3. **Connection state**, as an explicit "reply traffic" model.
4. **Accounts and history**, only after their security model has been written down.
