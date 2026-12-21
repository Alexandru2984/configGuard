# Roadmap

Ideas in rough order of value. Nothing here is promised or partially implemented.

1. **IPv6.** The engine works on intervals of natural numbers and does not depend on address length.
   Needed are an address family per packet, parsing, and a decision about what `any` covers.
2. **Comparing two versions of a policy.** Finding a packet that the versions treat differently is a
   search like the existing ones and answers "what does this change do?".
3. **Importers**, one at a time, as separate programs that produce the canonical format. Each needs a
   documented mapping and must reject what it cannot express. nftables is a natural first candidate.
4. **Proving the decoder**, at least that addresses and prefixes are read as written.
5. **Connection state**, as an explicit "reply traffic" model.
6. **Accounts and history**, only after their security model has been written down.
