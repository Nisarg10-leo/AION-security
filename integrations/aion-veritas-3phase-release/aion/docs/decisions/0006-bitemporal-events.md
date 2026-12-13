# ADR 0006 · Bitemporal append-only reference history

Status accepted for MNEMOSYNE.

Record authorized transactions as canonical immutable commit bytes. Use an injected commit clock and sequence to separate system visibility from source dates and world applicability. Reconstruct current and historic views from event prefixes. This makes historical leakage testable and avoids a second authoritative state. Replays into an empty store check admission, identity, ordering and checksum before publication. Process-local memory and unsigned exports support reproducible engineering work.
