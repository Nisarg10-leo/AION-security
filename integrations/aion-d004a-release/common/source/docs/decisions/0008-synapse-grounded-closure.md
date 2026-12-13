# ADR 0008 · Ground positive proofs over pinned snapshots

Status accepted for SYNAPSE.

Implement a finite typed positive rule fragment over one recorded ontology. Start from eligible committed base assertions and compute least-fixed-point reachability. Distinguish proof alternatives from confidence or source independence. Report explicit proof cycles while retaining grounded alternatives. Use a pinned rule version for historical reconstructions because the event history does not record the rule approval timeline.
