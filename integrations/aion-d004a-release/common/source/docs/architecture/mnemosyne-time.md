# Formal temporal semantics

| Timestamp | Meaning and authority |
| --- | --- |
| Valid time | The interval in which the source assertion is described as applying to the represented world. It is source/domain data. |
| `published_at` | When the source says the information was issued, if supplied. |
| `modified_at` | When the source says this revision was modified, if supplied. |
| `retrieved_at` | Acquisition time supplied by the source adapter, if available. |
| Legacy `transaction_time.recorded_at` | The supplied v1 observation instant, preserved as a UTC timestamp. |
| `attempted_at` | When the trusted local clock sampled the authorized ingestion attempt. |
| `committed_at` | The local clock value at successful publication of the knowledge commit. The commit sequence disambiguates equal instants. |

V3 uses the established timezone-aware RFC 3339 subset, normalizes instants to UTC and rejects missing or unknown offsets. Adapters may retain original timestamp strings or precision qualifiers in nested source metadata. Source dates can be missing or arrive out of publication order. No date is copied to another axis. A clock that supplies a commit before its attempt or earlier than the previous commit is rejected, and equal commit instants are allowed.

Exact intervals are half-open `[start, end)`. A known start is inclusive and a known end is exclusive. An explicitly unbounded side always passes its boundary test. An unknown side can make membership possible but cannot establish it. A known boundary can still rule a possible assertion out. Entirely unknown validity is explicit and can only give possible membership for a valid-time query. An explicit interval with two unbounded sides describes unlimited scope. Its legacy nesting uses v1 unknown because v1 does not express that distinction. Two finite boundaries must be in strictly increasing order.

V3 inherits v1 valid time when the explicit field is omitted. A v1 null side is unbounded. When one v3 boundary is unknown, the nested v1 validity uses `{"kind":"unknown"}`. Explicit v3 intervals that v1 can represent must agree with the nested fields.

Transaction cutoffs include commits with timestamps at or before `known_at`. The sequence cutoff is also inclusive and can select the prefix within a shared timestamp. If supplied together, both filters apply. For reproducible historical snapshots, record the selected sequence along with any time cutoff. A future-effective claim can be known now and can appear in an unfiltered knowledge view. It appears in a definite valid-time view only once the requested instant is in its interval.

CORTEX shape minima apply to newly admitted entities against visible reported records. A withdrawal can leave an existing entity incomplete. Temporal shape maxima count distinct reported values at overlapping **definite** validity instants. Adjacent half-open windows do not overlap, unknown boundaries cannot prove overlap, and multiple citations of the same value occupy one slot. Governed status changes do not erase the underlying source report. Shape checks enforce explicit integrity policy and do not automatically label overlapping claims as contradictory.
