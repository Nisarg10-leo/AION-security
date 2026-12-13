# Knowledge records: initial prototype

This is a deliberately small seed set for one knowledge-grounded vulnerability assessment. It is not a complete or production-ready knowledge graph. These are raw source records, not normalized AION claims, and they do not describe an actual company deployment.

Retrieved: 2026-12-12T06:28:00+00:00 (UTC).

| Source | Local file | Source record | Source modified | Bytes | SHA-256 |
| --- | --- | --- | --- | ---: | --- |
| OSV | `data/raw/osv/GHSA-jfh8-c2jp-5v3q.json` | `GHSA-jfh8-c2jp-5v3q` | `2025-10-22T19:37:02.616807Z` | 20722 | `9d2bbb07c7389fadb57a3a706619429036a954b7ba93ec70aca679be833c5066` |
| NVD | `data/raw/nvd/CVE-2021-44228.json` | `CVE-2021-44228` | `2026-08-11T19:33:44.513` | 87139 | `57356ceb12914f10ed3b02410b7eceb374352d8164058c3b13320c7d3900683e` |

## Sources and attribution

- OSV API record: <https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q>. The record is a GitHub Security Advisory (GHSA-jfh8-c2jp-5v3q), which maps to CVE-2021-44228. The GitHub Advisory Database is CC-BY 4.0; retain attribution and link to the individual advisory: <https://github.com/advisories/GHSA-jfh8-c2jp-5v3q>.
- NVD API record: <https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2021-44228>. Preserve the NVD/CVE record references. This local copy does not make a blanket licensing claim; check current NVD/CVE notices before redistribution.

## How to use this seed

- Keep the two source assertions separate and compare their affected-version statements explicitly; never overwrite one with the other.
- Preserve source IDs, modification timestamps, retrieval time, and the file hashes when deriving normalized claims.
- Do not infer that a deployment is affected without evidence for its actual package/version and the relevant attack-path conditions.
- This seed supports a prototype only. Expand sources and scenarios after the team contracts and first vertical slice are available.
