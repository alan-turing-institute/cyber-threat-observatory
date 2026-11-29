# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-11-29 03:18:30Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-11-28`
- **Included count:** 2

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-138050 | Unauthenticated SQLi in 5G core UDR exposes subscriber authentication keys, directly impacting Digital Identity and Government/Critical Infrastructure telecom networks. | A weaponized PoC for an unauthenticated SQL injection in 5G core networks could allow attackers to steal subscriber authentication keys and disrupt national telecom infrastructure. Strict network segmentation and SBI access controls are essential for protecting digital identity at scale. |
| 4 | 2 | CVE-2026-138075 | Finance sector relevance: default hardcoded JWT secret enables trivial authentication bypass, directly threatening payment integrity and transactional data in public-facing e-commerce infrastructure. | A hardcoded JWT secret in a widely used e-commerce framework allows unauthenticated attackers to forge admin tokens and bypass login entirely. For finance and digital commerce operators, this highlights the critical risk of shipping with default cryptographic keys. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-138079.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138119.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138121.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138151.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138256.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138293.md` — heuristic TIER 3/4
