# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-11-30 02:34:59Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-11-29`
- **Included count:** 3

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-138202 | Digital Identity: Hard-coded JWT key in open-source IAM system enables trivial authentication bypass and token forgery. | A hard-coded JWT secret in Marmotedu IAM allows attackers to forge tokens and bypass authentication entirely. Critical reminder for Digital Identity infrastructure: never ship with default cryptographic keys. |
| 4 | 2 | CVE-2026-132784 | Foundational TLS/mTLS library bypass enabling cross-tenant authentication pivots, directly impacting secure API gateways and backend services across regulated Finance, Healthcare, and Government deployments. | A TIER 2 mTLS bypass in Google Conscrypt could let attackers pivot across tenants by abusing TLS session resumption. For DPI and regulated sectors relying on secure API gateways, isolating SSLContexts or patching to 2.10.0 is critical to maintain tenant isolation. |
| 4 | 2 | CVE-2026-138408 | Digital Identity: Directly impacts OIDC identity federation and email verification claims, enabling account takeover in relying parties that trust verified email for linking. | Self-hosted OIDC providers like Forgejo can inadvertently issue email_verified tokens for unverified addresses, risking account takeover in downstream services. Ensure relying parties enforce stable sub claim matching and patch to 15.0.12/17.0.2+. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-138374.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138376.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138377.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138378.md` — heuristic TIER 3/4
