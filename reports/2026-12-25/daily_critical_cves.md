# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-26 07:04:36Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-25`
- **Included count:** 5

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-158623 | Impacts India's Digital India initiative, affecting critical government and digital identity platforms like Aadhaar, DigiLocker, and UMANG via DOM-based XSS. | A high-severity XSS flaw in India's UX4G design system threatens citizen-facing e-governance portals like Aadhaar and DigiLocker. Agencies must patch to v3.4.0+ to protect digital identity and public service sessions from client-side hijacking. |
| 4 | 2 | CVE-2026-110355 | Unauthenticated RCE in imperia CMS, widely deployed for government portals and financial services, with a ready-to-use PoC. | Critical unauthenticated RCE in imperia CMS (CVE-2026-110355) poses immediate risk to government and financial portals. With a functional PoC and no WAF workaround, patching to 11.8.0 is urgent for public sector and regulated enterprises. |
| 4 | 2 | CVE-2026-132817 | Foundational IPsec VPN gateway component critical for government and enterprise remote access availability. | A TIER 2 DoS in strongSwan's IKE daemon can crash internet-facing VPN gateways, disrupting remote access for government and enterprise networks. Patch to 6.2.0 or restrict client IPs to maintain availability. |
| 4 | 2 | CVE-2026-132820 | Authentication bypass in strongSwan IPsec VPN via X.509 OID parsing flaw, impacting PKI-based remote access for government and enterprise digital identity. | strongSwan IPsec VPNs face a Tier 2 authentication bypass flaw (CVE-2026-132820) that could let attackers impersonate trusted clients via crafted X.509 certificates. While PKI hygiene limits mass exploitation, government and enterprise remote access gateways should patch to 6.2.0 or harden CA extension policies. |
| 3 | 2 | CVE-2026-113346 | General infrastructure UC/contact center platform with unauthenticated RCE, widely deployed in government, healthcare, and finance call centers. | Enterprise contact center and UC platforms are critical backbones for regulated sector communications. This TIER 2 authentication bypass enables unauthenticated RCE on internal networks, highlighting the need for strict segmentation and patching in government, healthcare, and finance call centers. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-112890.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132813.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144715.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150061.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150062.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150905.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152474.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152581.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157009.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158620.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158621.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158622.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158654.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159363.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159364.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159622.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159629.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159630.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159632.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159635.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159636.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159640.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159642.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159644.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159645.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159657.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159689.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159690.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159691.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159697.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159713.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159714.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160021.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160022.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160039.md` — heuristic TIER 3/4
