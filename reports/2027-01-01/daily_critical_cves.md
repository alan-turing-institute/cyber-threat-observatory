# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2027-01-02 09:42:28Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2027-01-01`
- **Included count:** 7

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 4 | 2 | CVE-2026-156884 | Critical unauthenticated RCE/DoS in internet-facing enterprise video conferencing infrastructure widely deployed across government, healthcare, and finance for secure communications. | Unauthenticated remote code execution in internet-facing video conferencing nodes poses a critical risk to secure communications across government, healthcare, and finance. With no mitigations available, organizations relying on Pexip Infinity for regulated collaboration must prioritize immediate patching and network segmentation. |
| 4 | 2 | CVE-2026-163892 | Finance sector ERP authorization bypass enables account takeover in business workflows, impacting regulated environments. | ERP security alert: CVE-2026-163892 allows attackers to hijack invitations and take over accounts in Aureus ERP, risking finance and HR data. Upgrade to v1.8.1 to secure your business infrastructure. |
| 4 | 2 | CVE-2026-163905 | Critical privilege escalation in a no-code platform frequently deployed for government citizen service portals and internal public-sector data management. | Governments and enterprises relying on NocoBase for citizen portals and internal apps should patch immediately. This TIER 2 flaw lets authenticated users bypass authorization and seize full admin control, risking sensitive public data exposure. |
| 3 | 2 | CVE-2026-163741 | GRC platform supporting regulated sector compliance (Healthcare, Finance, Government) faces unauthenticated vendor account takeover. | Unauthenticated password overwrite in OpenGRC's vendor portal risks compliance data integrity for regulated sectors. Apply patch v1.1.0 or block /portal at the WAF to safeguard audit trails and risk surveys. |
| 3 | 2 | CVE-2026-163768 | General infrastructure VPN management tool explicitly tied to enterprise and public-sector remote access deployments. | A trivial brute-force flaw in WGDashboard's password reset flow bypasses 2FA and exposes WireGuard keys, threatening the secure remote access infrastructure relied upon by enterprises and public-sector organizations. |
| 3 | 2 | CVE-2026-163906 | Unauthenticated path traversal in a low-code platform explicitly noted for government and enterprise use, enabling credential theft and full administrative compromise. | Low-code platforms are accelerating digital service delivery, but unpatched gateways can become open doors. CVE-2026-163906 allows unauthenticated attackers to steal JWT secrets and forge admin tokens on default NocoBase deployments—patch immediately if powering public or enterprise apps. |
| 2 | 2 | CVE-2027-26760 | Third-party Strapi CMS plugin with missing authentication enables unauthenticated admin takeover, impacting public-sector and enterprise web deployments. | A missing authentication flaw in a popular Strapi CMS plugin allows unauthenticated admin takeover via exposed routes. Public agencies and enterprises using headless CMS platforms should audit third-party plugins and enforce strict network controls on admin interfaces. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2024-58413.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138584.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148696.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163735.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163736.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163743.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163744.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163746.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163769.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163770.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163877.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163885.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163890.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163891.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163895.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163904.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163920.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163924.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-163937.md` — heuristic TIER 3/4
- `TIER_3_CVE-2027-26739.md` — heuristic TIER 3/4
- `TIER_3_CVE-2027-26761.md` — heuristic TIER 3/4
