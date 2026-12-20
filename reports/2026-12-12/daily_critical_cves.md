# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-18 09:50:21Z
- **Reports folder:** `/root/cyberobs-backfill-20261210/reports/2026-12-12`
- **Included count:** 10

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-150644 | Directly compromises open-source identity providers handling OAuth/SAML authentication, enabling account takeover and session token theft in regulated digital identity deployments. | A TIER 2 flaw in the Hanko identity provider allows attackers to forge OAuth states and steal session tokens when default cryptographic keys are left unchanged. Organizations relying on open-source IdAM for citizen or enterprise authentication should audit secret configurations and patch immediately to prevent account takeover. |
| 5 | 2 | CVE-2026-150650 | Unauthenticated path traversal in openIMIS exposes healthcare and government insurance credentials, risking mass data breaches in public health schemes. | Public health insurance platforms face a critical unauthenticated flaw allowing attackers to harvest database credentials and patient data. Governments and healthcare providers running openIMIS must patch immediately to protect citizen records. |
| 5 | 2 | CVE-2026-150666 | Direct Healthcare sector impact: token replay in OpenEMR's patient portal enables unauthenticated PHI access, threatening clinical data confidentiality and HIPAA compliance. | Healthcare providers running OpenEMR should prioritize patching to v8.4.0: a token replay flaw in the patient portal allows attackers to hijack sessions and access sensitive patient records. Even with the portal disabled by default, any active deployment faces direct PHI exposure risks. |
| 5 | 2 | CVE-2026-150674 | Critical authentication bypass in a core open-source IdAM library enables full account takeover via email OTP manipulation, directly impacting digital identity infrastructure. | A critical flaw in the popular better-auth library allows attackers to bypass email OTP checks and hijack user accounts. Digital identity teams should patch immediately to protect authentication endpoints from accent-variant email exploits. |
| 4 | 2 | CVE-2026-150439 | Unauthenticated admin access to OutSystems PDF module exposes plaintext credentials and disrupts services, directly impacting government, healthcare, and finance platforms relying on this low-code infrastructure for public service delivery. | Public-facing OutSystems deployments face immediate risk from an unauthenticated admin bypass that dumps plaintext credentials and disrupts PDF services. Agencies and regulated enterprises using this low-code platform for citizen-facing apps should restrict management endpoints and rotate secrets immediately. |
| 4 | 2 | CVE-2026-150513 | TIER 2 authorization bypass in nginx-sso SSO reverse proxy directly impacts Digital Identity infrastructure by allowing authenticated users to bypass ACL deny rules. | SSO gateways are the front door for digital public services, but a logic flaw in nginx-sso could let authenticated users slip past access controls. Patching authorization logic is critical for maintaining trust in identity infrastructure. |
| 4 | 2 | CVE-2026-150675 | Directly impacts Digital Identity infrastructure by enabling 2FA bypass and auth secret disclosure in the Better Auth open-source identity framework. | A critical authentication bypass in the open-source Better Auth framework allows attackers to circumvent 2FA and expose server secrets, highlighting the need for strict plugin ordering and immediate secret rotation in public-facing identity deployments. |
| 4 | 2 | CVE-2026-150680 | Healthcare: Missing authorization in OpenEMR's telehealth module allows credential theft and session hijacking, impacting clinical EHR systems and patient data confidentiality. | Telehealth security alert: A missing authorization flaw in OpenEMR's Comlink module lets authenticated users hijack live video sessions and steal API credentials. Healthcare providers should patch to 8.6.0 or disable the module immediately. |
| 3 | 2 | CVE-2026-150432 | General infrastructure low-code platform widely deployed for citizen-facing services; unauthenticated SSRF risks cloud credential theft and internal reconnaissance. | A public PoC exists for an unauthenticated SSRF in OutSystems, a low-code platform powering many government and enterprise apps. DPI operators should immediately restrict egress and enforce IMDSv2 to block cloud credential theft. |
| 3 | 2 | CVE-2026-150670 | Compromises OAuth2 identity binding in a public-facing monitoring dashboard, enabling account takeover via CSRF. | Flawed OAuth2 state handling in infrastructure dashboards can turn routine monitoring into an account takeover vector. Ensure session-bound validation to protect your digital identity flows. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-123146.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124957.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128884.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130877.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132151.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134923.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140329.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144982.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150139.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150454.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150603.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150608.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150642.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150648.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150678.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150681.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150682.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150683.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150684.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150685.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150730.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150761.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150763.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150765.md` — heuristic TIER 3/4
