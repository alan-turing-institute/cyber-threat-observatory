# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-30 20:51:45Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-29`
- **Included count:** 13

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-113590 | SQL injection in REDCap enables unauthenticated database compromise, directly threatening clinical research and patient data in Healthcare and Government deployments. | A chained SQL injection in REDCap allows unauthenticated attackers to access sensitive clinical and research databases. Healthcare and government agencies relying on this platform for public health data must patch immediately to prevent critical data breaches. |
| 5 | 2 | CVE-2026-161300 | Actively exploited directory traversal in mainframe access tools threatens core transaction processing and citizen/patient data in Finance, Government, and Healthcare sectors. | Mainframe access gateways are under active attack: CVE-2026-161300 allows authenticated users to traverse directories and potentially achieve RCE in Rocket Software’s RTE Web/WDM. With banking, government, and healthcare systems heavily reliant on this legacy infrastructure, immediate patching and credential rotation are critical to protect critical public and financial services. |
| 5 | 2 | CVE-2026-162164 | Critical NoSQL injection in Meteor's passwordless auth package enables unauthenticated account takeover and TOTP bypass, directly impacting Digital Identity infrastructure. | Meteor apps using passwordless auth face critical account takeover risks via NoSQL injection. Attackers can bypass MFA by recovering TOTP secrets—urgent patching required for public-facing identity services. |
| 4 | 2 | CVE-2026-113586 | TIER 2 vulnerability in REDCap, a widely deployed healthcare research platform handling PHI, with chaining potential for unauthenticated configuration manipulation impacting clinical trial data integrity. | Healthcare and government research institutions relying on REDCap for clinical trial data must patch immediately. This TIER 2 flaw, when chained with an auth bypass, allows unauthenticated attackers to manipulate critical system configurations and compromise sensitive patient research data. |
| 4 | 2 | CVE-2026-113588 | Unauthenticated admin bypass in REDCap threatens sensitive clinical research and public health data in healthcare and government deployments. | Critical unauthenticated bypass in REDCap grants full admin access to clinical research and public health data. Healthcare and government institutions must patch immediately to protect patient privacy and research integrity. |
| 4 | 2 | CVE-2026-113591 | TIER 2 authorization flaw in REDCap's EHR integration exposes protected patient data (PHI/MRNs) to unauthorized access and deletion, directly impacting healthcare digital infrastructure and compliance. | Healthcare research platforms face a critical authorization flaw in REDCap that could expose sensitive patient records. With chaining potential for unauthenticated access, institutions must patch immediately to safeguard PHI and maintain HIPAA compliance. |
| 4 | 2 | CVE-2026-139821 | Government/General Infrastructure: Compromises public research institutions and academic publishing platforms via active privilege escalation in foundational OJS/OMP stacks. | Active exploitation of a privilege escalation flaw in Open Journal Systems threatens the integrity of government-funded research and public academic publishing infrastructure. DPI operators and university IT teams must prioritize patching OJS/OMP deployments to safeguard institutional digital services. |
| 4 | 1 | CVE-2026-160795 | TIER 1 unauthenticated path traversal in foundational email/groupware platforms (SOGo/mailcow) actively exploited in the wild, threatening cross-sector and government communications infrastructure. | Actively exploited TIER 1 vulnerability in SOGo/mailcow allows unauthenticated attackers to read configuration files and steal master credentials. Immediate patching is critical for government and enterprise email infrastructure to prevent full mailbox exfiltration. |
| 4 | 2 | CVE-2026-161360 | Direct impact on Digital Identity infrastructure via MFA/SSO bypass and OAuth token manipulation in enterprise authentication stacks. | A TIER 2 flaw in 2FAuth exposes how SSO-only configurations can be bypassed to steal 2FA secrets, highlighting the critical need for robust token validation in digital identity platforms. |
| 4 | 2 | CVE-2026-162005 | Unauthenticated SQL injection in pygeoapi, a framework widely deployed in government and civic geospatial data portals, enabling direct data breaches of public infrastructure. | Unauthenticated SQL injection in pygeoapi exposes government and civic geospatial portals to direct data breaches. Public sector operators should patch to v0.25.0 immediately to protect sensitive location and infrastructure datasets. |
| 4 | 2 | CVE-2026-162083 | Missing authorization in a Brazilian government cultural mapping and grant management platform enables cross-tenant data manipulation of public project budgets and schedules. | Civic tech platforms handling public grants and cultural funding must enforce strict tenant isolation. This TIER 2 flaw in Mapas Culturais shows how missing authorization checks can compromise municipal project data integrity, underscoring the need for rigorous access controls in government-facing digital infrastructure. |
| 3 | 2 | CVE-2026-161908 | Unauthenticated RCE in XWiki collaboration platform, explicitly noted as impacting standard enterprise and public-sector IT infrastructure. | Public-sector and enterprise IT teams should prioritize patching XWiki instances immediately, as this unauthenticated RCE allows full administrative compromise with zero user interaction. |
| 3 | 2 | CVE-2026-82515 | General infrastructure/DevOps: IaC platform component widely deployed in government, finance, and healthcare CI/CD pipelines, where unauthenticated RCE enables cloud credential theft and infrastructure takeover. | A critical unauthenticated RCE in a widely adopted Infrastructure-as-Code tool could hand attackers full control over cloud environments and IAM credentials. For public and regulated sectors relying on IaC pipelines, patching this default-exposed service is a critical defense-in-depth measure. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-126502.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126504.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126505.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126506.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149248.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149259.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156984.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158640.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160792.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160794.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161293.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161296.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161297.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161299.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161303.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161344.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161346.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161356.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161408.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161472.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161494.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161543.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161548.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161551.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161556.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161566.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161572.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161573.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161882.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161886.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161905.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161938.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161940.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161941.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161942.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161949.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161952.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161953.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161960.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161995.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161996.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162050.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162057.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162061.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162062.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162072.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162073.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162074.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162081.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162146.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162147.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162148.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162151.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162152.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162161.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162289.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162290.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-54392.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-56108.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-56110.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-58117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63468.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-66726.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73684.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73685.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73686.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73687.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-89015.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-89016.md` — heuristic TIER 3/4
