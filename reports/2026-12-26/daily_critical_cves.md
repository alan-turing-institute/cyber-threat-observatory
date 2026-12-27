# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-27 10:50:45Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-26`
- **Included count:** 11

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-145749 | Unauthenticated SSRF in a core enterprise IdP/IAM platform enables access token theft and bypasses session revocation, directly compromising Digital Identity infrastructure. | Enterprise identity providers are the backbone of secure digital access, but a single misconfigured header can turn sign-out into a token leak. This TIER 2 flaw in Bravura Security Fabric highlights why strict input validation and egress controls are non-negotiable for IAM deployments. |
| 5 | 2 | CVE-2026-160086 | Critical authentication bypass in authentik SSO/identity provider allows anonymous access to protected upstream applications, directly impacting Digital Identity infrastructure. | Critical auth bypass in authentik SSO deployments lets attackers skip session checks via path traversal. Identity providers using nginx forward-auth must patch immediately to protect upstream apps. |
| 5 | 2 | CVE-2026-160087 | Critical authentication bypass in authentik, a core open-source IdAM/SSO platform, enabling account takeover via federated JWT manipulation. | Identity providers are the gatekeepers of digital public infrastructure. This critical flaw in authentik shows how federated JWT misconfigurations can lead to full account takeover, underscoring the need for strict IdAM hardening and prompt patching. |
| 5 | 2 | CVE-2026-160093 | Critical auth bypass in OpenSign e-signature platform enables unauthenticated account takeover, directly threatening Digital Identity, Finance, and Government trust frameworks. | E-signature platforms are the backbone of digital public infrastructure, but a critical flaw in OpenSign lets attackers forge OTPs and hijack accounts with zero barriers. Patch immediately to protect government services, financial contracts, and citizen identity verification. |
| 5 | 2 | CVE-2026-160417 | Critical SAML/WS-Security signature forgery in foundational PHP identity library impacting Digital Identity, Government, and Finance sectors. | A critical bypass in xmlseclibs allows attackers to forge SAML authentication assertions when HMAC keys are misconfigured. This TIER 2 vulnerability directly threatens Digital Identity infrastructure across government and finance sectors relying on XML-based trust frameworks. |
| 4 | 2 | CVE-2026-160082 | TIER 2 PostgreSQL driver flaw enables MitM credential theft and query tampering, directly impacting Finance, Healthcare, and Government database deployments. | A TIER 2 flaw in the widely used pgx Go driver could let attackers intercept database credentials and alter queries via MitM. Finance, healthcare, and government teams relying on PostgreSQL should verify their sslmode configurations and patch immediately. |
| 4 | 2 | CVE-2026-160083 | Finance sector: unauthenticated payment verification bypass in a WooCommerce plugin allows attackers to mark unpaid orders as paid, causing direct financial loss and transaction integrity compromise. | E-commerce merchants using the Moyasar Payments plugin face a critical financial risk: attackers can bypass payment verification and mark unpaid orders as paid with zero authentication. Patch to v8.4.4 immediately to protect transaction integrity. |
| 4 | 2 | CVE-2026-160089 | TIER 2 heap over-read in CharLS JPEG-LS codec directly impacts Healthcare DPI via DICOM/PACS and telemedicine platforms, risking patient data confidentiality. | Medical imaging pipelines rely on JPEG-LS for DICOM compliance, but a new TIER 2 vulnerability in the CharLS codec allows unauthenticated heap memory leaks via crafted files. Healthcare and public sector systems processing medical or archival documents should prioritize patching to 2.4.6 to protect sensitive data. |
| 4 | 2 | CVE-2026-160127 | TIER 2 broken access control in GB28181 video surveillance platform, a national standard widely deployed in government and municipal smart city infrastructure. | A TIER 2 privilege escalation in the GB28181 video management platform highlights risks to government smart city infrastructure. Authenticated low-privilege users can mint admin API keys, underscoring the need for strict API authorization in public security deployments. |
| 4 | 2 | CVE-2026-160189 | Critical unauthenticated authentication bypass in a public-facing API gateway explicitly noted as widely deployed across Finance, Government, and Healthcare for digital service delivery. | API gateways form the critical perimeter for modern digital public services. This unauthenticated bypass in a widely deployed gateway underscores why cryptographic validation and rapid patching are essential for Finance, Government, and Healthcare infrastructure. |
| 4 | 2 | CVE-2026-160414 | Critical authentication bypass in OpenSign enables trivial account takeover, directly impacting digital identity verification and secure document workflows in government and finance sectors. | Digital signatures are the backbone of modern e-governance and secure finance, but a trivial default-password flaw in OpenSign could let attackers hijack contact accounts and tamper with signed contracts. Patch to v3.3.4+ immediately to protect your digital identity workflows. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2023-54430.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131919.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145748.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146900.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160085.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160090.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160101.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160104.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160106.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160113.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160118.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160126.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160128.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160191.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160212.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160239.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160329.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160332.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160333.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160395.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160412.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160413.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-71196.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-71197.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-151949.md` — heuristic TIER 3/4
