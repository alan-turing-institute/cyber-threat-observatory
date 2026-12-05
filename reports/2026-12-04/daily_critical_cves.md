# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-05 19:05:51Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-04`
- **Included count:** 16

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-144969 | Core open-source IdAM platform vulnerability enabling full account takeover via host header spoofing, directly impacting digital identity and session management. | ZITADEL users face a critical account takeover risk via host header spoofing in external IdP logins. Patch to v4.20.8 immediately to protect your digital identity infrastructure and prevent session hijacking. |
| 5 | 2 | CVE-2026-145022 | Digital Identity sector: Core IdAM/IdP MFA bypass enabling persistent account takeover, directly impacting authentication flows and OIDC/SAML token issuance. | A critical MFA bypass in ZITADEL’s Login V2 UI lets attackers enroll passkeys without verifying existing second factors, turning credential compromises into persistent account takeovers. For any organization relying on open-source IdPs for digital identity, patching this logic flaw is essential to protect authentication pipelines. |
| 5 | 2 | CVE-2026-77456 | Directly compromises OpenID4VP/EUDI Wallet authentication flows, enabling credential replay and identity impersonation in public-facing digital identity verification services. | A critical authentication bypass in the OpenID4VP library undermines the cryptographic trust model of decentralized digital wallets. Organizations deploying EUDI-compliant verifiers must patch immediately to prevent credential replay and identity fraud. |
| 4 | 2 | CVE-2026-120094 | TIER 2 authorization bypass in dotCMS enables system-level credential and secret extraction, directly impacting Digital Identity and access control in regulated government, healthcare, and finance deployments. | Enterprise CMS platforms underpin critical public and regulated services. This TIER 2 flaw in dotCMS turns a standard backend session into full system access, risking credential stores and compliance boundaries. Patching and strict backend access controls are essential for DPI resilience. |
| 4 | 2 | CVE-2026-145036 | Core IdAM backend vulnerability enabling session token and MFA secret inference, directly undermining digital identity assurance for public-facing applications. | A TIER 2 flaw in Parse Server allows attackers to infer session tokens and MFA secrets via query side-channels, bypassing standard authentication controls. Organizations relying on this BaaS for digital identity should verify User class ACLs and LiveQuery configurations immediately. |
| 4 | 2 | CVE-2026-145059 | Targets the WebAuthn/FIDO2 authentication channel in FreeRDP, impacting digital identity verification and enterprise remote access infrastructure. | A TIER 2 vulnerability in FreeRDP's WebAuthn/FIDO2 channel could undermine passwordless authentication for enterprise remote access. Organizations relying on FIDO2 for secure DPI logins should patch immediately or disable the channel. |
| 4 | 2 | CVE-2026-145183 | TIER 2 remote DoS in a foundational WireGuard VPN implementation that underpins secure remote access for government, finance, and healthcare infrastructure. | Public-facing VPN endpoints are critical for secure remote access across regulated sectors. This TIER 2 memory exhaustion flaw in a popular WireGuard implementation highlights the need for strict ingress filtering and timely patching to maintain availability for government and enterprise networks. |
| 4 | 2 | CVE-2026-45693 | Unauthenticated path traversal in FacturaScripts ERP exposes sensitive financial records, invoices, and database backups, directly impacting the Finance DPI sector. | FacturaScripts users face a critical unauthenticated path traversal flaw (CVE-2026-45693) that leaks invoices, tax records, and full database backups. Finance and accounting teams should patch to v2026.2 immediately to protect sensitive transaction data. |
| 4 | 2 | CVE-2026-47677 | Critical unauthenticated authentication bypass in core accounting/invoicing software, enabling full account takeover and direct access to financial records and fiscal data (Finance sector). | Accounting systems are often overlooked in perimeter security, but CVE-2026-47677 shows how a missing rate-limit on a 2FA endpoint can lead to full financial data compromise in under three minutes. Patch FacturaScripts immediately and verify internal exposure controls. |
| 4 | 2 | CVE-2026-64884 | Critical sandbox escape in dotCMS impacts government, healthcare, and finance portals relying on the platform for public-facing services. | dotCMS deployments across government, healthcare, and finance should prioritize patching CVE-2026-64884, as this authenticated sandbox escape can lead to full server compromise and data breaches on critical public portals. |
| 4 | 2 | CVE-2026-77526 | Finance sector: RCE in accounting/invoicing software threatens financial data integrity, tax compliance records, and regulatory reporting. | Accounting platforms are core financial infrastructure. CVE-2026-77526 enables authenticated RCE on FacturaScripts, risking sensitive transaction and tax data. Apply the v2026.3 patch and restrict upload directories to safeguard financial operations. |
| 3 | 2 | CVE-2026-115991 | TIER 2 unauthenticated credential and account data exposure on public-facing enterprise CMS, risking account takeover across regulated sector web portals. | Public-facing enterprise CMS deployments face critical unauthenticated credential exposure via default API endpoints. Organizations running dotCMS for citizen or customer portals must patch immediately to prevent automated account takeover. |
| 3 | 2 | CVE-2026-126098 | Enterprise CMS privilege escalation risk for government and public-sector websites using dotCMS for citizen-facing portals. | A missing authorization flaw in dotCMS allows authenticated users to steal admin API tokens, threatening government and public-sector portals. Organizations should patch immediately and enforce strict token rotation to safeguard citizen-facing services. |
| 3 | 2 | CVE-2026-144419 | Tier 2 authorization bypass in Istio service mesh, a foundational cloud-native platform supporting regulated enterprise and DPI microservice architectures. | A trivial HTTP/2 case-sensitivity flaw in Istio’s authorization engine allows attackers to bypass DENY/ALLOW policies, posing a silent risk to cloud-native service meshes underpinning modern digital public infrastructure. Apply the vendor workaround or patch immediately. |
| 3 | 2 | CVE-2026-145061 | Tier 2 general infrastructure vulnerability in the Frappe/ERPNext framework enables authenticated email spoofing and restricted file access, posing active phishing and data leakage risks to regulated enterprises and public-sector deployments. | Active exploitation of a Frappe Framework authorization flaw is enabling credential-based email spoofing campaigns. Organizations running ERPNext or custom Frappe portals should patch immediately to protect against phishing and data exfiltration. |
| 2 | 2 | CVE-2026-120104 | General infrastructure CMS with default unauthenticated API access poses data leakage and compliance risks for public-sector and regulated enterprise deployments. | Enterprise CMS platforms often underpin citizen-facing and regulated services. This TIER 2 authorization bypass in dotCMS exposes restricted content by default, underscoring the need to harden API configurations and audit access controls in public digital infrastructure. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-115523.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115525.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115526.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115978.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115979.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115980.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115984.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115985.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115986.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115992.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-116971.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-11705.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118324.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118325.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118326.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120088.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120097.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120098.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120100.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120101.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120102.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120103.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120107.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120110.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120766.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120767.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120768.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120770.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121827.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123027.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125736.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126099.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126105.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126111.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126113.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129974.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130019.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130609.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132098.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132101.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132111.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132115.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132116.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135759.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135760.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135761.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137449.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139828.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139866.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141488.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144420.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144463.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144467.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144574.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144584.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144585.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144586.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144588.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144590.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144591.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144598.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144599.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144600.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144601.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144602.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144603.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144604.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144663.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144669.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144673.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144675.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144677.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144679.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144683.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144684.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144736.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144962.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145044.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145046.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145060.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145068.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145079.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145082.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145083.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145085.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145088.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145091.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145165.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145176.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145189.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145238.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145240.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145259.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145364.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145366.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145367.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145368.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145370.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145371.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145372.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45262.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45263.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-52896.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62360.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-64885.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-64886.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-80215.md` — heuristic TIER 3/4
