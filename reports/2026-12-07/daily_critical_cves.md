# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-08 12:17:54Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-07`
- **Included count:** 22

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-103639 | Critical authentication bypass in ZTNA captive portals enables unauthenticated admin takeover, directly impacting Digital Identity and Government/Finance network access controls. | ZTNA gateways are the front door for secure access, but a critical flaw in Genian's captive portal lets attackers bypass auth and seize admin control via passkey registration. Patching is urgent for any org relying on this for identity verification and network segmentation. |
| 5 | 2 | CVE-2026-146633 | Directly impacts Digital Identity infrastructure by bypassing OIDC audience validation in a core IdAM SDK, enabling session hijacking and account takeover. | A missing audience check in a popular IdAM SDK could let attackers hijack user sessions via replayed OIDC tokens. For DPI and enterprise identity teams, this underscores why strict token validation remains non-negotiable in public-facing authentication flows. |
| 5 | 2 | CVE-2026-146634 | Directly compromises core IdAM authentication flows and session integrity in the Digital Identity sector via OAuth token theft. | A high-severity open redirect in a popular IdAM SDK enables full account takeover via stolen Apple OAuth tokens. Organizations relying on third-party authentication must patch immediately and enforce strict redirect allowlisting to protect citizen and enterprise identity flows. |
| 5 | 2 | CVE-2026-146635 | TIER 2 open redirect in SuperTokens Python SDK enables full account takeover via Apple OAuth callback token leakage, directly impacting Digital Identity infrastructure. | A TIER 2 flaw in the SuperTokens Python SDK allows attackers to hijack Apple OAuth callbacks and steal ID tokens, leading to full account takeover. Organizations relying on this IdP SDK for citizen or enterprise authentication should patch immediately to protect digital identity flows. |
| 5 | 2 | CVE-2026-146636 | Directly compromises OAuth authentication flows and session integrity in IdAM systems, posing account takeover risks for Digital Identity platforms. | A TIER 2 flaw in the SuperTokens Golang SDK turns Apple Sign-In callbacks into credential traps, highlighting why strict redirect validation is non-negotiable for digital identity infrastructure. |
| 5 | 2 | CVE-2026-77476 | Hits the Digital Identity sector by breaking core IAM/SSO authorization boundaries in MaxKey, enabling cross-application ticket reuse and lateral movement within enterprise identity ecosystems. | A TIER 2 flaw in MaxKey's CAS implementation allows authenticated users to bypass per-app authorization by reusing service tickets. For any organization relying on centralized IAM for citizen or enterprise services, this breaks the trust boundary between integrated applications. |
| 5 | 2 | CVE-2026-96781 | Directly compromises core IAM/SSO infrastructure (OAuth/OIDC/SAML), enabling full identity provider takeover and lateral movement across integrated digital services. | A critical authorization bypass in MaxKey’s IAM/SSO platform allows attackers with default API credentials to reset any user’s password—including admins—granting full identity provider takeover. For organizations relying on OAuth/OIDC/SAML for digital services, patching to v4.2.0 and rotating API keys is urgent. |
| 5 | 2 | CVE-2026-96783 | Critical IAM/SSO vulnerability allowing unauthenticated JWT forgery and full admin takeover, directly impacting Digital Identity infrastructure. | A hard-coded RSA key in a popular open-source SSO platform lets attackers forge admin tokens out-of-the-box. For any organization relying on MaxKey for digital identity, regenerating keys or patching isn't just best practice—it's urgent. |
| 5 | 2 | CVE-2026-96784 | Critical unauthenticated passkey registration bypass in MaxKey SSO/IAM platform enables full account takeover, directly impacting Digital Identity infrastructure. | A zero-barrier authentication bypass in the open-source MaxKey SSO platform allows attackers to hijack admin accounts via passkey registration. Organizations relying on IAM gateways for digital identity must patch immediately to prevent systemic credential compromise. |
| 4 | 2 | CVE-2026-104088 | Critical authorization bypass in OpenBao enables unauthenticated token issuance with elevated policies, directly impacting Digital Identity and secrets management infrastructure. | A critical flaw in OpenBao allows attackers to bypass authorization and issue high-privilege tokens, underscoring the need for strict network segmentation and rapid patching in identity and secrets management stacks. |
| 4 | 2 | CVE-2026-143522 | TIER 2 Linux kernel remote DoS flaw underpins all public-facing digital infrastructure, requiring immediate patching for government, finance, and healthcare cloud/gateway deployments. | A critical, unauthenticated Linux kernel flaw (CVE-2026-143522) can crash internet-facing servers via crafted tunnel packets. While no wild exploitation is confirmed yet, its foundational role in public infrastructure makes patching a top priority for DPI operators. |
| 4 | 2 | CVE-2026-145693 | Actively exploited XSS in Microsoft Exchange OWA threatens foundational enterprise email and national communication backbones, requiring immediate emergency mitigation. | Microsoft Exchange OWA faces active wild exploitation via a critical XSS flaw (CVE-2026-145693), now on CISA KEV. While default mitigations are available, organizations must verify EEMS status immediately to protect critical email infrastructure and prevent credential harvesting. |
| 4 | 2 | CVE-2026-146579 | Directly impacts Digital Identity infrastructure by enabling OAuth token theft and account takeover in public-facing authentication endpoints. | Public-facing OAuth endpoints using FeathersJS are vulnerable to open redirects that leak access tokens. Patching authentication modules is critical to protect citizen and enterprise identity flows from phishing-driven account takeovers. |
| 4 | 2 | CVE-2026-146604 | Unauthenticated SQLi in a public-facing e-commerce platform enables admin credential theft and payment/transaction data exposure, directly impacting the Finance sector. | E-commerce platforms handling public payments are prime targets: CVE-2026-146604 exposes an unauthenticated SQL injection in CRMEB that bypasses filters to steal admin hashes. Finance and retail operators should prioritize patching or WAF tuning to protect transaction data and customer accounts. |
| 4 | 2 | CVE-2026-62375 | TIER 2 DoS in OpenDJ LDAP directory service directly threatens Digital Identity infrastructure by disrupting authentication and authorization backends. | A TIER 2 DoS flaw in OpenDJ (CVE-2026-62375) shows how unchecked LDAP search parameters can crash identity directories. For DPI and regulated sectors, hardening VLV access controls and patching to 5.1.2 is critical to keep authentication services online. |
| 4 | 2 | CVE-2026-62970 | Authentication bypass in Nextcloud MCP Server risks AI agent privilege escalation and data leakage in government, healthcare, and finance deployments relying on self-hosted collaboration stacks. | Nextcloud’s widespread use in regulated sectors makes this internal auth bypass a critical lateral movement risk. Patching the MCP Server is essential to protect AI-integrated data sovereignty deployments from unauthorized scope manipulation. |
| 4 | 2 | CVE-2026-88990 | RCE in Silverstripe CMS workflow module widely deployed across government and public-sector digital services. | Government websites running Silverstripe CMS face RCE risks via a workflow module vulnerability. While it requires admin access, patching is critical to protect civic infrastructure from post-compromise escalation. |
| 4 | 2 | CVE-2026-97388 | Finance sector: Critical SSRF in e-commerce PayPal plugin enables unauthenticated OAuth token theft and fraudulent refunds, directly impacting payment processing rails and merchant accounts. | Payment gateways are prime targets for automated financial fraud. This critical SSRF in a popular e-commerce plugin allows attackers to steal OAuth tokens and trigger unauthorized refunds without authentication. Merchants must patch immediately to protect transaction integrity. |
| 3 | 2 | CVE-2026-142119 | Unauthenticated RCE in a widely deployed enterprise collaboration suite frequently adopted by public-sector and regulated organizations for document management and remote access. | Public-sector and regulated enterprises relying on ONLYOFFICE Workspace for document collaboration should prioritize patching this critical unauthenticated RCE. With a ready-to-use exploit and default vulnerable configurations on Linux, it poses a direct risk to sensitive institutional data and remote access portals. |
| 3 | 2 | CVE-2026-146598 | Bastion/PAM gateway DoS disrupts secure remote access to regulated sector systems (government, finance, healthcare). | A TIER 2 memory exhaustion flaw in Warpgate bastion hosts can trigger gateway-wide outages, blocking secure access to critical government and enterprise infrastructure. Patching to v0.31.1 is essential to maintain availability for regulated remote access channels. |
| 3 | 2 | CVE-2026-84991 | Disrupts Digital Identity and Finance workflows by enabling unauthenticated DoS against OTP delivery and transaction alert webhooks. | A pre-auth DoS in a widely used WhatsApp Business API middleware can knock out OTP delivery and financial transaction alerts. Teams relying on automated messaging for identity verification or customer notifications should patch or enforce reverse-proxy size limits immediately. |
| 3 | 2 | CVE-2026-88991 | SSTI/RCE in Silverstripe CMS UserForms module, widely deployed across government and municipal web infrastructure. | Silverstripe CMS, a staple in government and municipal web deployments, faces a critical SSTI flaw enabling RCE. While gated by admin credentials, compromised author accounts could turn public contact forms into backdoors for civic services. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2025-59173.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-102355.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-104193.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-104819.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115279.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119327.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124042.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124045.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124047.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124049.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124050.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124051.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124053.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124054.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133539.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133540.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133541.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135214.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135216.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138024.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141137.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141260.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143506.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143507.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143510.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143517.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143540.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143551.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143754.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143755.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143757.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145373.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145886.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145913.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145918.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146588.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146597.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146609.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146610.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146613.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146654.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146675.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146676.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146677.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146755.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146758.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-61727.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77245.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77475.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-96782.md` — heuristic TIER 3/4
