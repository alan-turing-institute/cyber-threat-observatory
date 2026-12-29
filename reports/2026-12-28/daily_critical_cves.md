# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-29 23:04:32Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-28`
- **Included count:** 20

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 1 | CVE-2026-145722 | Actively exploited unauthenticated RCE in internet-facing ZTNA gateways widely deployed by French government and public sector entities for secure remote access. | Critical, actively exploited RCE in Systancia ZTNA gateways threatens government and enterprise remote access infrastructure. With no workarounds available, public sector deployments relying on ANSSI-qualified edge security must patch immediately to prevent perimeter breaches. |
| 5 | 1 | CVE-2026-145723 | Critical ZTNA gateway privilege escalation exploited in the wild, directly impacting government deployments and digital identity/session mediation infrastructure. | A chained, in-the-wild exploit now grants full root access to internet-facing ZTNA gateways, threatening sovereign government networks and enterprise identity brokers. Patch immediately to protect critical remote access and session mediation infrastructure. |
| 5 | 2 | CVE-2026-160694 | Critical SAML authentication bypass in a widely used .NET identity library, directly impacting Digital Identity, government, healthcare, and finance SSO deployments. | A critical flaw in a popular .NET SAML library allows attackers to forge authentication tokens and bypass login controls. Organizations relying on federated identity for citizen or enterprise services should patch immediately or restrict ACS endpoints to POST-only. |
| 5 | 2 | CVE-2026-160870 | Directly compromises OAuth token exchange and identity authentication flows in public-facing API gateways, impacting Digital Identity infrastructure. | Public-facing identity providers using Fusio API management are at risk of OAuth token theft via a backslash-based open redirect. Patching and strict redirect_uri validation are critical to protect citizen and enterprise authentication flows. |
| 5 | 2 | CVE-2026-160887 | Critical authentication bypass in a public-facing identity access gateway/SSO federation point, breaking multi-tenant session isolation and enabling cross-organization resource access. | A critical flaw in Pangolin’s identity gateway allows attackers to bypass authentication and jump between tenant sessions using a simple cache trick. For organizations relying on SSO and federated access, this underscores the need to patch session management logic and enforce strict resource binding. |
| 5 | 2 | CVE-2026-160897 | Critical MFA bypass in an open-source IdAM/SSO provider directly impacts the Digital Identity sector by undermining core authentication and multi-factor controls. | A critical MFA bypass in Authorizer (CVE-2026-160897) allows attackers to bypass TOTP and passkeys by intercepting email or SMS OTPs. Organizations using this IdAM stack for SSO should patch to v2.5.4 immediately to secure their digital identity infrastructure. |
| 4 | 2 | CVE-2026-160675 | Critical unverified password change flaw in a web framework enables unauthenticated root account takeover, directly impacting Digital Identity and authentication infrastructure. | A TIER 2 vulnerability in the Magic web framework allows attackers to bypass authentication and hijack root accounts via a flawed password reset flow. Organizations relying on self-hosted IdAM and web platforms should patch immediately to protect credential integrity. |
| 4 | 1 | CVE-2026-160777 | Critical unauthenticated RCE in an MSP PSA platform that manages IT infrastructure for government and financial sector clients, enabling credential theft and lateral movement into managed environments. | MSPs and public-sector IT teams must patch HaloPSA immediately: a critical, actively exploited RCE allows attackers to bypass authentication, steal integration credentials, and pivot into managed client environments. Secure your PSA stack before it becomes a gateway to government and financial data. |
| 4 | 2 | CVE-2026-161164 | Impacts Digital Identity and General Infrastructure by bypassing TLS certificate validation, undermining trust chains for government, financial, and identity-anchored Node.js services. | A cryptographic bypass in the widely used node-forge library could silently alter certificate fields, undermining TLS trust chains for digital identity and regulated services. Patching to v1.4.6 is critical for any Node.js infrastructure handling authentication or mTLS. |
| 3 | 2 | CVE-2026-138589 | TIER 2 unauthenticated remote DoS in internet-facing enterprise video conferencing infrastructure, with explicit secondary relevance to Government and Healthcare deployments relying on secure remote collaboration. | An unauthenticated remote DoS in Pexip Infinity could disrupt critical video conferencing services for government and healthcare organizations. With no vendor mitigations available, patching to v42.1 is essential to maintain availability for internet-facing collaboration nodes. |
| 3 | 2 | CVE-2026-138598 | Unauthenticated info disclosure in enterprise video conferencing infrastructure explicitly noted for deployment across Government, Healthcare, and Finance. | Secure collaboration platforms are vital for regulated sectors, but exposed admin endpoints can leak full system configs and credentials. Ensure Pexip Infinity management nodes are network-segmented and patched to protect cross-sector meeting infrastructure. |
| 3 | 2 | CVE-2026-160620 | Privilege escalation in widely deployed enterprise print management software impacts government and healthcare document workflows and internal infrastructure security. | Enterprise print servers in government and healthcare face a critical privilege escalation flaw that lets attackers hijack admin accounts via Unicode tricks. Patching or disabling self-registration is essential to protect sensitive document logs and internal networks. |
| 3 | 1 | CVE-2026-160790 | Critical telecom infrastructure vulnerability enabling unauthenticated credential theft and call interception, explicitly impacting enterprise and public sector voice networks. | Actively exploited path traversal in MikoPBX exposes SIP credentials and enables toll fraud across enterprise and public sector voice networks. Patch immediately to protect critical communications infrastructure. |
| 3 | 2 | CVE-2026-160819 | Widely adopted in government and public sector for internal knowledge management, making it a relevant general infrastructure target for state-facing collaboration platforms. | XWiki’s default configuration leaves a critical RCE vector open to unauthenticated users, requiring only an admin click to compromise the server. Public sector and government agencies relying on XWiki for internal documentation should prioritize patching or disabling the vulnerable wiki creation page. |
| 3 | 2 | CVE-2026-160836 | Foundational PostgreSQL/OIDC authentication library flaw enabling superuser impersonation, impacting regulated data layers relying on secure database access. | A TIER 2 flaw in a core PostgreSQL wire library shows how misconfigured OIDC claim validation can bypass database auth entirely. Regulated sectors using OIDC for backend data access should verify sub-claim enforcement and patch immediately. |
| 3 | 2 | CVE-2026-160954 | TIER 2 unauthenticated SQLi in internet-facing SOGo groupware, a foundational collaboration stack explicitly deployed across public and commercial sectors for enterprise email and calendar services. | Critical unauthenticated SQL injection in SOGo groupware (CVE-2026-160954) enables full account takeover via a single crafted cookie. Public-sector and enterprise IT teams should prioritize patching this internet-facing collaboration server immediately. |
| 3 | 2 | CVE-2026-161287 | Foundational Node.js TLS/crypto library posing a supply-chain DoS risk to Digital Identity, Finance, and Government services relying on public-facing TLS termination. | A TIER 2 DoS in the widely used node-forge TLS library highlights a critical supply-chain risk for public-facing digital services. Regulated sectors relying on Node.js for TLS termination should prioritize patching to v1.4.6 to prevent event-loop blocking and service disruption. |
| 3 | 2 | CVE-2026-161320 | TIER 2 certificate validation bypass in node-forge compromises TLS trust chains, directly impacting secure communications and digital identity verification in regulated environments. | A TIER 2 vulnerability in the widely deployed node-forge crypto library allows attackers to bypass certificate validation, enabling unauthorized CA issuance and potential MITM attacks. Essential patching for any DPI or enterprise system relying on JavaScript-based TLS verification. |
| 2 | 2 | CVE-2026-160617 | General enterprise infrastructure widely deployed in government and healthcare IT; API configuration exposure can accelerate lateral movement in regulated networks. | Often overlooked in public-sector and healthcare networks, this TIER 2 print management API flaw demonstrates how low-privilege access can be chained to expose critical infrastructure secrets. Strict network segmentation and timely patching remain vital for regulated environments. |
| 1 | 2 | CVE-2026-160956 | TIER 2 authenticated RCE in SOGo groupware, explicitly noted as deployed across public sectors and enterprises. | SOGo groupware faces a TIER 2 authenticated RCE via calendar parsing. While not sector-specific, its widespread use in public sector and enterprise environments warrants immediate patching to v5.12.13. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-138592.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138594.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138595.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138596.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138597.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140889.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147839.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149663.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152001.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155828.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157205.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157206.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160621.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160650.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160656.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160658.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160659.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160661.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160662.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160663.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160666.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160667.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160668.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160669.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160673.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160674.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160824.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160835.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160838.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160840.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160841.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160847.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160848.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160856.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160863.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160866.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160880.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160883.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160888.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160890.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160891.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160913.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160941.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160947.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160949.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160951.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160967.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161167.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161174.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161178.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161180.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161184.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161185.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161188.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161194.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161196.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161198.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161203.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161254.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161262.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161268.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161273.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161277.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161278.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161279.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161280.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161281.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161284.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161286.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161290.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161318.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-161319.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19242.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93906.md` — heuristic TIER 3/4
