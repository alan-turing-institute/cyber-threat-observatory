# **Infrastructure Daily Brief: 2026-12-29**

**Infrastructure Daily Report TLP:GREEN Alert Id: 8571af5e 2026-12-30 20:51:45**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-113590 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-161300 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162164 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-113586 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-113588 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-113591 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-139821 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160795 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-161360 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162005 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162083 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-161908 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-82515 (Tier 2)                                                          | 3.k      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.g      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.h      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.g      |
| Threats    | Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale | Microsoft  | 1.f      |
| Threats    | Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK                      | 1.f      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.g      |
| Threats    | Access granted: phishing with device code authorization for account takeover     | 1.g      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign - Censys    | 1.a      |
| Threats    | CVE-2026-160651                                                                  | 1.b      |
| Threats    | CVE-2026-160675                                                                  | 1.b      |
| Threats    | CVE-2026-160694                                                                  | 1.b      |
| Threats    | CVE-2026-63468                                                                   | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.g**

Source: ketch Published: 2026-12-29

Microsoft researchers expose EvilTokens, a sophisticated kit exploiting OAuth device code flows to steal valid access tokens without triggering traditional MFA alerts. The breakdown covers token exchange mechanisms, consent phishing pages, and detection strategies. Defenders should monitor for anomalous device code authorizations and restrict public client app registrations in Entra ID.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.h**

Source: ketch Published: 2026-12-29

This report dissects the rapidly evolving infrastructure behind modern phishing campaigns, highlighting how threat actors leverage cloud services, domain generation algorithms, and proxy networks to evade detection. IT defenders can use these insights to enhance DNS filtering, monitor suspicious domain registration patterns, and harden email gateway rules against infrastructure-based evasion tactics.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations?hnt=z77taakcinhb)**

**PIR: 1.g**

Source: ketch Published: 2026-12-29

Huntress documents a targeted campaign exploiting M365 device code flows to register rogue applications in Entra ID, granting attackers persistent access. The report highlights misconfigured consent policies and detection gaps. IT infrastructure teams should audit app registration permissions, enforce admin consent workflows, and deploy automated response playbooks for suspicious OAuth activity.

___________________________________


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/)**

**PIR: 1.f**

Source: ketch Published: 2026-12-29

This deep dive examines Tycoon2FA, a commercial AiTM kit designed to intercept and relay MFA challenges in real-time. The report outlines its modular architecture, victim tracking dashboard, and evasion of conditional access policies. Identity defenders should prioritize phishing-resistant MFA, monitor for impossible travel patterns, and deploy session validation controls.

___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.f**

Source: ketch Published: 2026-12-29

CloudSEK analyzes the BigBear 2.0 campaign utilizing the Evilginx2 proxy tool to bypass multi-factor authentication. The article details proxy configurations, certificate pinning evasion, and session hijacking techniques. Infrastructure teams should review reverse proxy logs, enforce certificate transparency monitoring, and deploy browser isolation to mitigate AiTM attacks.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.g**

Source: ketch Published: 2026-12-29

Researchers detail a campaign combining generative AI with device code phishing to craft highly convincing, context-aware lures. The AI dynamically adjusts landing pages and token exchange prompts based on victim behavior. Infrastructure teams must enhance AI-generated content detection, monitor for rapid domain turnover, and enforce strict OAuth consent policies to block automated token theft.

___________________________________


# **[Access granted: phishing with device code authorization for account takeover](https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.g**

Source: ketch Published: 2026-12-29

Proofpoint analyzes how attackers abuse device code authorization flows to bypass traditional email security controls and achieve full account takeover. The article provides technical breakdowns of the OAuth abuse chain and detection signatures. Defenders should implement continuous authentication, monitor for unusual consent grants, and educate users on recognizing device code prompts.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign - Censys](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-29

Censys maps a widespread Gophish deployment spanning multiple continents, revealing how attackers automate credential harvesting at scale. The analysis tracks server fingerprints, campaign URLs, and victim targeting patterns. Network security teams can leverage these IOCs to update threat intelligence feeds, block known Gophish infrastructure, and implement advanced URL reputation filtering.

___________________________________


# **[CVE-2026-160651](https://nvd.nist.gov/vuln/detail/CVE-2026-160651)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

sshpiper before 1.6.4 contains an authentication bypass vulnerability in the kubernetes and yaml plugins, whose TestPassword() functions return true without configured htpasswd or authorized_keys. Unauthenticated remote attackers connecting with a matching username can log in with any password and reach upstream hosts or pods using stored keys, secrets or pods/exec access.

___________________________________


# **[CVE-2026-160675](https://nvd.nist.gov/vuln/detail/CVE-2026-160675)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

Magic before 24.5.19 contains an unverified password change vulnerability in the magic.auth.change-password slot that allows attackers to reset passwords without the old password or role verification. Attackers can register as root through a self-registration flow issuing server-signed tokens, then call PUT /magic/system/auth/change-password to take over the real root account.

___________________________________


# **[CVE-2026-160694](https://nvd.nist.gov/vuln/detail/CVE-2026-160694)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

ITfoxtec.Identity.Saml2 before 4.23.1 verifies the signature of an HTTP-Redirect binding message over a query string rebuilt by its own regex-based parser, but reads the SAML message itself from the web framework's parsed query collection. A remote attacker who holds any HTTP-Redirect SAMLResponse signed by a trusted identity provider, for example a signed LogoutResponse, can place a forged, unsigned SAMLResponse in front of it with a percent-encoded parameter name or a second '?' in the query s

___________________________________


# **[CVE-2026-63468](https://nvd.nist.gov/vuln/detail/CVE-2026-63468)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-29

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, the /xacml/policies import endpoint allows a realm administrator to select Java classes through the DataType attribute of AttributeValue elements in an imported XACML policy. XACMLPrivilegeUtils.createDefaultObject() invokes Class.forName(className).newInstance() before checking the entitlement type, so static initializers and no-argument constructors execute before a later instanceof check can reject the class. T

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-113590 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-113590)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

SQL injection in REDCap enables unauthenticated database compromise, directly threatening clinical research and patient data in Healthcare and Government deployments.

*Deep dive: `TIER_2_CVE-2026-113590.md`*

___________________________________


# **[CVE-2026-161300 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-161300)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Actively exploited directory traversal in mainframe access tools threatens core transaction processing and citizen/patient data in Finance, Government, and Healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-161300.md`*

___________________________________


# **[CVE-2026-162164 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162164)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Critical NoSQL injection in Meteor's passwordless auth package enables unauthenticated account takeover and TOTP bypass, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-162164.md`*

___________________________________


# **[CVE-2026-113586 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-113586)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

TIER 2 vulnerability in REDCap, a widely deployed healthcare research platform handling PHI, with chaining potential for unauthenticated configuration manipulation impacting clinical trial data integrity.

*Deep dive: `TIER_2_CVE-2026-113586.md`*

___________________________________


# **[CVE-2026-113588 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-113588)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Unauthenticated admin bypass in REDCap threatens sensitive clinical research and public health data in healthcare and government deployments.

*Deep dive: `TIER_2_CVE-2026-113588.md`*

___________________________________


# **[CVE-2026-113591 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-113591)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

TIER 2 authorization flaw in REDCap's EHR integration exposes protected patient data (PHI/MRNs) to unauthorized access and deletion, directly impacting healthcare digital infrastructure and compliance.

*Deep dive: `TIER_2_CVE-2026-113591.md`*

___________________________________


# **[CVE-2026-139821 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-139821)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Government/General Infrastructure: Compromises public research institutions and academic publishing platforms via active privilege escalation in foundational OJS/OMP stacks.

*Deep dive: `TIER_2_CVE-2026-139821.md`*

___________________________________


# **[CVE-2026-160795 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-160795)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

TIER 1 unauthenticated path traversal in foundational email/groupware platforms (SOGo/mailcow) actively exploited in the wild, threatening cross-sector and government communications infrastructure.

*Deep dive: `TIER_1_CVE-2026-160795.md`*

___________________________________


# **[CVE-2026-161360 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-161360)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Direct impact on Digital Identity infrastructure via MFA/SSO bypass and OAuth token manipulation in enterprise authentication stacks.

*Deep dive: `TIER_2_CVE-2026-161360.md`*

___________________________________


# **[CVE-2026-162005 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162005)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Unauthenticated SQL injection in pygeoapi, a framework widely deployed in government and civic geospatial data portals, enabling direct data breaches of public infrastructure.

*Deep dive: `TIER_2_CVE-2026-162005.md`*

___________________________________


# **[CVE-2026-162083 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162083)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Missing authorization in a Brazilian government cultural mapping and grant management platform enables cross-tenant data manipulation of public project budgets and schedules.

*Deep dive: `TIER_2_CVE-2026-162083.md`*

___________________________________


# **[CVE-2026-161908 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-161908)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

Unauthenticated RCE in XWiki collaboration platform, explicitly noted as impacting standard enterprise and public-sector IT infrastructure.

*Deep dive: `TIER_2_CVE-2026-161908.md`*

___________________________________


# **[CVE-2026-82515 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-82515)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-29

General infrastructure/DevOps: IaC platform component widely deployed in government, finance, and healthcare CI/CD pipelines, where unauthenticated RCE enables cloud credential theft and infrastructure takeover.

*Deep dive: `TIER_2_CVE-2026-82515.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine