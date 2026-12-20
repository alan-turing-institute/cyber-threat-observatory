# **Infrastructure Daily Brief: 2026-12-14**

**Infrastructure Daily Report TLP:GREEN Alert Id: 59d35584 2026-12-19 04:36:46**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-150223 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150811 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151147 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151534 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-107105 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-112930 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147453 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151154 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-123729 (Tier 2)                                                         | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.c.1    |
| Threats    | Hostile Harbor Phishing Kit: Scripted Account Takeover | Huntress                | 1.b.2    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.c.3    |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a.1    |
| Threats    | Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK                      | 1.e.1    |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.f.1    |
| Threats    | The Infrastructure Behind Phishing | Zerot Security Research                     | 1.a.3    |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.d.1    |
| Threats    | CVE-2026-127227                                                                  | 1.b      |
| Threats    | CVE-2026-152871                                                                  | 1.b      |
| Threats    | CVE-2026-151197                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.c.1**

Source: ketch Published: 2026-12-14

This Huntress analysis details a widespread campaign exploiting Microsoft 365 device code authentication flows to register rogue Entra ID applications. Attackers trick users into authorizing malicious apps, granting persistent API access without passwords. Defenders must audit Entra ID consent policies, enforce admin consent requirements, and monitor for unusual device code grant events. The article outlines detection queries for Microsoft Graph and recommends conditional access rules to mitigat

___________________________________


# **[Hostile Harbor Phishing Kit: Scripted Account Takeover | Huntress](https://www.huntress.com/blog/hostile-harbor-phishing-kit)**

**PIR: 1.b.2**

Source: ketch Published: 2026-12-14

Huntress researchers dissect the Hostile Harbor phishing kit, revealing automated scripts that facilitate rapid account takeover post-initial compromise. The kit leverages dynamic form generation and session hijacking techniques to bypass standard web application firewalls. Infrastructure defenders should monitor for anomalous POST requests to known kit endpoints and implement strict session validation. The report provides IOCs, network signatures, and architectural diagrams to aid in blocking k

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.c.3**

Source: ketch Published: 2026-12-14

Microsoft researchers trace the root cause of device code phishing to the EvilTokens toolkit, which automates token theft and session persistence. The campaign abuses OAuth 2.0 device authorization grants to bypass MFA. The report details network indicators, malicious redirect URIs, and token validation bypasses. Infrastructure teams should implement strict OAuth scope restrictions, monitor for suspicious device code flows, and deploy token binding controls to neutralize stolen credentials.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.a.1**

Source: ketch Published: 2026-12-14

Microsoft Security researchers map the underground infrastructure supporting global phishing operations, highlighting shared hosting providers, bulletproof domains, and CDN abuse. The report emphasizes how threat actors rotate infrastructure rapidly to evade takedowns. IT defenders can leverage passive DNS, certificate transparency logs, and threat intelligence feeds to identify emerging phishing networks. The analysis provides actionable guidance for blocking infrastructure at the network perim

___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.e.1**

Source: ketch Published: 2026-12-14

CloudSEK tracks the BigBear 2.0 campaign utilizing Evilginx2, a reverse proxy phishing tool that captures MFA tokens by sitting between users and legitimate login pages. The analysis reveals infrastructure patterns, including fast-flux DNS and compromised legitimate domains. Defenders should deploy browser isolation, monitor for proxy-based authentication anomalies, and block known Evilginx2 signatures. The report includes network IOCs and detection logic for identifying proxy-mediated credentia

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.f.1**

Source: ketch Published: 2026-12-14

Proofpoint analyzes the strategic shift toward device code phishing as a primary vector for identity takeover. Attackers exploit the convenience of device code flows to circumvent password-based defenses and MFA. The report outlines campaign tactics, user targeting methods, and infrastructure reuse patterns. IT teams should prioritize user education on device code prompts, enforce strict consent policies, and deploy behavioral analytics to detect anomalous authentication requests across enterpri

___________________________________


# **[The Infrastructure Behind Phishing | Zerot Security Research](https://research.zerot-security.com/the-infrastructure-behind-phishing/)**

**PIR: 1.a.3**

Source: ketch Published: 2026-12-14

Zerot Security Research examines the technical foundations of modern phishing campaigns, focusing on domain registration patterns, hosting provider abuse, and SSL certificate manipulation. The study highlights how attackers leverage cloud services and free hosting to scale operations. Infrastructure defenders can improve detection by analyzing WHOIS data, monitoring certificate transparency feeds, and implementing DNS sinkholing. The article provides a framework for proactive infrastructure thre

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.d.1**

Source: ketch Published: 2026-12-14

Microsoft researchers document an AI-driven campaign that automates device code phishing at scale, using generative models to craft highly convincing prompts and landing pages. The attack chain combines AI-generated content with automated token harvesting infrastructure. Defenders should monitor for rapid domain registration spikes, analyze AI-generated text patterns in phishing emails, and strengthen endpoint detection for automated browser interactions. The report provides technical indicators

___________________________________


# **[CVE-2026-127227](https://nvd.nist.gov/vuln/detail/CVE-2026-127227)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-15

A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

___________________________________


# **[CVE-2026-152871](https://nvd.nist.gov/vuln/detail/CVE-2026-152871)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-15

python3-saml through 1.16.0 contains a metadata signature wrapping vulnerability in OneLogin_Saml2_Utils.validate_metadata_sign() that fails to verify the signature Reference URI targets the trusted root element. Attackers who can supply or alter SAML metadata can nest a genuinely signed descriptor inside a forged root EntityDescriptor with attacker-chosen entityID, SSO endpoint and certificate to impersonate the identity provider and log in as any user.

___________________________________


# **[CVE-2026-151197](https://nvd.nist.gov/vuln/detail/CVE-2026-151197)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-14

Electronic Document and Records Management System developed by 2100 Technology has an Improper Authentication vulnerability. Unauthenticated remote attackers can bypass the authentication mechanism to access official document attachments.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-150223 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150223)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

Finance sector: unauthenticated account takeover in a widely deployed invoicing platform enables financial fraud and sensitive business data exposure.

*Deep dive: `TIER_2_CVE-2026-150223.md`*

___________________________________


# **[CVE-2026-150811 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150811)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

Hard-coded JWT secret in a public-facing API framework starter enables authentication bypass and identity assumption, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-150811.md`*

___________________________________


# **[CVE-2026-151147 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151147)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

ReDoS in a zero-trust identity-aware access gateway causes multi-tenant DoS, impacting Digital Identity and General Infrastructure availability.

*Deep dive: `TIER_2_CVE-2026-151147.md`*

___________________________________


# **[CVE-2026-151534 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151534)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

TIER 2 DoS in widely used PHP JWT libraries disrupts token-based authentication and OIDC/OAuth flows critical to Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-151534.md`*

___________________________________


# **[CVE-2026-107105 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-107105)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

General infrastructure endpoint security management platform explicitly tied to government, finance, and healthcare deployments.

*Deep dive: `TIER_2_CVE-2026-107105.md`*

___________________________________


# **[CVE-2026-112930 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-112930)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

Foundational RTOS flaw impacting IoT edge devices and smart infrastructure telemetry/shells, posing systemic DoS risk to public and industrial digital services.

*Deep dive: `TIER_2_CVE-2026-112930.md`*

___________________________________


# **[CVE-2026-147453 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147453)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

Foundational Jakarta EE web framework underpinning public-facing enterprise portals; critical RCE risk via EL injection.

*Deep dive: `TIER_2_CVE-2026-147453.md`*

___________________________________


# **[CVE-2026-151154 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151154)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

General Infrastructure/Telecom: TIER 2 unauthenticated RCE in internet-exposed PBX systems supporting regulated enterprise communications.

*Deep dive: `TIER_2_CVE-2026-151154.md`*

___________________________________


# **[CVE-2026-123729 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-123729)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-14

General-purpose analytics framework explicitly noted for use across government, healthcare, and finance; unauthenticated file read risks exposure of credentials and configs in regulated deployments.

*Deep dive: `TIER_2_CVE-2026-123729.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine