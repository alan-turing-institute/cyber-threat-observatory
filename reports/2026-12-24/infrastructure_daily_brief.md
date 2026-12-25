# **Infrastructure Daily Brief: 2026-12-24**

**Infrastructure Daily Report TLP:GREEN Alert Id: 401370bc 2026-12-25 13:44:55**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-159037 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159194 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159278 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159417 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159420 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159421 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159331 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159435 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-128953 (Tier 2)                                                         | 3.k      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.b      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.d      |
| Threats    | Access granted: phishing with device code authorization for account takeover     | 1.b      |
| Threats    | Storm-2372 conducts device code phishing campaign                                | 1.c      |
| Threats    | GhostCode: Dissecting a Novel Device Code Phishing Kit                           | 1.c      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.e      |
| Threats    | CVE-2026-17205                                                                   | 1.b      |
| Threats    | CVE-2026-159120                                                                  | 1.b      |
| Threats    | CVE-2026-19495                                                                   | 1.b      |
| Threats    | CVE-2026-157120                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.b**

Source: ketch Published: 2026-12-24

This multi-stage campaign exploits corporate compliance training portals to deliver Adversary-in-the-Middle phishing pages. By intercepting MFA tokens in real-time, attackers bypass traditional authentication controls. Infrastructure teams must implement token binding, deploy phishing-resistant MFA methods, and monitor for anomalous OAuth consent flows to prevent account takeover.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.a**

Source: ketch Published: 2026-12-24

This report dissects the underground infrastructure supporting large-scale phishing operations, revealing how threat actors leverage bulletproof hosting, domain generation algorithms, and proxy networks to evade takedowns. IT defenders can use these insights to enhance DNS sinkholing, improve threat intelligence feeds, and strengthen perimeter monitoring against rapidly rotating phishing domains.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-24

EvilTokens represents a sophisticated evolution in device code phishing, leveraging automated token exchange and session hijacking techniques. The report details the malware’s architecture, communication channels, and evasion tactics. Defenders should focus on endpoint detection rules, network traffic analysis for OAuth endpoints, and restricting device code grant flows where possible.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.d**

Source: ketch Published: 2026-12-24

Attackers are now deploying generative AI to craft highly personalized device code phishing prompts that bypass traditional email filters. This campaign demonstrates how AI dynamically adjusts language and branding to match target organizations, increasing click-through rates. Defenders should prioritize behavioral analytics, user training on OAuth consent prompts, and conditional access policies to mitigate token theft.

___________________________________


# **[Access granted: phishing with device code authorization for account takeover](https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.b**

Source: ketch Published: 2026-12-24

This analysis explores how threat actors abuse device code authorization flows to bypass MFA and achieve persistent account access. By mimicking legitimate Microsoft 365 and Azure portals, attackers trick users into entering verification codes. Defenders must enforce phishing-resistant authentication, monitor for suspicious device code grants, and implement zero-trust identity architectures.

___________________________________


# **[Storm-2372 conducts device code phishing campaign](https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-24

APT group Storm-2372 has shifted tactics to target enterprise identity systems via device code phishing, exploiting legitimate OAuth flows to harvest valid access tokens. The campaign emphasizes the need for continuous identity monitoring, anomaly detection in authentication logs, and strict conditional access policies to neutralize state-sponsored credential theft attempts.

___________________________________


# **[GhostCode: Dissecting a Novel Device Code Phishing Kit](https://esentire.com/blog/ghostcode-dissecting-a-novel-device-code-phishing-kit)**

**PIR: 1.c**

Source: ketch Published: 2026-12-24

GhostCode introduces a modular phishing kit designed specifically for device code authorization attacks, featuring automated victim tracking and dynamic landing page generation. Security teams can use the provided IOCs to update WAF rules, enhance email gateway filtering, and educate users on recognizing fake device code prompts in corporate environments.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.e**

Source: ketch Published: 2026-12-24

Researchers mapped a sprawling Gophish deployment spanning multiple continents, exposing how open-source phishing frameworks are weaponized for enterprise targeting. The analysis highlights infrastructure patterns, certificate usage, and hosting providers commonly abused by threat actors. Network defenders can leverage these indicators to block malicious C2 traffic, harden web proxies, and detect unauthorized phishing kit deployments.

___________________________________


# **[CVE-2026-17205](https://nvd.nist.gov/vuln/detail/CVE-2026-17205)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-23

IBM Security Verify Access 10.0 through 10.0.9.4 Interim Fix 001 and IBM Verify Identity Access 11.0 through 11.0.3.2 Interim Fix 001 Appliance could allow a remote attacker to bypass authentication due to improper authentication and certificate validation.

___________________________________


# **[CVE-2026-159120](https://nvd.nist.gov/vuln/detail/CVE-2026-159120)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-23

A flaw in password reset handling in the Ops Manager login service can expose a valid password reset credential to an unauthenticated party. This affects user accounts that have no local password stored, which can happen after an instance moves from external authentication (LDAP, SAML or OIDC) to local authentication. An unauthenticated party could then set a new password on such an account and gain access with all of that user's privileges.

___________________________________


# **[CVE-2026-19495](https://nvd.nist.gov/vuln/detail/CVE-2026-19495)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-23

IBM Security Verify Access 10.0 through 10.0.9.4 Interim Fix 001 and IBM Verify Identity Access 11.0 through 11.0.3.2 Interim Fix 001 Appliance could allow a remote attacker to forge security tokens due to improper authentication.

___________________________________


# **[CVE-2026-157120](https://nvd.nist.gov/vuln/detail/CVE-2026-157120)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-23

EFence developed by Thinking Software Technology has a Missing Authentication vulnerability, allowing unauthenticated remote attackers to remove mobile device management control using a valid registration ID.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-159037 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159037)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Foundational PostgreSQL ODBC driver vulnerability impacting data access layers across Government, Finance, and Healthcare digital infrastructure.

*Deep dive: `TIER_2_CVE-2026-159037.md`*

___________________________________


# **[CVE-2026-159194 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159194)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Foundational CI/CD and source control platform actively exploited in the wild, threatening software supply chain integrity and secret management across public and regulated infrastructure.

*Deep dive: `TIER_2_CVE-2026-159194.md`*

___________________________________


# **[CVE-2026-159278 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159278)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Impacts government CSIRT/CERT digital forensics infrastructure by allowing unauthenticated local file reads and internal network reconnaissance via default Lookyloo configurations.

*Deep dive: `TIER_2_CVE-2026-159278.md`*

___________________________________


# **[CVE-2026-159417 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159417)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Critical account takeover in Convex Auth compromises phone-based sign-in, directly impacting Digital Identity and authentication infrastructure.

*Deep dive: `TIER_2_CVE-2026-159417.md`*

___________________________________


# **[CVE-2026-159420 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159420)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Digital Identity: Rate-limit bypass in Convex Auth enables brute-force of password reset/verification codes, risking account takeover in internet-facing authentication flows.

*Deep dive: `TIER_2_CVE-2026-159420.md`*

___________________________________


# **[CVE-2026-159421 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159421)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Critical authentication bypass in Convex Auth enables brute-force OTP/code guessing, directly impacting Digital Identity and IdAM systems.

*Deep dive: `TIER_2_CVE-2026-159421.md`*

___________________________________


# **[CVE-2026-159331 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159331)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Finance sector relevance: self-hosted personal finance manager with hard-coded JWT secret enables full account takeover and exposure of bank sync/transaction data.

*Deep dive: `TIER_2_CVE-2026-159331.md`*

___________________________________


# **[CVE-2026-159435 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159435)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

Network configuration management tool with SSO authentication bypass, relevant to government and enterprise infrastructure deployments.

*Deep dive: `TIER_2_CVE-2026-159435.md`*

___________________________________


# **[CVE-2026-128953 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-128953)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-24

General infrastructure vulnerability in enterprise server management tools explicitly tied to government and public sector data center deployments.

*Deep dive: `TIER_2_CVE-2026-128953.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine