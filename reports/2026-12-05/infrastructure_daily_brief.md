# **Infrastructure Daily Brief: 2026-12-05**

**Infrastructure Daily Report TLP:GREEN Alert Id: cac928e0 2026-12-06 03:06:20**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-144489 (Tier 2)                                                         | 3.k      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.j      |
| Threats    | Joint advisory: state-sponsored spear-phishing campaigns targeting ...           | 1.a      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.i      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.i      |
| Threats    | 500+ Org Phishing Campaign: Critical Infrastructure Risk | Satyam ...            | 1.g      |
| Threats    | The risks of device code authentication for AI coding agents                     | 1.h      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.h      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.f      |
| Threats    | CVE-2026-136071                                                                  | 1.b      |
| Threats    | CVE-2026-145022                                                                  | 1.b      |
| Threats    | CVE-2026-77456                                                                   | 1.b      |
| Threats    | CVE-2026-81143                                                                   | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem)**

**PIR: 1.j**

Source: ketch Published: 2026-12-05

This report dissects the underground infrastructure ecosystem enabling large-scale phishing operations. It details how threat actors provision domains, configure mail servers, and rotate hosting providers to evade takedowns. Infrastructure defenders will find actionable indicators of compromise, architectural breakdowns of phishing-as-a-service platforms, and mitigation strategies for detecting and disrupting these hidden networks at the DNS and network layers.

___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting ...](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.a**

Source: ketch Published: 2026-12-05

A Five Eyes joint advisory warns of state-sponsored spear-phishing campaigns actively targeting critical national infrastructure sectors including energy, transport, and water. The report outlines attacker TTPs, targeted roles, and malicious payload delivery methods. Infrastructure operators are advised to implement enhanced email filtering, monitor for lateral movement indicators, and validate third-party access requests to mitigate persistent espionage threats.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing?trk=article-ssr-frontend-pulse_little-text-block)**

**PIR: 1.i**

Source: ketch Published: 2026-12-05

Researchers expose EvilTokens, a sophisticated campaign exploiting Microsoft device code authentication flows. The attack tricks users into entering verification codes on malicious sites, granting attackers full tenant access. The article provides technical analysis of the OAuth abuse vector, detection rules for anomalous device registrations, and hardening recommendations for identity administrators managing Entra ID environments.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.i**

Source: ketch Published: 2026-12-05

Huntress details a widespread campaign leveraging device code phishing to register hundreds of rogue devices across Entra ID tenants. The analysis covers the initial compromise vector, post-exploitation persistence techniques, and the impact on cloud identity governance. Defenders gain practical guidance on auditing device compliance, revoking unauthorized registrations, and configuring conditional access policies to block malicious OAuth flows.

___________________________________


# **[500+ Org Phishing Campaign: Critical Infrastructure Risk | Satyam ...](https://www.satyamrastogi.com/blog/500-org-phishing-campaign-supply-chain-critical-infrastructure-2026/)**

**PIR: 1.g**

Source: ketch Published: 2026-12-05

This analysis examines a coordinated phishing operation impacting over 500 organizations across aviation, energy, and logistics sectors. The campaign utilizes supply-chain-adjacent lures and credential harvesting portals to infiltrate critical infrastructure networks. The report provides threat intelligence on attacker infrastructure, email header analysis, and defensive playbooks for monitoring cross-organizational data exfiltration and compromised service accounts.

___________________________________


# **[The risks of device code authentication for AI coding agents](https://microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents)**

**PIR: 1.h**

Source: ketch Published: 2026-12-05

As AI coding agents gain enterprise adoption, this article highlights emerging risks tied to device code authentication workflows. Threat actors are exploiting automated agent prompts to harvest verification codes, bypassing traditional user-centric security controls. Infrastructure teams are advised to implement agent-specific identity boundaries, restrict OAuth scopes, and deploy behavioral monitoring to prevent automated credential theft and unauthorized system access.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.h**

Source: ketch Published: 2026-12-05

Microsoft researchers analyze a campaign combining AI-generated content with device code phishing to maximize success rates. The attackers use large language models to craft highly personalized, context-aware prompts that trick users into surrendering verification codes. The report details AI detection signatures, email content analysis, and identity protection strategies to mitigate next-generation, automation-driven credential theft attacks.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.f**

Source: ketch Published: 2026-12-05

Threat actors are capitalizing on real Microsoft 365 service disruptions to launch high-volume phishing campaigns across multiple industries. The article breaks down the social engineering tactics, fake status page clones, and credential harvesting mechanisms used during outages. Defenders learn how to establish trusted communication fallbacks, validate outage-related requests, and deploy rapid response filters to neutralize time-sensitive phishing lures.

___________________________________


# **[CVE-2026-136071](https://nvd.nist.gov/vuln/detail/CVE-2026-136071)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-05

Incorrect Privilege Assignment vulnerability in Tim's Solutions Tim’s Nextcloud SSO OAuth2 tims-nextcloud-sso-oauth2 allows Privilege Escalation.This issue affects Tim’s Nextcloud SSO OAuth2: from n/a before 2.1.0.

___________________________________


# **[CVE-2026-145022](https://nvd.nist.gov/vuln/detail/CVE-2026-145022)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-04

ZITADEL from 4.0.0 before 4.20.5 contains an MFA bypass vulnerability in Login V2 that allows attackers knowing a user's password to enroll new authenticators without verifying the enrolled second factor. Attackers can open setup pages like the passkey set page directly to register their own passkey, bypassing TOTP, OTP, or U2F and retaining access after password changes.

___________________________________


# **[CVE-2026-77456](https://nvd.nist.gov/vuln/detail/CVE-2026-77456)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-04

OpenID4VP is an open-source credential parsing library for SD-JWT VC and mDOC/mDL formats. Prior to version 0.9.0, verifyPresentation / verifyAuthorizationResponse return valid: true for presentations that carry no holder proof-of-possession and are not bound to the verifier's nonce. Because the issuer-signed material in a presentation (the SD-JWT issuer JWT + disclosures, or the mDOC issuerSigned structure) is disclosed to every verifier and is not secret, an attacker who observes one presentat

___________________________________


# **[CVE-2026-81143](https://nvd.nist.gov/vuln/detail/CVE-2026-81143)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-04

Dell Secure Connect Gateway - Virtual Edition, versions prior to 5.36.00.16, contains a Missing Authentication for Critical Function vulnerability. A low privileged local attacker could potentially exploit this vulnerability, leading to Remote execution.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-144489 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-144489)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-05

Zero-trust access gateway (Digital Identity/General Infrastructure) with unauthenticated DoS impacting public-facing edge deployments in regulated sectors.

*Deep dive: `TIER_2_CVE-2026-144489.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine