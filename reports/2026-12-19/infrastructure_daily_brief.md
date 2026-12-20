# **Infrastructure Daily Brief: 2026-12-19**

**Infrastructure Daily Report TLP:GREEN Alert Id: 983383e9 2026-12-20 15:35:50**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-155441 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150191 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156004 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156180 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156102 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-91974 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-156035 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156099 (Tier 2)                                                         | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.b      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.a      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.b      |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.d      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.b      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.c      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.e      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.c      |
| Threats    | CVE-2026-155597                                                                  | 1.b      |
| Threats    | CVE-2026-91976                                                                   | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.b**

Source: ketch Published: 2026-12-19

Investigates a device code phishing wave resulting in unauthorized Entra ID application registrations. Highlights detection indicators, impact on identity governance, and steps to revoke rogue apps and harden consent policies.

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.a**

Source: ketch Published: 2026-12-19

Breaks down a multi-stage phishing operation using fake code of conduct portals to deploy Adversary-in-the-Middle proxies. Demonstrates token harvesting techniques and provides mitigation strategies for identity protection teams.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.b**

Source: ketch Published: 2026-12-19

Dives into the EvilTokens framework and its role in modern device code phishing. Explains token theft mechanics, infrastructure patterns, and defensive controls for identity teams to detect and block malicious token harvesting campaigns.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.d**

Source: ketch Published: 2026-12-19

Details a sophisticated campaign combining AI-generated content with Microsoft 365 device code phishing. Explains how attackers bypass traditional email filters, trick users into entering device codes, and harvest valid authentication tokens.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.b**

Source: ketch Published: 2026-12-19

Explores how device code phishing has evolved into a primary identity takeover vector. Analyzes attacker workflows, bypasses of MFA, and provides architectural recommendations for securing OAuth flows and monitoring anomalous device code usage.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.c**

Source: ketch Published: 2026-12-19

Analyzes the underground infrastructure supporting large-scale phishing operations, detailing domain registration patterns, hosting providers, and evasion techniques used by cybercriminal syndicates. Essential for defenders tracking malicious infrastructure.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.e**

Source: ketch Published: 2026-12-19

Documents a high-volume campaign exploiting Microsoft 365 service disruptions to deliver convincing phishing lures. Covers sector targeting, lure mechanics, and defensive recommendations for maintaining email security posture during critical outages.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-19

Examines a widespread phishing campaign leveraging the open-source Gophish framework across multiple continents. Highlights infrastructure footprints, certificate usage, and detection strategies for security teams monitoring large-scale credential harvesting.

___________________________________


# **[CVE-2026-155597](https://nvd.nist.gov/vuln/detail/CVE-2026-155597)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-18

ZITADEL from 4.15.2 before 4.20.8 contains a privilege escalation vulnerability that allows organization administrators to impersonate users in other organizations by creating service users with a chosen existing user ID. Attackers can supply a victim's userId via the Management API or User API v2, then issue personal access tokens, keys, or IdP links to gain the victim's roles, including IAM_OWNER.

___________________________________


# **[CVE-2026-91976](https://nvd.nist.gov/vuln/detail/CVE-2026-91976)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-19

Xen Orchestra xo-server-auth-ldap before 0.10.14 contains an authentication bypass vulnerability that allows remote attackers to sign in as any LDAP user by passing a null password to session.signIn. The null value skips empty-password checks and becomes an LDAP unauthenticated simple bind, letting attackers who know a login name gain that account's access, including XO administrator privileges.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-155441 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-155441)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

Core Digital Identity infrastructure vulnerability affecting MIT Kerberos 5's kadmind service, enabling potential RCE/DoS on internal authentication realms used by government and regulated enterprises.

*Deep dive: `TIER_2_CVE-2026-155441.md`*

___________________________________


# **[CVE-2026-150191 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150191)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

Breaks TLS certificate chain verification in wolfSSL, directly impacting digital identity, secure financial transactions, healthcare data protection, and government communications.

*Deep dive: `TIER_2_CVE-2026-150191.md`*

___________________________________


# **[CVE-2026-156004 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156004)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

Digital Identity: Bypasses OIDC/SSO authentication by trusting unverified email claims, enabling full account takeover and undermining identity verification standards.

*Deep dive: `TIER_2_CVE-2026-156004.md`*

___________________________________


# **[CVE-2026-156180 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156180)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

Directly impacts JWT/JWE token validation in Digital Identity systems, enabling authentication bypass and trusted-party impersonation in regulated access flows.

*Deep dive: `TIER_2_CVE-2026-156180.md`*

___________________________________


# **[CVE-2026-156102 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156102)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

General-purpose data science framework explicitly tied to government research, healthcare analytics, and financial modeling deployments, where server API takeover poses significant data and compute risks.

*Deep dive: `TIER_2_CVE-2026-156102.md`*

___________________________________


# **[CVE-2026-91974 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-91974)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

TIER 2 unauthenticated RCE in Xen Orchestra virtualization management appliance, a foundational infrastructure layer that hosts regulated and public digital services.

*Deep dive: `TIER_2_CVE-2026-91974.md`*

___________________________________


# **[CVE-2026-156035 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156035)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

General infrastructure RDP proxy widely deployed in public-sector and enterprise remote access; DoS directly impacts availability of critical gateway services.

*Deep dive: `TIER_2_CVE-2026-156035.md`*

___________________________________


# **[CVE-2026-156099 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156099)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-19

TIER 2 dependency confusion in JupyterLab/Notebook poses RCE risks to data science and research infrastructure widely deployed across government, healthcare, and finance environments.

*Deep dive: `TIER_2_CVE-2026-156099.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine