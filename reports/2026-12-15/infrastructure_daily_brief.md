# **Infrastructure Daily Brief: 2026-12-15**

**Infrastructure Daily Report TLP:GREEN Alert Id: 533d37a2 2026-12-20 03:25:56**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-112206 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-114461 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127227 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127448 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127451 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127454 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-133222 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-133227 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-133434 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-135100 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-135702 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-152870 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-152871 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127137 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127432 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127507 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127510 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146736 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147407 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147451 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127566 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138254 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-139850 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147410 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147424 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151937 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-152629 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-127438 (Tier 2)                                                         | 3.k      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.d.1    |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a.1    |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.c.2    |
| Threats    | Device-code phishing campaign plants rogue devices in 305 Entra tenants          | 1.d.2    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c.3    |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.b.2    |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.b.1    |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.e.1    |
| Threats    | CVE-2026-131524                                                                  | 3.k      |
| Threats    | CVE-2026-151754                                                                  | 1.b      |
| Threats    | CVE-2026-133833                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.d.1**

Source: ketch Published: 2026-12-15

Examines how threat actors use AI to craft highly convincing prompts for OAuth device code flows, bypassing traditional MFA. Details the technical mechanics of token interception and tenant registration abuse. Critical for identity architects implementing conditional access policies and monitoring for anomalous device registrations.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.a.1**

Source: ketch Published: 2026-12-15

Analyzes the underground infrastructure supporting global phishing operations, detailing domain registration patterns, hosting providers, and proxy networks. Essential for defenders implementing DNS sinkholing, threat intelligence feeds, and network-level blocking strategies to disrupt attacker supply chains before credential theft occurs.

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.c.2**

Source: ketch Published: 2026-12-15

Dissects a sophisticated multi-stage campaign using fake corporate compliance portals to deploy Adversary-in-the-Middle proxies. Explains how session tokens are captured in real-time, rendering password-based MFA ineffective. Provides mitigation strategies including FIDO2 enforcement and token lifetime restrictions.

___________________________________


# **[Device-code phishing campaign plants rogue devices in 305 Entra tenants](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants)**

**PIR: 1.d.2**

Source: ketch Published: 2026-12-15

Details a targeted campaign exploiting the OAuth device authorization flow to register unauthorized devices across hundreds of Entra ID tenants. Outlines detection queries for anomalous device compliance states and registration spikes. Essential for cloud identity teams hardening device trust policies and monitoring tenant onboarding events.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c.3**

Source: ketch Published: 2026-12-15

Investigates the EvilTokens toolkit used to automate device code phishing and session hijacking. Covers infrastructure pivoting, proxy deployment, and token exfiltration techniques. Offers defensive guidance on blocking known proxy domains, implementing certificate pinning, and deploying endpoint detection for token-stealing behaviors.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.b.2**

Source: ketch Published: 2026-12-15

Maps a widespread campaign leveraging the open-source Gophish framework across multiple continents. Highlights infrastructure reuse, email header anomalies, and landing page patterns. Provides actionable indicators for SOC teams to tune email security gateways and deploy behavioral analytics for early detection.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.b.1**

Source: ketch Published: 2026-12-15

Breaks down a high-volume campaign exploiting perceived Microsoft 365 service disruptions to harvest credentials. Covers lure construction, distribution vectors, and target sector analysis. Guides defenders in updating email filtering rules, user awareness training, and incident response playbooks for service-outage-themed attacks.

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.e.1**

Source: ketch Published: 2026-12-15

Reveals a state-backed campaign utilizing zero-click exploitation techniques disguised as phishing vectors to infiltrate Western organizations. Analyzes delivery mechanisms, vulnerability chains, and attribution indicators. Advises infrastructure defenders on patch management, network segmentation, and advanced threat hunting for fileless execution patterns.

___________________________________


# **[CVE-2026-131524](https://nvd.nist.gov/vuln/detail/CVE-2026-131524)**

**PIR: 3.k**

Source: vulners/duckdb Published: 2026-12-16

A vulnerability in the VPN web server of Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Cisco Secure Firewall Threat Defense (FTD) Software could allow an unauthenticated, remote attacker to execute arbitrary code on an affected device.

This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, r

___________________________________


# **[CVE-2026-151754](https://nvd.nist.gov/vuln/detail/CVE-2026-151754)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-16

Improper neutralization of special elements used in an OS command in a mail log-related web endpoint in Barracuda Email Security Gateway builds before 9.4.0.033 allows unauthenticated remote attackers to execute operating-system commands with the privileges of the web service via causing crafted mail metadata to appear in a log processed by this endpoint. Exploitation requires the crafted log entry to be accepted and processed.

___________________________________


# **[CVE-2026-133833](https://nvd.nist.gov/vuln/detail/CVE-2026-133833)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-14

In Progress ShareFile Storage Zones Controller v6.0.0 through v6.0.3, insufficient verification of the authenticity of WOPI access tokens allows a remote unauthenticated attacker to forge tokens that the WOPI service accepts, permitting unauthorized reading and modification of resources.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-112206 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-112206)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Critical unauthenticated DoS in Keycloak's PAR endpoint crashes JVM and takes down core Digital Identity authentication services.

*Deep dive: `TIER_2_CVE-2026-112206.md`*

___________________________________


# **[CVE-2026-114461 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-114461)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

TIER 2 logic flaw in Keycloak's WebAuthn authenticator enables silent identity swapping and MFA bypass, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-114461.md`*

___________________________________


# **[CVE-2026-127227 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127227)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Critical authentication bypass in Keycloak IdAM/SSO gateways enables session hijacking and admin takeover, directly impacting the Digital Identity sector.

*Deep dive: `TIER_2_CVE-2026-127227.md`*

___________________________________


# **[CVE-2026-127448 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127448)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Critical unauthenticated LDAP flaw in Oracle Internet Directory compromises core enterprise and government identity management infrastructure, enabling mass credential theft and lateral movement.

*Deep dive: `TIER_2_CVE-2026-127448.md`*

___________________________________


# **[CVE-2026-127451 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127451)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Critical unauthenticated takeover of Oracle Internet Directory (LDAP) directly compromises enterprise identity stores and SSO integrations, posing severe lateral movement risks for Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-127451.md`*

___________________________________


# **[CVE-2026-127454 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127454)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Unauthenticated RCE in Oracle Internet Directory (LDAP) compromises core enterprise identity stores, directly threatening authentication and access control infrastructure for public-sector and regulated digital services.

*Deep dive: `TIER_2_CVE-2026-127454.md`*

___________________________________


# **[CVE-2026-133222 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-133222)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

TIER 2 MFA bypass in Keycloak IdAM allows token exchange circumvention, directly impacting Digital Identity and SSO deployments.

*Deep dive: `TIER_2_CVE-2026-133222.md`*

___________________________________


# **[CVE-2026-133227 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-133227)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Core IdAM platform (Keycloak) vulnerable to default-config account takeover via email misdirection, directly impacting digital identity and credential recovery workflows.

*Deep dive: `TIER_2_CVE-2026-133227.md`*

___________________________________


# **[CVE-2026-133434 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-133434)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Digital Identity: Bypasses token revocation in Keycloak client registration, risking secret exposure and IdAM config takeover.

*Deep dive: `TIER_2_CVE-2026-133434.md`*

___________________________________


# **[CVE-2026-135100 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-135100)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Foundational IdAM platform (Keycloak) vulnerability enabling full realm takeover, directly impacting digital identity authentication and authorization infrastructure.

*Deep dive: `TIER_2_CVE-2026-135100.md`*

___________________________________


# **[CVE-2026-135702 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-135702)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Critical OAuth/OIDC authentication bypass in a widely used identity federation library, enabling account takeover in public-facing digital services across government, healthcare, and finance.

*Deep dive: `TIER_2_CVE-2026-135702.md`*

___________________________________


# **[CVE-2026-152870 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-152870)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Targets SAML 2.0 assertion decryption in federated identity/SSO flows, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-152870.md`*

___________________________________


# **[CVE-2026-152871 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-152871)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Critical SAML metadata signature wrapping flaw in python3-saml enables full authentication bypass, directly threatening federated identity (IdAM/SSO) foundations across government, finance, and healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-152871.md`*

___________________________________


# **[CVE-2026-127137 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127137)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Foundational DDS middleware with unauthenticated network exploitability, explicitly tied to Healthcare, Government, and Finance critical infrastructure deployments.

*Deep dive: `TIER_2_CVE-2026-127137.md`*

___________________________________


# **[CVE-2026-127432 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127432)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Unauthenticated data manipulation in Oracle Fusion Middleware, a foundational integration platform widely deployed in Finance and Government digital infrastructure for payment processing and citizen service portals.

*Deep dive: `TIER_2_CVE-2026-127432.md`*

___________________________________


# **[CVE-2026-127507 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127507)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Unauthenticated RCE in Oracle Database XDB threatens core Finance and Government backend systems, with active wild scanning targeting critical national infrastructure deployments.

*Deep dive: `TIER_2_CVE-2026-127507.md`*

___________________________________


# **[CVE-2026-127510 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127510)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Unauthenticated data exposure in Oracle Financial Services Enterprise Case Management directly impacts financial institutions' fraud and compliance operations.

*Deep dive: `TIER_2_CVE-2026-127510.md`*

___________________________________


# **[CVE-2026-146736 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146736)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Healthcare sector: SQLi in a WordPress EHR/clinic management plugin exposes patient records and clinical workflows.

*Deep dive: `TIER_2_CVE-2026-146736.md`*

___________________________________


# **[CVE-2026-147407 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147407)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Foundational Java networking library (Netty) with TLS certificate validation bypass impacting enterprise and regulated sector deployments (Finance, Government, Healthcare).

*Deep dive: `TIER_2_CVE-2026-147407.md`*

___________________________________


# **[CVE-2026-147451 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147451)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Authentication bypass in ISP management portals circumvents 2FA and IP restrictions, directly impacting Digital Identity and Finance sectors.

*Deep dive: `TIER_2_CVE-2026-147451.md`*

___________________________________


# **[CVE-2026-127566 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127566)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

TIER 2 unauthenticated data compromise in Oracle BI EE, a foundational analytics platform explicitly tied to Finance, Healthcare, and Government reporting deployments.

*Deep dive: `TIER_2_CVE-2026-127566.md`*

___________________________________


# **[CVE-2026-138254 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138254)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

General infrastructure CMS explicitly tied to government, healthcare, and finance deployments; unauthenticated SSTI enables info disclosure and file deletion on public-facing forms.

*Deep dive: `TIER_2_CVE-2026-138254.md`*

___________________________________


# **[CVE-2026-139850 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-139850)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

General infrastructure risk: JWT parsing flaw in Red Hat Edge Manager enables privilege escalation and RCE on enrolled edge devices, impacting civic and industrial fleet management deployments.

*Deep dive: `TIER_2_CVE-2026-139850.md`*

___________________________________


# **[CVE-2026-147410 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147410)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Foundational Java networking stack (Netty) DoS disrupts public-facing enterprise and public-sector web services and APIs.

*Deep dive: `TIER_2_CVE-2026-147410.md`*

___________________________________


# **[CVE-2026-147424 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147424)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Foundational Java networking library (Netty) underpins critical DPI stacks like Keycloak (Digital Identity) and Kafka (Finance/Government), making this memory corruption risk relevant to regulated backend services.

*Deep dive: `TIER_2_CVE-2026-147424.md`*

___________________________________


# **[CVE-2026-151937 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151937)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

Unauthenticated RCE in widely deployed edge routers threatens perimeter security for public sector and regulated enterprise networks.

*Deep dive: `TIER_2_CVE-2026-151937.md`*

___________________________________


# **[CVE-2026-152629 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-152629)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

TIER 2 authorization bypass in PowerDNS-Admin enables cross-zone DNS manipulation, impacting foundational naming infrastructure critical to all regulated public and enterprise services.

*Deep dive: `TIER_2_CVE-2026-152629.md`*

___________________________________


# **[CVE-2026-127438 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127438)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-15

TIER 2 unauthenticated RCE in Oracle MFT, a general infrastructure middleware that processes regulated data for Finance, Healthcare, and Government B2B exchanges.

*Deep dive: `TIER_2_CVE-2026-127438.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine