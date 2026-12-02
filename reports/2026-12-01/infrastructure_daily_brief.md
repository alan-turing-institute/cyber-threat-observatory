# **Infrastructure Daily Brief: 2026-12-01**

**Infrastructure Daily Report TLP:GREEN Alert Id: 44fe9376 2026-12-02 15:13:43**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-123054 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125168 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-128050 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-129771 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140407 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140409 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140412 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140413 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141382 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-95792 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-125167 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125169 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138237 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138245 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140330 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141330 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-104017 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138240 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138244 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-137299 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140255 (Tier 2)                                                         | 3.k      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c      |
| Threats    | One Gate, Many Payloads: A Dual-Use Kit for Phishing and Remote Access           | 1.g      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.e      |
| Threats    | Resurgence of a multi‑stage AiTM phishing and BEC campaign abusing SharePoint    | 1.b      |
| Threats    | Microsoft 365 Device Code Phishing Campaign Bypasses Password Theft ...          | 1.c      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover                        | 1.c      |
| Threats    | Device Code Phishing Hits 340+ Microsoft 365 Orgs Across Five Countries ...      | 1.c      |
| Threats    | CVE-2026-137285                                                                  | 1.b      |
| Threats    | CVE-2026-137286                                                                  | 1.b      |
| Threats    | CVE-2026-137287                                                                  | 1.b      |
| Threats    | CVE-2026-137288                                                                  | 1.b      |
| Threats    | CVE-2026-137018                                                                  | 1.b      |
| Threats    | CVE-2026-108044                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.a**

Source: ketch Published: 2026-12-01

Examines the underground infrastructure powering global phishing operations, detailing domain generation algorithms, bulletproof hosting networks, and proxy chains. Infrastructure defenders can leverage these indicators to block malicious DNS resolutions, sinkhole phishing domains, and harden email gateway filters against emerging infrastructure patterns.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-01

Dissects the EvilTokens toolkit, revealing how threat actors exploit OAuth device code flows to bypass MFA and harvest long-lived access tokens. The analysis provides network-level detection signatures, proxy traffic patterns, and identity governance controls to mitigate token theft and unauthorized session persistence.

___________________________________


# **[One Gate, Many Payloads: A Dual-Use Kit for Phishing and Remote Access](https://infoblox.com/blog/threat-intelligence/2026/12/one-gate-many-payloads-a-dual-use-kit-for-phishing-and-remote-access)**

**PIR: 1.g**

Source: ketch Published: 2026-12-01

Analyzes a dual-use phishing and remote access kit that automates credential harvesting and C2 deployment. The report maps infrastructure pivoting techniques, reverse proxy configurations, and payload delivery mechanisms, offering defenders actionable network segmentation strategies and endpoint telemetry rules to disrupt attacker staging environments.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.e**

Source: ketch Published: 2026-12-01

Reveals how AI-driven automation scales device code phishing by dynamically generating authentication prompts and managing victim interactions. Defenders are advised to monitor for automated OAuth consent requests, implement behavioral analytics on login flows, and restrict device code grant usage to approved applications.

___________________________________


# **[Resurgence of a multi‑stage AiTM phishing and BEC campaign abusing SharePoint](https://microsoft.com/en-us/security/blog/2026/01/21/multistage-aitm-phishing-bec-campaign-abusing-sharepoint)**

**PIR: 1.b**

Source: ketch Published: 2026-12-01

Details a sophisticated Adversary-in-the-Middle campaign leveraging SharePoint abuse to intercept MFA prompts and exfiltrate session cookies. Infrastructure teams can implement conditional access policies, monitor for anomalous SharePoint API calls, and deploy reverse proxy detection to neutralize token replay attacks.

___________________________________


# **[Microsoft 365 Device Code Phishing Campaign Bypasses Password Theft ...](https://cybersecuritynews.com/microsoft-365-device-code-phishing-campaign/)**

**PIR: 1.c**

Source: ketch Published: 2026-12-01

Documents an active campaign exploiting Microsoft’s Device Authorization Grant to achieve near-invisible account takeovers. The breakdown includes network traffic indicators, phishing kit infrastructure, and M365 audit log queries to detect OAuth abuse and revoke compromised tokens before lateral movement occurs.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.c**

Source: ketch Published: 2026-12-01

Explores the rapid proliferation of device code phishing toolkits and PhaaS models that circumvent traditional MFA. The article outlines identity-centric defense strategies, including OAuth scope restrictions, device compliance validation, and real-time token lifecycle monitoring to protect enterprise authentication pipelines.

___________________________________


# **[Device Code Phishing Hits 340+ Microsoft 365 Orgs Across Five Countries ...](https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html)**

**PIR: 1.c**

Source: ketch Published: 2026-12-01

Reports widespread OAuth abuse targeting Microsoft 365 tenants, enabling persistent token hijacking across multiple regions. Infrastructure defenders should prioritize zero-trust identity architectures, enforce strict consent policies, and deploy continuous authentication monitoring to mitigate large-scale identity compromise campaigns.

___________________________________


# **[CVE-2026-137285](https://nvd.nist.gov/vuln/detail/CVE-2026-137285)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-01

Hard-coded credentials in HPE Networking Central On-Premises (COP) could allow an unauthenticated attacker with network access to log in to the appliance over SSH. Successful exploitation could allow an attacker to gain full administrative control of the affected appliance.

___________________________________


# **[CVE-2026-137286](https://nvd.nist.gov/vuln/detail/CVE-2026-137286)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-01

A vulnerability exists due to the use of hard-coded credentials in HPE Networking Central On-Premises (COP). Successful exploitation could allow an unauthenticated remote attacker to obtain and/or modify sensitive information from the affected system.

___________________________________


# **[CVE-2026-137287](https://nvd.nist.gov/vuln/detail/CVE-2026-137287)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-01

A privilege escalation vulnerability exists in the API layer of HPE Networking Central On-Premises (COP). Successful exploitation could allow a low-privileged authenticated remote attacker to gain administrative access to the affected system.

___________________________________


# **[CVE-2026-137288](https://nvd.nist.gov/vuln/detail/CVE-2026-137288)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-01

Command injection vulnerabilities exist in the affected components of HPE Networking Central On-Premises (COP). Successful exploitation could allow a low-privilege authenticated attacker with network access to gain unauthorized access to an internal service, allowing them to view and modify the information it handles, and to disrupt the affected service.

___________________________________


# **[CVE-2026-137018](https://nvd.nist.gov/vuln/detail/CVE-2026-137018)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-30

Enclave OS Mini is a Rust-based runtime for confidential applications inside Intel SGX enclaves. Prior to base version 0.25.0 and vault version 0.33.0, Enclave OS Mini's verify_oidc_token function in builds without the wasm feature decoded a JWT payload without verifying its signature. Issuer, audience, and expiration checks therefore evaluated attacker-controlled claims, allowing a remote unauthenticated caller to forge OIDC sub and roles claims and authorize vault operations, including listing

___________________________________


# **[CVE-2026-108044](https://nvd.nist.gov/vuln/detail/CVE-2026-108044)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-01

An unauthenticated remote attacker can use the routing service of the VPN client, which runs with elevated privileges, to modify the Windows routing table. The route validation is ineffective, which allows redirection of network traffic.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-123054 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-123054)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Critical RCE in Italy's national pharmacy management suite threatens Healthcare and Government service continuity and public health data integrity.

*Deep dive: `TIER_2_CVE-2026-123054.md`*

___________________________________


# **[CVE-2026-125168 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125168)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Directly compromises OAuth2/Keycloak SSO integrations (Digital Identity) in widely deployed government CMS portals, enabling unauthorized admin escalation.

*Deep dive: `TIER_2_CVE-2026-125168.md`*

___________________________________


# **[CVE-2026-128050 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-128050)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Critical RCE in core healthcare interoperability platforms (Mirth Connect, BridgeLink) handling HL7/FHIR patient data, flagged by CISA for healthcare critical infrastructure.

*Deep dive: `TIER_2_CVE-2026-128050.md`*

___________________________________


# **[CVE-2026-129771 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-129771)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Critical authentication and MFA bypass in the German Government Site Builder (GSB Core) extension, directly compromising public-facing federal and state web portals.

*Deep dive: `TIER_2_CVE-2026-129771.md`*

___________________________________


# **[CVE-2026-140407 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140407)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Core IdAM/OIDC platform flaw enabling account takeover and token theft, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-140407.md`*

___________________________________


# **[CVE-2026-140409 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140409)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Critical missing authentication flaw in ZITADEL IdAM platform enables unauthenticated account takeover, directly impacting digital identity infrastructure and SSO deployments.

*Deep dive: `TIER_2_CVE-2026-140409.md`*

___________________________________


# **[CVE-2026-140412 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140412)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Critical authentication bypass in a core IdAM platform that compromises OIDC/SAML token issuance and MFA enforcement, directly impacting digital identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-140412.md`*

___________________________________


# **[CVE-2026-140413 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140413)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Core IdAM platform flaw bypasses MFA and conditional access policies, directly impacting Digital Identity infrastructure and session management.

*Deep dive: `TIER_2_CVE-2026-140413.md`*

___________________________________


# **[CVE-2026-141382 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141382)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Foundational email infrastructure underpinning critical authentication workflows (MFA, password resets) across government, healthcare, finance, and identity management sectors.

*Deep dive: `TIER_2_CVE-2026-141382.md`*

___________________________________


# **[CVE-2026-95792 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-95792)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Directly compromises enterprise MFA and session validation in HPE IceWall, a core Digital Identity infrastructure component used for federated and remote access.

*Deep dive: `TIER_2_CVE-2026-95792.md`*

___________________________________


# **[CVE-2026-125167 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125167)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Directly impacts federated authentication (OAuth2/IdP) workflows, enabling backend account takeover in enterprise CMS deployments critical to Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-125167.md`*

___________________________________


# **[CVE-2026-125169 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125169)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Directly impacts Digital Identity workflows via OAuth2 authentication bypass in TYPO3, allowing unauthorized backend access through administratively disabled identity providers.

*Deep dive: `TIER_2_CVE-2026-125169.md`*

___________________________________


# **[CVE-2026-138237 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138237)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Government sector relevance due to widespread TYPO3 deployment in European public sector and municipal portals, risking unauthorized disclosure of restricted public data.

*Deep dive: `TIER_2_CVE-2026-138237.md`*

___________________________________


# **[CVE-2026-138245 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138245)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Widely deployed across government and municipal web portals, posing credential exposure risks to public-facing digital services.

*Deep dive: `TIER_2_CVE-2026-138245.md`*

___________________________________


# **[CVE-2026-140330 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140330)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Core IdAM/SSO authentication bypass in Red Hat OpenShift’s oauth-proxy, directly impacting enterprise and government cloud identity enforcement.

*Deep dive: `TIER_2_CVE-2026-140330.md`*

___________________________________


# **[CVE-2026-141330 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141330)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Impacts Digital Identity and Government sectors by enabling session fixation and persistent credential theft in Nextcloud deployments widely used for public-sector identity and collaboration.

*Deep dive: `TIER_2_CVE-2026-141330.md`*

___________________________________


# **[CVE-2026-104017 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-104017)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

TIER 2 DoS in foundational Jackson Protobuf parser; critical general infrastructure for public-facing APIs and microservices underpinning regulated DPI backends.

*Deep dive: `TIER_2_CVE-2026-104017.md`*

___________________________________


# **[CVE-2026-138240 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138240)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

General web infrastructure (TYPO3 CMS extension) widely deployed in government and healthcare sectors, posing data integrity risks to public-facing digital services.

*Deep dive: `TIER_2_CVE-2026-138240.md`*

___________________________________


# **[CVE-2026-138244 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138244)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

General infrastructure CMS (TYPO3) widely deployed in government and healthcare sectors, posing RCE risk to public-facing web portals.

*Deep dive: `TIER_2_CVE-2026-138244.md`*

___________________________________


# **[CVE-2026-137299 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-137299)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Unauthenticated API injection in foundational enterprise network management infrastructure (HPE Aruba COP) that supports broader DPI ecosystems, risking credential and topology exposure.

*Deep dive: `TIER_2_CVE-2026-137299.md`*

___________________________________


# **[CVE-2026-140255 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140255)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-01

Healthcare sector relevance via pharmacy POS system managing medicine inventory and customer records, flagged as TIER 2 for trivial auth bypass.

*Deep dive: `TIER_2_CVE-2026-140255.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine