# **Infrastructure Daily Brief: 2026-12-25**

**Infrastructure Daily Report TLP:GREEN Alert Id: 41cb887c 2026-12-26 07:04:37**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-158623 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-110355 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-132817 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-132820 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-113346 (Tier 2)                                                         | 3.k      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.d      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.d      |
| Threats    | Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK                      | 1.c      |
| Threats    | Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale | Microsoft  | 1.c      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign - Censys    | 1.a      |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.f      |
| Threats    | Joint advisory: state-sponsored spear-phishing campaigns targeting ...           | 1.g      |
| Threats    | CVE-2026-159417                                                                  | 1.b      |
| Threats    | CVE-2026-149298                                                                  | 1.b      |
| Threats    | CVE-2026-159710                                                                  | 1.b      |
| Threats    | CVE-2026-132811                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-25

Explores the underground infrastructure ecosystem fueling global phishing operations. Details how threat actors leverage compromised domains, bulletproof hosting, and dynamic DNS to evade takedowns. Provides actionable indicators for network defenders to monitor infrastructure pivots and disrupt campaign lifecycles before credential harvesting occurs.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.d**

Source: ketch Published: 2026-12-25

Documents a targeted campaign exploiting Microsoft 365 device code flows to register hundreds of rogue Entra ID applications. Details the attack chain from initial lure to tenant compromise. Provides critical detection queries and remediation steps for identity and infrastructure teams to secure cloud directories against token abuse.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.d**

Source: ketch Published: 2026-12-25

Dives into the mechanics of device code phishing, where attackers bypass traditional password theft by hijacking OAuth device authorization flows. Explains how EvilTokens captures authentication tokens and provides technical guidance for identity administrators to detect anomalous device code requests and enforce conditional access policies.

___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-25

Analyzes the BigBear 2.0 campaign utilizing Evilginx2 for advanced Adversary-in-the-Middle attacks. Breaks down proxy configurations, session cookie theft mechanisms, and infrastructure footprints. Offers detection strategies for security teams to identify AiTM traffic patterns and mitigate session hijacking risks.

___________________________________


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale/)**

**PIR: 1.c**

Source: ketch Published: 2026-12-25

Dissects the Tycoon2FA phishing kit, a sophisticated AiTM tool designed to bypass multi-factor authentication at scale. Covers its modular architecture, real-time proxying capabilities, and deployment tactics. Equips defenders with infrastructure signatures and behavioral analytics to identify and neutralize kit-driven campaigns.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign - Censys](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-25

Traces a massive, multi-continent phishing campaign built on the open-source Gophish framework. Highlights infrastructure clustering, domain registration patterns, and email relay abuse. Guides infrastructure defenders in mapping campaign topology and implementing DNS/email filtering rules to block large-scale harvesting operations.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.f**

Source: ketch Published: 2026-12-25

Examines how threat actors integrate AI to automate device code phishing campaigns, dynamically generating convincing lures and adapting to security controls. Analyzes infrastructure patterns and AI-driven evasion tactics. Offers defenders strategies to detect automated authentication abuse and harden identity verification workflows.

___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting ...](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.g**

Source: ketch Published: 2026-12-25

Warns of coordinated spear-phishing campaigns by state-sponsored actors targeting critical national infrastructure sectors. Outlines TTPs, infrastructure indicators, and targeted platforms. Advises infrastructure defenders on threat hunting priorities, network segmentation, and enhanced monitoring to mitigate high-impact, nation-state credential harvesting efforts.

___________________________________


# **[CVE-2026-159417](https://nvd.nist.gov/vuln/detail/CVE-2026-159417)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-24

Convex Auth before 0.0.99 contains an improper authentication vulnerability in createVerificationCodeImpl() that lets unauthenticated attackers take over accounts by supplying an email parameter to phone providers. Attackers can submit a victim's email alongside their own phone number to sign in as the victim, or mark arbitrary phone numbers as verified on their own account.

___________________________________


# **[CVE-2026-149298](https://nvd.nist.gov/vuln/detail/CVE-2026-149298)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-24

An access-control vulnerability in Foxit Admin Console’s cloud Phee message bus allows unauthenticated remote attackers to obtain a valid messaging token and access notification topics across tenants. Successful exploitation may expose customer notifications and allow forged notifications or upgrade events to be published.

___________________________________


# **[CVE-2026-159710](https://nvd.nist.gov/vuln/detail/CVE-2026-159710)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-25

An authorization bypass in the getNotes WebSocket command handler (meshuser.js) in MeshCentral before 1.3.3 allows a remote authenticated user who has the "Manage Users" permission and is restricted to specific user groups to read the notes of users outside those groups, including full administrators, by sending a getNotes request with the target user's ID. The setNotes handler enforced this group restriction, but getNotes did not. Notes may contain sensitive information such as credentials.

___________________________________


# **[CVE-2026-132811](https://nvd.nist.gov/vuln/detail/CVE-2026-132811)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-25

In strongSwan before 6.2.0, a vulnerability in libcharon related to the handling of IKE_AUTH responses without an AUTH payload in EAP scenarios can result in leaking the client's password.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-158623 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158623)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-25

Impacts India's Digital India initiative, affecting critical government and digital identity platforms like Aadhaar, DigiLocker, and UMANG via DOM-based XSS.

*Deep dive: `TIER_2_CVE-2026-158623.md`*

___________________________________


# **[CVE-2026-110355 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-110355)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-25

Unauthenticated RCE in imperia CMS, widely deployed for government portals and financial services, with a ready-to-use PoC.

*Deep dive: `TIER_2_CVE-2026-110355.md`*

___________________________________


# **[CVE-2026-132817 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-132817)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-25

Foundational IPsec VPN gateway component critical for government and enterprise remote access availability.

*Deep dive: `TIER_2_CVE-2026-132817.md`*

___________________________________


# **[CVE-2026-132820 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-132820)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-25

Authentication bypass in strongSwan IPsec VPN via X.509 OID parsing flaw, impacting PKI-based remote access for government and enterprise digital identity.

*Deep dive: `TIER_2_CVE-2026-132820.md`*

___________________________________


# **[CVE-2026-113346 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-113346)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-25

General infrastructure UC/contact center platform with unauthenticated RCE, widely deployed in government, healthcare, and finance call centers.

*Deep dive: `TIER_2_CVE-2026-113346.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine