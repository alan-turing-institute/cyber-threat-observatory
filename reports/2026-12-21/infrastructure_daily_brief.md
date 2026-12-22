# **Infrastructure Daily Brief: 2026-12-21**

**Infrastructure Daily Report TLP:GREEN Alert Id: b81034f7 2026-12-22 15:07:04**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-156554 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156781 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147203 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156537 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156851 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156952 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-155750 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156852 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-156555 (Tier 2)                                                         | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.j.3    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.j.3    |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.j.3    |
| Threats    | 500+ Org Phishing Campaign: Critical Infrastructure Risk | Satyam ...            | 1.a      |
| Threats    | Talos: Attackers Refine Phishing Playbook To Target Critical Infrastructure      | 1.a      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.j.3    |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-21

Huntress researchers detail a sophisticated phishing campaign exploiting Microsoft 365 device code flows to register hundreds of rogue Entra ID applications. Attackers bypass traditional MFA by tricking users into authorizing malicious apps, granting persistent access to tenant resources. The report outlines detection strategies, including monitoring for unusual app registrations and anomalous consent grants, providing actionable guidance for identity defenders.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-21

This deep dive exposes EvilTokens, a malicious toolkit automating device code phishing at scale. Researchers trace the toolkit’s development, demonstrating how it harvests valid OAuth tokens to bypass MFA and establish persistent backdoors. The post provides forensic artifacts, network indicators, and mitigation steps for securing Azure AD consent workflows against automated token theft.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-21

Microsoft Security researchers analyze a novel phishing operation leveraging generative AI to craft highly personalized device code prompts. The campaign dynamically adapts messaging to target specific roles, significantly increasing click-through rates. The article breaks down the AI infrastructure behind the attacks, highlights telemetry indicators, and recommends enhanced conditional access policies to mitigate identity compromise.

___________________________________


# **[500+ Org Phishing Campaign: Critical Infrastructure Risk | Satyam ...](https://www.satyamrastogi.com/blog/500-org-phishing-campaign-supply-chain-critical-infrastructure-2026/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-21

An extensive analysis of a coordinated phishing campaign targeting over 500 organizations across critical infrastructure sectors. The report details OSINT-driven reconnaissance, supply chain pivoting techniques, and tailored lures designed to bypass sector-specific security controls. Infrastructure defenders gain insights into threat actor TTPs, recommended network segmentation strategies, and incident response playbooks for large-scale phishing events.

___________________________________


# **[Talos: Attackers Refine Phishing Playbook To Target Critical Infrastructure](https://securityledger.com/2026/07/talos-attackers-refine-phishing-playbook-to-target-critical-infrastructure/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-21

Cisco Talos reports a surge in sophisticated phishing campaigns specifically engineered to compromise healthcare, local government, and critical infrastructure networks. Attackers increasingly abuse trusted cloud services and legitimate SaaS platforms to evade detection. The article outlines emerging evasion techniques, provides actionable detection rules, and emphasizes the need for zero-trust identity architectures to protect high-value sectors.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-21

Proofpoint examines how device code phishing has matured from a niche tactic into a primary vector for enterprise identity takeover. The analysis covers attacker infrastructure, consent phishing mechanics, and the limitations of legacy email security controls. Defenders are advised to implement app consent governance, restrict third-party integrations, and deploy user training focused on authorization prompts.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-156554 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156554)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

Critical authentication bypass in an internal IdAM component allowing unauthenticated JWT forgery and MFA/OTP bypass, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-156554.md`*

___________________________________


# **[CVE-2026-156781 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156781)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

Critical authentication bypass in a widely used JWT/SSO library directly impacts Digital Identity infrastructure and public-sector access systems.

*Deep dive: `TIER_2_CVE-2026-156781.md`*

___________________________________


# **[CVE-2026-147203 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147203)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

Authentication bypass in enterprise AD/LDAP integration plugin enables account takeover, directly impacting Digital Identity and IdAM systems across regulated sectors.

*Deep dive: `TIER_2_CVE-2026-147203.md`*

___________________________________


# **[CVE-2026-156537 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156537)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

Direct authentication bypass in a widely used FastAPI middleware compromises API access control and credential validation, impacting public-facing digital identity and access management infrastructure.

*Deep dive: `TIER_2_CVE-2026-156537.md`*

___________________________________


# **[CVE-2026-156851 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156851)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

Foundational DNS infrastructure vulnerability that can cause cascading availability failures across government, finance, healthcare, and digital identity services relying on public name resolution.

*Deep dive: `TIER_2_CVE-2026-156851.md`*

___________________________________


# **[CVE-2026-156952 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156952)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

General infrastructure DoS in Semantic MediaWiki, widely deployed on government portals and public-sector knowledge bases, risking complete site outages via unauthenticated queries.

*Deep dive: `TIER_2_CVE-2026-156952.md`*

___________________________________


# **[CVE-2026-155750 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-155750)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

General infrastructure wiki platform explicitly noted for government and enterprise deployment, posing authenticated session hijacking risks to internal knowledge management systems.

*Deep dive: `TIER_2_CVE-2026-155750.md`*

___________________________________


# **[CVE-2026-156852 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156852)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

TIER 2 DoS in Knot DNS (DoT) impacts foundational internet infrastructure, directly affecting government and public service domain resolution stability.

*Deep dive: `TIER_2_CVE-2026-156852.md`*

___________________________________


# **[CVE-2026-156555 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156555)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-21

Foundational VPN management infrastructure for public and private sector remote access, with critical authentication bypass impacting network segmentation and secure access controls.

*Deep dive: `TIER_2_CVE-2026-156555.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine