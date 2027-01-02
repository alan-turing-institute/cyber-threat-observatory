# **Infrastructure Daily Brief: 2026-12-31**

**Infrastructure Daily Report TLP:GREEN Alert Id: 1be7a74a 2027-01-02 01:25:14**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-162896 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-52352 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2022-51038 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-162875 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162897 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162918 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162947 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162948 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163527 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163532 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162759 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162866 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-52351 (Tier 2)                                                          | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.j.3    |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.j.3    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.j.3    |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.h      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.j.3    |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.i      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target ...      | 1.c      |
| Threats    | How the LastPass TIME Team Fought Phishing in 2026 - LastPass                    | 1.c      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-31

Huntress researchers document a widespread M365 device code phishing campaign resulting in hundreds of unauthorized Entra ID application registrations. Attackers exploit the device code flow to register malicious apps, enabling persistent access and data exfiltration. The campaign highlights vulnerabilities in default cloud identity configurations. IT defenders should audit Entra ID app registrations, disable unnecessary device code flows, and implement alerting for anomalous OAuth consent grant

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-31

ReversingLabs analyzes a sophisticated Microsoft 365 device code phishing campaign that circumvents traditional password-stealing techniques. Attackers leverage OAuth device code flows to directly harvest authentication tokens, granting immediate access to cloud environments. This method bypasses multi-factor authentication and password policies, posing a severe risk to identity infrastructure. Defenders must monitor for suspicious device code registrations and enforce strict conditional access 

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-31

Microsoft Threat Intelligence dissects the EvilTokens infrastructure, revealing the underlying mechanics of modern device code phishing campaigns. The analysis traces how attackers automate token harvesting, manage stolen credentials, and maintain persistent access across compromised environments. Defenders are advised to implement token revocation workflows, monitor for suspicious OAuth activity, and restrict device code flow permissions. Understanding the root infrastructure enables proactive 

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.h**

Source: ketch Published: 2026-12-31

This report details a significant escalation in threat actor sophistication, moving from static scripts to fully AI-driven phishing infrastructure. The campaign automates end-to-end device code phishing operations, enabling rapid scaling and dynamic content generation. Security teams must adapt detection strategies to identify AI-generated lures and monitor for automated token exchange patterns. Implementing conditional access policies and user training on device code prompts is critical to miti

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-31

Proofpoint examines how device code phishing has evolved into a primary vector for identity takeover. Unlike traditional credential harvesting, this technique directly targets authentication tokens, rendering password-based defenses obsolete. The report outlines attack infrastructure, targeting patterns, and mitigation strategies for enterprise environments. Security operations centers should prioritize token lifecycle monitoring, enforce just-in-time access controls, and deploy advanced email s

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.i**

Source: ketch Published: 2026-12-31

UK NCSC and allied partners expose a sophisticated zero-click phishing campaign orchestrated by Russian state-supported actors. The campaign exploits undisclosed vulnerabilities to compromise Western organizations without user interaction, bypassing traditional email security controls. Infrastructure defenders must prioritize patch management, network segmentation, and advanced endpoint detection to mitigate zero-trust bypass attempts. Continuous threat intelligence sharing and proactive vulnera

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target ...](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/)**

**PIR: 1.c**

Source: ketch Published: 2026-12-31

Microsoft Threat Intelligence identified a coordinated, high-volume phishing campaign targeting multiple sectors worldwide. Attackers disguised emails as legitimate Microsoft 365 service-health notifications to trick users into surrendering credentials. The campaign exploits organizational panic during perceived outages, bypassing standard email filters through sophisticated spoofing techniques. Defenders should monitor for anomalous login attempts and verify service status through official chan

___________________________________


# **[How the LastPass TIME Team Fought Phishing in 2026 - LastPass](https://www.lastpass.com/resources/how-lastpass-time-team-protected-customers-2026)**

**PIR: 1.c**

Source: ketch Published: 2026-12-31

The LastPass Threat Intelligence and Monitoring team shares insights on disrupting phishing and credential abuse campaigns throughout 2026. By focusing on early detection, defenders can dismantle malicious infrastructure before campaigns fully launch. The report highlights proactive monitoring techniques, threat hunting methodologies, and cross-industry collaboration to neutralize credential theft operations. Infrastructure teams should prioritize real-time credential monitoring and automated ta

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-162896 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162896)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Critical authentication bypass in OAuth2 Proxy, a foundational SSO/IdAM component widely used for digital identity and citizen-facing service access.

*Deep dive: `TIER_2_CVE-2026-162896.md`*

___________________________________


# **[CVE-2026-52352 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-52352)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Stored XSS in Casdoor IAM/SSO platform enables admin takeover and IdP compromise, directly impacting the Digital Identity sector.

*Deep dive: `TIER_2_CVE-2026-52352.md`*

___________________________________


# **[CVE-2022-51038 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2022-51038)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Critical authentication bypass in enterprise e-commerce platform impacting payment processing and financial transaction data (Finance sector).

*Deep dive: `TIER_2_CVE-2022-51038.md`*

___________________________________


# **[CVE-2026-162875 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162875)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Breaks non-repudiation and cryptographic trust in e-signature workflows, directly impacting digital identity verification for legal, financial, and government document exchanges.

*Deep dive: `TIER_2_CVE-2026-162875.md`*

___________________________________


# **[CVE-2026-162897 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162897)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Impacts foundational reverse proxy authentication flows widely deployed across government, finance, and healthcare digital services, enabling authenticated user impersonation via header retention.

*Deep dive: `TIER_2_CVE-2026-162897.md`*

___________________________________


# **[CVE-2026-162918 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162918)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Core government platform for Indonesian village administrations managing citizen records and digital identity credentials, exposed to RCE/SQLi in misconfigured deployments.

*Deep dive: `TIER_2_CVE-2026-162918.md`*

___________________________________


# **[CVE-2026-162947 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162947)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Healthcare sector: internet-facing clinic queue management system with unauthenticated admin account creation risking patient data breach.

*Deep dive: `TIER_2_CVE-2026-162947.md`*

___________________________________


# **[CVE-2026-162948 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162948)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Healthcare sector relevance: unauthenticated JWT authentication bypass in a public-facing hospital patient queue system exposes clinical workflow data and patient privacy.

*Deep dive: `TIER_2_CVE-2026-162948.md`*

___________________________________


# **[CVE-2026-163527 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163527)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Unauthenticated access to a medical imaging AI platform threatens patient data confidentiality and clinical workflow integrity in healthcare environments.

*Deep dive: `TIER_2_CVE-2026-163527.md`*

___________________________________


# **[CVE-2026-163532 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163532)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Healthcare sector: unauthenticated exfiltration of sensitive clinical imaging datasets and patient metadata in hospital AI/ML platforms, impacting HIPAA/GDPR compliance.

*Deep dive: `TIER_2_CVE-2026-163532.md`*

___________________________________


# **[CVE-2026-162759 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162759)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

Unauthenticated SQLi in an open-source payroll system exposes employee salaries, bank accounts, and PII, directly impacting Finance sector data integrity and compliance.

*Deep dive: `TIER_2_CVE-2026-162759.md`*

___________________________________


# **[CVE-2026-162866 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162866)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

TIER 2 remote DoS in HoosatNetwork HTND cryptocurrency node impacts decentralized financial infrastructure and transaction settlement availability (Finance sector).

*Deep dive: `TIER_2_CVE-2026-162866.md`*

___________________________________


# **[CVE-2026-52351 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-52351)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-31

TIER 2 SQLi in ILIAS LMS enables admin session takeover; widely deployed in government citizen training and public education infrastructure.

*Deep dive: `TIER_2_CVE-2026-52351.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine