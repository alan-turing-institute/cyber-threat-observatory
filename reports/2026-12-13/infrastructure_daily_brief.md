# **Infrastructure Daily Brief: 2026-12-13**

**Infrastructure Daily Report TLP:GREEN Alert Id: 61019c58 2026-12-18 12:03:23**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-150618 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151097 (Tier 2)                                                         | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.f      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.f      |
| Threats    | Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite             | 1.e      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.e      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.h      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.j      |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.f      |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.g      |
| Threats    | CVE-2026-133833                                                                  | 1.b      |
| Threats    | CVE-2026-151197                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.f**

Source: ketch Published: 2026-12-13

Details a widespread campaign exploiting Microsoft 365 device code authentication to register rogue Entra ID applications. Attackers bypass password-based defenses by prompting users to approve device code prompts, granting full tenant access. Infrastructure teams must audit Entra ID app registrations, enforce admin consent workflows, and monitor for unauthorized OAuth scopes to prevent identity takeover.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.f**

Source: ketch Published: 2026-12-13

Dives into the technical mechanics of EvilTokens, a framework enabling device code phishing that captures long-lived access tokens without requiring passwords. The analysis covers token theft workflows, MFA bypass techniques, and detection signatures for SIEM and EDR platforms. Defenders are advised to restrict device code flows and implement token-bound conditional access policies.

___________________________________


# **[Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite](https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite)**

**PIR: 1.e**

Source: ketch Published: 2026-12-13

Analyzes a sophisticated live-proxy phishing operation leveraging fake AI meeting invites to bypass traditional URL filtering. Attackers route victim traffic through legitimate cloud infrastructure, maintaining session persistence and evading proxy-based security controls. Defenders should monitor for anomalous OAuth consent requests, implement conditional access policies restricting device code flows, and deploy AI-driven email authentication to detect synthetic invite patterns.

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.e**

Source: ketch Published: 2026-12-13

Examines a multi-stage phishing campaign using a deceptive code of conduct theme to deploy Adversary-in-the-Middle proxies. Attackers capture live session cookies and MFA tokens, enabling persistent access even with password resets. Recommendations include deploying FIDO2 security keys, monitoring for impossible travel, and implementing token lifetime restrictions.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.h**

Source: ketch Published: 2026-12-13

Maps the underground ecosystem powering global phishing operations, revealing how threat actors leverage compromised legitimate domains, cloud hosting, and CDN services to host credential harvesting pages. The report provides IOCs, infrastructure attribution techniques, and defensive strategies for blocking dynamic phishing domains and detecting infrastructure reuse across campaigns.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.j**

Source: ketch Published: 2026-12-13

Explores how device code phishing has evolved into a primary vector for enterprise identity takeover. The article outlines attacker TTPs for abusing OAuth 2.0 device authorization grants, bypassing traditional email security, and maintaining persistence. IT defenders should prioritize zero-trust identity architectures, enforce strict consent policies, and monitor for anomalous device code approvals.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.f**

Source: ketch Published: 2026-12-13

Analyzes a campaign that shifts focus from credential harvesting to direct device code exploitation, effectively rendering password-based security controls obsolete. The report details how attackers automate device code prompts and leverage legitimate Microsoft endpoints to authenticate. Defenders must implement application consent policies and deploy behavioral analytics to detect automated OAuth flows.

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.g**

Source: ketch Published: 2026-12-13

Uncovers a state-sponsored zero-click phishing campaign targeting Western organizations through maliciously crafted documents and exploit kits. The operation bypasses user interaction entirely, leveraging unpatched vulnerabilities to establish initial access. Infrastructure teams should prioritize patch management, deploy network segmentation, and monitor for lateral movement indicators post-exploitation.

___________________________________


# **[CVE-2026-133833](https://nvd.nist.gov/vuln/detail/CVE-2026-133833)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-14

In Progress ShareFile Storage Zones Controller v6.0.0 through v6.0.3, insufficient verification of the authenticity of WOPI access tokens allows a remote unauthenticated attacker to forge tokens that the WOPI service accepts, permitting unauthorized reading and modification of resources.

___________________________________


# **[CVE-2026-151197](https://nvd.nist.gov/vuln/detail/CVE-2026-151197)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-14

Electronic Document and Records Management System developed by 2100 Technology has an Improper Authentication vulnerability. Unauthenticated remote attackers can bypass the authentication mechanism to access official document attachments.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-150618 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150618)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-13

Unauthenticated SQLi in Jinher OA, a widely deployed enterprise platform across Chinese government agencies and state-owned enterprises.

*Deep dive: `TIER_2_CVE-2026-150618.md`*

___________________________________


# **[CVE-2026-151097 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151097)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-13

RCE in open-source VoIP billing platform impacts telecom operators and finance/payment processing for call services.

*Deep dive: `TIER_2_CVE-2026-151097.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine