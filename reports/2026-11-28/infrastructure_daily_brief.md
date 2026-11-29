# **Infrastructure Daily Brief: 2026-11-28**

**Infrastructure Daily Report TLP:GREEN Alert Id: 0c284700 2026-11-29 03:18:30**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-138050 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138075 (Tier 2)                                                         | 3.k      |
| Threats    | Russian Government Cyber Activity Targeting Energy and Other Critical Infrastruc | 1.j.3    |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.g      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.e      |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.h      |
| Threats    | Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK                      | 1.h      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.e      |
| Threats    | SideWinder APT: Targeted Spear- Phishing Campaign Using Government Lookalike Dom | 1.b      |
| Threats    | 818 Fake US Bank Sites: ICU Phishing Campaign | KELA                             | 1.a      |
| Threats    | CVE-2026-80500                                                                   | 1.b      |
| Threats    | CVE-2026-137995                                                                  | 1.b      |
| Threats    | CVE-2026-81047                                                                   | 1.b      |
| Threats    | CVE-2026-137686                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Russian Government Cyber Activity Targeting Energy and Other Critical Infrastructure Sectors | CISA](https://purl.fdlp.gov/GPO/gpo106704)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-28

CISA warns of state-sponsored phishing operations targeting energy and critical infrastructure networks. Campaigns utilize highly tailored spear-phishing emails with malicious attachments and links to credential harvesting portals. Defenders must enforce strict email authentication, segment OT/IT networks, and maintain rigorous patch management to mitigate initial access vectors and lateral movement risks.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.g**

Source: ketch Published: 2026-11-28

Microsoft researchers detail a sophisticated campaign leveraging AI-generated prompts to trick users into authorizing device code flows. This technique bypasses traditional password-based defenses and directly compromises OAuth tokens. Defenders should monitor for anomalous device code authorization requests, implement conditional access policies restricting device code usage, and deploy AI-aware email filtering to mitigate prompt-injection vectors.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.e**

Source: ketch Published: 2026-11-28

This deep dive exposes EvilTokens, a framework automating device code phishing to harvest long-lived access tokens. Attackers exploit legitimate OAuth 2.0 flows to maintain persistent access without triggering MFA alerts. Infrastructure teams must audit token lifetimes, enforce short-lived refresh tokens, and deploy identity protection rules that flag impossible travel or unusual device code approvals across tenant environments.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.h**

Source: ketch Published: 2026-11-28

ReversingLabs analyzes a targeted campaign shifting from credential harvesting to direct device code authorization requests. By bypassing password theft, attackers evade traditional web proxy and DLP controls. Defenders should prioritize monitoring Azure AD sign-in logs for device code flow anomalies, restrict OAuth app permissions, and educate users on recognizing legitimate Microsoft authorization prompts versus spoofed interfaces.

___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.h**

Source: ketch Published: 2026-11-28

CloudSEK tracks BigBear 2.0’s deployment of Evilginx2, a man-in-the-middle proxy that captures session cookies and bypasses MFA. The campaign targets enterprise cloud services, enabling seamless account takeover. Infrastructure defenders should implement certificate pinning, deploy browser isolation solutions, and configure SIEM alerts for suspicious proxy traffic patterns and anomalous session token generation.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.e**

Source: ketch Published: 2026-11-28

Proofpoint outlines how device code phishing has matured into a primary identity takeover vector. Attackers exploit legitimate authentication flows to obtain valid tokens, rendering traditional password resets ineffective. Security teams should implement zero-trust identity architectures, enforce strict conditional access policies, and deploy behavioral analytics to detect unauthorized token usage across cloud infrastructure.

___________________________________


# **[SideWinder APT: Targeted Spear- Phishing Campaign Using Government Lookalike Domains and Remote Template Injection](https://cirt.gov.bd/advisories/sidewinder-apt-campaign)**

**PIR: 1.b**

Source: ketch Published: 2026-11-28

This advisory details SideWinder APT’s use of government-impersonating domains and remote template injection to deliver payloads. The campaign targets public sector and infrastructure organizations. Defenders should monitor DNS queries for lookalike domains, disable auto-loading of remote content in office applications, and implement application whitelisting to block unauthorized template execution.

___________________________________


# **[818 Fake US Bank Sites: ICU Phishing Campaign | KELA](https://www.kelacyber.com/resources/research/icu-bank-phishing-report/)**

**PIR: 1.a**

Source: ketch Published: 2026-11-28

KELA documents a massive campaign deploying 818 counterfeit banking sites to harvest credentials and financial data. While primarily targeting consumers, the infrastructure techniques pose risks to enterprise email security. Defenders should update threat intelligence feeds, block known malicious IP ranges, and enhance web filtering policies to prevent employee access to fraudulent portals.

___________________________________


# **[CVE-2026-80500](https://nvd.nist.gov/vuln/detail/CVE-2026-80500)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-27

Dell Secure Connect Gateway - Virtual Edition, versions prior to 5.36.00.16, contains an Improper Authentication vulnerability. An unauthenticated local attacker could potentially exploit this vulnerability, leading to Unauthorized access.

___________________________________


# **[CVE-2026-137995](https://nvd.nist.gov/vuln/detail/CVE-2026-137995)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-27

FOG Project before 1.6.0.119 contains an information disclosure vulnerability that allows unauthenticated attackers to obtain host tokens from status/hostgetkey.php by supplying a host MAC address. Attackers can present the token to service/hostinfo.php to retrieve decrypted Active Directory join credentials and Windows product keys during deployment windows.

___________________________________


# **[CVE-2026-81047](https://nvd.nist.gov/vuln/detail/CVE-2026-81047)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-27

Dell Secure Connect Gateway - Virtual Edition, versions prior to 5.36.00.16, contains an Improper Authentication vulnerability. An unauthenticated local attacker could potentially exploit this vulnerability, leading to Unauthorized access.

___________________________________


# **[CVE-2026-137686](https://nvd.nist.gov/vuln/detail/CVE-2026-137686)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-27

The fix for  CVE-2014-0074 https://shiro.apache.org/security-reports.html#cve_2014_0074  was incomplete for ActiveDirectoryRealm, which still accepted an empty username and password as an anonymous LDAP bind. This allowed an unauthenticated user to log in with an empty principal.
This issue affects all Apache Shiro versions through 3.0.1, only when ActiveDirectoryRealm is used without principalSuffix and the directory server allows anonymous binds.

Mitigation: Upgrade to version 3.0.2 or later,

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-138050 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138050)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-28

Unauthenticated SQLi in 5G core UDR exposes subscriber authentication keys, directly impacting Digital Identity and Government/Critical Infrastructure telecom networks.

*Deep dive: `TIER_2_CVE-2026-138050.md`*

___________________________________


# **[CVE-2026-138075 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138075)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-28

Finance sector relevance: default hardcoded JWT secret enables trivial authentication bypass, directly threatening payment integrity and transactional data in public-facing e-commerce infrastructure.

*Deep dive: `TIER_2_CVE-2026-138075.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine