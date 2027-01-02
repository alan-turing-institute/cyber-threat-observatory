# **Infrastructure Daily Brief: 2027-01-01**

**Infrastructure Daily Report TLP:GREEN Alert Id: 7e140ba5 2027-01-02 09:42:28**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-156884 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163892 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163905 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163741 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163768 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-163906 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2027-26760 (Tier 2)                                                          | 3.k      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.d      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover                        | 1.c      |
| Threats    | Access granted: phishing with device code authorization for account ...          | 1.c      |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.e      |
| Threats    | Storm-2372 conducts device code phishing campaign                                | 1.c      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.f      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.g      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.a      |
| Threats    | CVE-2026-163740                                                                  | 1.b      |
| Threats    | CVE-2026-162896                                                                  | 1.b      |
| Threats    | CVE-2026-162875                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Inside an AI‑enabled device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.d**

Source: ketch Published: 2027-01-01

Attackers are leveraging generative AI to automate device code phishing at scale. AI tools dynamically generate authentication prompts and manage session tokens, significantly increasing compromise rates. Infrastructure teams should deploy behavioral analytics to detect rapid, automated consent requests, enforce strict OAuth app registration policies, and educate users on recognizing AI-crafted authorization lures.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.c**

Source: ketch Published: 2027-01-01

Threat actors are rapidly adopting device code phishing to bypass traditional email filters and MFA. This technique tricks users into authorizing OAuth tokens via QR codes or short URLs, granting attackers persistent access to M365 and other cloud environments. Defenders must monitor for anomalous OAuth consent grants, restrict device code flows where possible, and implement conditional access policies.

___________________________________


# **[Access granted: phishing with device code authorization for account ...](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.c**

Source: ketch Published: 2027-01-01

Multiple threat clusters are exploiting OAuth device code authorization to hijack M365 accounts. Successful lures grant attackers full mailbox and directory access, enabling data exfiltration and lateral movement. Defenders must audit third-party app permissions, disable unnecessary device code flows, and implement real-time alerting for suspicious consent grants across identity providers.

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.e**

Source: ketch Published: 2027-01-01

State-sponsored groups are deploying zero-click phishing techniques that require no user interaction, exploiting vulnerabilities in email clients and messaging apps. Defenders must prioritize patching, implement application allowlisting, and deploy endpoint detection and response solutions to catch post-exploitation activity. Network segmentation and strict egress filtering are critical to limit lateral movement.

___________________________________


# **[Storm-2372 conducts device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)**

**PIR: 1.c**

Source: ketch Published: 2027-01-01

The Storm-2372 threat actor is actively targeting organizations with device code phishing lures mimicking WhatsApp, Signal, and Teams. These campaigns bypass traditional email security by leveraging instant messaging platforms. Defenders should monitor for anomalous OAuth consent events, restrict device code flows, and implement user training focused on recognizing messaging app phishing attempts.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.f**

Source: ketch Published: 2027-01-01

This report maps the underground infrastructure supporting large-scale phishing operations, including bulletproof hosting, domain generation algorithms, and proxy networks. IT defenders can leverage these IOCs to block malicious domains at the DNS and proxy layers, enhance email gateway filtering, and integrate threat intelligence feeds to disrupt attacker supply chains.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.g**

Source: ketch Published: 2027-01-01

Cybercriminals are capitalizing on M365 service disruptions to deploy mass phishing campaigns. These lures mimic official outage notifications, tricking users into credential harvesting sites. Infrastructure teams should monitor for spikes in login failures, enforce MFA with phishing-resistant methods, and deploy URL filtering to block spoofed Microsoft domains.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.a**

Source: ketch Published: 2027-01-01

Researchers tracked a widespread campaign utilizing the open-source Gophish toolkit across multiple continents. The campaign demonstrates how accessible phishing frameworks enable low-skill actors to launch sophisticated attacks. Infrastructure defenders should monitor for Gophish-specific IOCs, enforce strict email authentication, and deploy advanced phishing detection tools.

___________________________________


# **[CVE-2026-163740](https://nvd.nist.gov/vuln/detail/CVE-2026-163740)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2027-01-01

Dolibarr ERP CRM 8.0.0 through 24.0.4 contains an authentication bypass vulnerability in check_user_password_ldap() that allows unauthenticated attackers to log in by submitting an empty password. Attackers who know a login name, including an administrator's, can exploit directories treating empty-password binds as unauthenticated success via WebDAV, SOAP, or OpenID-enabled logins to open that user's session.

___________________________________


# **[CVE-2026-162896](https://nvd.nist.gov/vuln/detail/CVE-2026-162896)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-31

OAuth2 Proxy 7.5.1 before 7.15.5 contains an authentication bypass vulnerability that allows unauthenticated attackers to reach protected resources by exploiting inconsistent skip-auth path interpretation in isAllowedPath() and GetRequestPath(). Attackers can send paths with encoded dot segments, leading double slashes, or servlet matrix parameters that match --skip-auth-route or --skip-auth-regex exemptions while downstream components resolve them to protected resources.

___________________________________


# **[CVE-2026-162875](https://nvd.nist.gov/vuln/detail/CVE-2026-162875)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-31

OpenSign 2.3.2 through 3.3.3 contains a missing authentication vulnerability in the signPdf Parse cloud function that allows unauthenticated attackers to sign documents as any signer. Attackers knowing a document id can submit arbitrary PDF bytes in pdfFile to overwrite completed documents, forge audit trail entries, and obtain server-signed PKCS#7 signatures.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-156884 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-156884)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

Critical unauthenticated RCE/DoS in internet-facing enterprise video conferencing infrastructure widely deployed across government, healthcare, and finance for secure communications.

*Deep dive: `TIER_2_CVE-2026-156884.md`*

___________________________________


# **[CVE-2026-163892 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163892)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

Finance sector ERP authorization bypass enables account takeover in business workflows, impacting regulated environments.

*Deep dive: `TIER_2_CVE-2026-163892.md`*

___________________________________


# **[CVE-2026-163905 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163905)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

Critical privilege escalation in a no-code platform frequently deployed for government citizen service portals and internal public-sector data management.

*Deep dive: `TIER_2_CVE-2026-163905.md`*

___________________________________


# **[CVE-2026-163741 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163741)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

GRC platform supporting regulated sector compliance (Healthcare, Finance, Government) faces unauthenticated vendor account takeover.

*Deep dive: `TIER_2_CVE-2026-163741.md`*

___________________________________


# **[CVE-2026-163768 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163768)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

General infrastructure VPN management tool explicitly tied to enterprise and public-sector remote access deployments.

*Deep dive: `TIER_2_CVE-2026-163768.md`*

___________________________________


# **[CVE-2026-163906 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-163906)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

Unauthenticated path traversal in a low-code platform explicitly noted for government and enterprise use, enabling credential theft and full administrative compromise.

*Deep dive: `TIER_2_CVE-2026-163906.md`*

___________________________________


# **[CVE-2027-26760 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2027-26760)**

**PIR: 3.k**

Source: WAVE Published: 2027-01-01

Third-party Strapi CMS plugin with missing authentication enables unauthenticated admin takeover, impacting public-sector and enterprise web deployments.

*Deep dive: `TIER_2_CVE-2027-26760.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine