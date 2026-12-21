# **Infrastructure Daily Brief: 2026-12-20**

**Infrastructure Daily Report TLP:GREEN Alert Id: 6d321c27 2026-12-21 04:52:13**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-144471 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-155979 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151683 (Tier 2)                                                         | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.i      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target ...      | 1.d      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.j.2    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.i      |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.h      |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.d      |
| Threats    | Russian Government Cyber Activity Targeting Energy and Other Critical Infrastruc | 1.a      |
| Threats    | Over 500 Organizations Hit in Years-Long Phishing Campaign                       | 1.d      |
| Threats    | CVE-2026-91976                                                                   | 1.b      |
| Threats    | CVE-2026-156018                                                                  | 1.b      |
| Threats    | CVE-2026-156293                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.i**

Source: ketch Published: 2026-12-20

Huntress researchers detail a sophisticated device code phishing campaign resulting in hundreds of unauthorized Entra ID registrations. Attackers bypass traditional password protections by tricking users into authorizing malicious apps via device codes. Defenders must audit conditional access policies, monitor for anomalous app registrations, and educate users on device code prompts.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target ...](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/)**

**PIR: 1.d**

Source: ketch Published: 2026-12-20

Microsoft Threat Intelligence identified a coordinated, high-volume phishing campaign exploiting fake Microsoft 365 service outage notifications. Attackers targeted multiple industry sectors globally, using deceptive emails to harvest credentials and deploy malware. Infrastructure defenders should monitor for spoofed service health alerts and enforce MFA to mitigate credential theft risks.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.j.2**

Source: ketch Published: 2026-12-20

Proofpoint analyzes how device code phishing has evolved into a primary vector for identity takeover. By leveraging OAuth authorization flows, threat actors circumvent MFA and gain persistent access to enterprise environments. IT infrastructure teams should implement strict app consent policies, deploy user training on authorization prompts, and monitor for suspicious token issuance.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.i**

Source: ketch Published: 2026-12-20

This Microsoft Security Blog post investigates EvilTokens, a framework central to modern device code phishing attacks. Researchers explain how threat actors abuse OAuth flows to steal long-lived access tokens, bypassing traditional security controls. Infrastructure defenders are advised to restrict app permissions, implement token lifetime limits, and monitor for anomalous authentication patterns.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.h**

Source: ketch Published: 2026-12-20

Microsoft Security researchers dissect an AI-driven device code phishing campaign that dynamically generates highly convincing authorization requests. The campaign exploits machine learning to tailor prompts to target organizations, increasing success rates. Defenders should deploy AI-aware email filtering, enforce app consent workflows, and monitor for automated token generation patterns.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.d**

Source: ketch Published: 2026-12-20

ReversingLabs details a Microsoft 365 phishing campaign that shifts focus from password theft to device code authorization. Attackers leverage this method to bypass credential-based defenses and gain direct API access. IT teams should prioritize OAuth security, enforce strict conditional access rules, and deploy real-time monitoring for unauthorized app consent events.

___________________________________


# **[Russian Government Cyber Activity Targeting Energy and Other Critical Infrastructure Sectors | CISA](https://cisa.gov/ncas/alerts/TA18-074A)**

**PIR: 1.a**

Source: ketch Published: 2026-12-20

CISA alerts on Russian state-sponsored cyber operations targeting energy and critical infrastructure sectors. The campaign utilizes highly targeted spearphishing emails to deliver initial access malware and establish persistent footholds. Defenders should enhance email gateway filtering, monitor for lateral movement indicators, and validate third-party vendor communications.

___________________________________


# **[Over 500 Organizations Hit in Years-Long Phishing Campaign](https://securityweek.com/over-500-organizations-hit-in-years-long-phishing-campaign)**

**PIR: 1.d**

Source: ketch Published: 2026-12-20

SecurityWeek reports on a persistent, years-long phishing campaign compromising over 500 organizations globally. Attackers employ evolving social engineering tactics and credential harvesting sites to maintain access. Infrastructure defenders should conduct regular identity hygiene audits, enforce adaptive MFA, and implement automated threat hunting for dormant compromised accounts.

___________________________________


# **[CVE-2026-91976](https://nvd.nist.gov/vuln/detail/CVE-2026-91976)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-19

Xen Orchestra xo-server-auth-ldap before 0.10.14 contains an authentication bypass vulnerability that allows remote attackers to sign in as any LDAP user by passing a null password to session.signIn. The null value skips empty-password checks and becomes an LDAP unauthenticated simple bind, letting attackers who know a login name gain that account's access, including XO administrator privileges.

___________________________________


# **[CVE-2026-156018](https://nvd.nist.gov/vuln/detail/CVE-2026-156018)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-19

rConfig Core 8.0.0 before 8.3.6 and Pro 8.0.0 before 8.5.1 contain a password reset poisoning vulnerability because ForgotPasswordController builds reset links from the Host header with TrustHosts disabled. Unauthenticated attackers can request resets with an attacker-controlled Host header, capture the token when victims click the link, and take over accounts including administrators.

___________________________________


# **[CVE-2026-156293](https://nvd.nist.gov/vuln/detail/CVE-2026-156293)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-20

LLDAP before 0.6.4 contains an improper authentication vulnerability in LdapHandler::do_bind that retains prior authorization when a later bind on the same connection fails. Attackers whose failed login is processed by applications reusing a privileged LDAP connection can have subsequent LDAP operations run with administrator rights.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-144471 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-144471)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-20

Critical path traversal in dcm4che DICOM storage service enables unauthenticated arbitrary file writes, directly threatening hospital PACS systems and clinical data integrity.

*Deep dive: `TIER_2_CVE-2026-144471.md`*

___________________________________


# **[CVE-2026-155979 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-155979)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-20

Digital Identity sector: unauthenticated code injection in an internet-exposed OAuth authentication gateway threatens enterprise identity and access management flows.

*Deep dive: `TIER_2_CVE-2026-155979.md`*

___________________________________


# **[CVE-2026-151683 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151683)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-20

High-severity authorization bypass in Eclipse Ditto IoT digital twin middleware, a general infrastructure component underpinning regulated sector deployments.

*Deep dive: `TIER_2_CVE-2026-151683.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine