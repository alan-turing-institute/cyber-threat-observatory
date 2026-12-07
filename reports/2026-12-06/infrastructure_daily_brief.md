# **Infrastructure Daily Brief: 2026-12-06**

**Infrastructure Daily Report TLP:GREEN Alert Id: 80bba337 2026-12-07 07:20:01**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-145755 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-145611 (Tier 2)                                                         | 3.k      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.c      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a      |
| Threats    | Joint advisory: state-sponsored spear-phishing campaigns targeting critical infr | 1.g      |
| Threats    | Access granted: phishing with device code authorization for account takeover     | 1.c      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.d      |
| Threats    | The risks of device code authentication for AI coding agents                     | 1.d      |
| Threats    | CISA, NSA, FBI and Partners Warn Zimbra Collaboration Suite Users of Ongoing Rus | 1.e      |
| Threats    | CVE-2026-136071                                                                  | 1.b      |
| Threats    | CVE-2026-145814                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-06

Researchers expose the EvilTokens campaign, which weaponizes OAuth device code flows to bypass multi-factor authentication. The article provides technical deep-dives into token interception mechanisms, demonstrates how attackers maintain persistent access via stolen refresh tokens, and outlines detection rules for SIEM and identity protection platforms to block malicious device code authorizations.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.c**

Source: ketch Published: 2026-12-06

Huntress details a widespread campaign exploiting M365 device code authentication to register rogue devices across hundreds of Entra ID tenants. The analysis covers attacker TTPs for device registration abuse, highlights gaps in default conditional access policies, and provides step-by-step remediation guidance for infrastructure teams to audit device compliance and revoke unauthorized registrations.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem)**

**PIR: 1.a**

Source: ketch Published: 2026-12-06

This report dissects the rapidly evolving phishing infrastructure ecosystem, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and compromised legitimate services to bypass traditional email security. IT defenders will find actionable indicators of compromise, architectural breakdowns of modern phishing kits, and mitigation strategies for detecting infrastructure-level anomalies before credential theft occurs.

___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure - SUVAT](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.g**

Source: ketch Published: 2026-12-06

A Five Eyes joint advisory details coordinated state-sponsored spear-phishing operations targeting energy, transportation, and telecommunications sectors. The report catalogs malicious attachment types, phishing lures, and post-exploitation objectives, providing infrastructure defenders with threat hunting queries, network segmentation recommendations, and incident response playbooks tailored to critical national infrastructure environments.

___________________________________


# **[Access granted: phishing with device code authorization for account takeover](https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.c**

Source: ketch Published: 2026-12-06

Proofpoint analyzes a sophisticated account takeover campaign leveraging device code authorization to circumvent traditional email phishing defenses. The article maps the attack lifecycle from initial prompt delivery to token exfiltration, emphasizing the need for enhanced monitoring of OAuth consent events and implementing just-in-time access controls to protect critical infrastructure accounts.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.d**

Source: ketch Published: 2026-12-06

This technical breakdown reveals how threat actors integrate generative AI to automate device code phishing at scale. The campaign dynamically generates context-aware prompts, bypasses behavioral analytics, and harvests tokens from enterprise environments. Defenders gain insights into AI-driven social engineering patterns, network telemetry indicators, and identity governance controls to neutralize automated token theft.

___________________________________


# **[The risks of device code authentication for AI coding agents](https://microsoft.com/en-us/security/blog/2026/11/17/the-risks-of-device-code-authentication-for-ai-coding-agents)**

**PIR: 1.d**

Source: ketch Published: 2026-12-06

As AI coding agents proliferate, this advisory examines how device code authentication introduces new attack surfaces for identity compromise. The report outlines scenarios where automated agents inadvertently authorize malicious flows, recommends secure credential management practices for AI tooling, and provides infrastructure architects with guidelines to restrict device code usage to human-operated endpoints.

___________________________________


# **[CISA, NSA, FBI and Partners Warn Zimbra Collaboration Suite Users of Ongoing Russian State-Supported Malicious Threat Activity | CISA](https://www.cisa.gov/news-events/news/cisa-nsa-fbi-and-partners-warn-zimbra-collaboration-suite-users-ongoing-russian-state-supported)**

**PIR: 1.e**

Source: ketch Published: 2026-12-06

Federal agencies issue an urgent warning regarding active exploitation of Zimbra Collaboration Suite vulnerabilities by Russian state-supported actors. The advisory details phishing vectors used to deliver initial access payloads, outlines affected versions, and provides immediate patching guidance, network isolation steps, and forensic indicators for infrastructure teams managing legacy email and collaboration platforms.

___________________________________


# **[CVE-2026-136071](https://nvd.nist.gov/vuln/detail/CVE-2026-136071)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-05

Incorrect Privilege Assignment vulnerability in Tim's Solutions Tim’s Nextcloud SSO OAuth2 tims-nextcloud-sso-oauth2 allows Privilege Escalation.This issue affects Tim’s Nextcloud SSO OAuth2: from n/a before 2.1.0.

___________________________________


# **[CVE-2026-145814](https://nvd.nist.gov/vuln/detail/CVE-2026-145814)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-06

MeterSphere 3.6.4-lts through 3.6.10-lts contains an authentication bypass vulnerability in ApiKeyHandler.getUser that allows unauthenticated attackers to log in using only a valid accessKey. Attackers can send a signature header lacking the '|' separator to skip secretKey, accessKey match, and timestamp checks, gaining the key owner's privileges, including administrator control.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-145755 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145755)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-06

Critical authentication bypass in Shibboleth SP/OpenSAML allows forging SAML assertions, directly impacting Digital Identity federation for government, education, and enterprise.

*Deep dive: `TIER_2_CVE-2026-145755.md`*

___________________________________


# **[CVE-2026-145611 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145611)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-06

Healthcare sector: path traversal in MONAI medical imaging AI framework risks disruption of clinical workflows and corruption of patient imaging datasets.

*Deep dive: `TIER_2_CVE-2026-145611.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine