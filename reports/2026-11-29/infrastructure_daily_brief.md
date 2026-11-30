# **Infrastructure Daily Brief: 2026-11-29**

**Infrastructure Daily Report TLP:GREEN Alert Id: d8590b7f 2026-11-30 02:34:59**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-138202 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-132784 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138408 (Tier 2)                                                         | 3.k      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.j.3    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.j.3    |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target ...      | 1.d      |
| Threats    | Joint advisory: state-sponsored spear-phishing campaigns targeting critical infr | 1.a      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.j.3    |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.j.3    |
| Threats    | Access granted: phishing with device code authorization for account takeover | P | 1.j.3    |
| Threats    | Russian hackers exploit Zimbra flaw in Ukrainian govt attacks                    | 1.h      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Inside an AI‑enabled device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-29

This campaign represents a significant escalation in threat sophistication, transitioning from static scripts to AI-driven infrastructure and end-to-end automation. Attackers exploit OAuth device code flows to bypass traditional password-based defenses. Defenders must implement strict consent policies, monitor for suspicious device code authorizations, and deploy AI-aware detection rules to identify automated phishing infrastructure.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-29

EvilTokens represents a sophisticated evolution of device code phishing, utilizing custom infrastructure to automate token theft and persistence. The campaign exploits gaps in OAuth consent workflows to maintain long-term access. Defenders must prioritize zero-trust identity architectures, enforce strict app consent policies, and leverage Microsoft Defender for Identity to detect and revoke malicious tokens rapidly.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target ...](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/)**

**PIR: 1.d**

Source: ketch Published: 2026-11-29

Threat actors launched a coordinated, high-volume phishing campaign leveraging fake Microsoft 365 service-health notifications. The campaign targets multiple industry sectors worldwide, exploiting organizational panic during perceived outages to harvest credentials. Infrastructure defenders should monitor for anomalous login attempts, verify service status through official channels, and enforce conditional access policies to mitigate credential theft.

___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure - SUVAT](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.a**

Source: ketch Published: 2026-11-29

A Five Eyes joint advisory highlights coordinated state-sponsored spear-phishing campaigns specifically targeting critical infrastructure sectors. Attackers use highly tailored lures and malicious attachments to establish initial access. Defenders should enhance email filtering, segment critical systems, monitor for lateral movement indicators, and align incident response playbooks with national cybersecurity guidance.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-29

Device code phishing continues to evolve as a primary vector for identity takeover, circumventing multi-factor authentication and password resets. Attackers leverage legitimate OAuth endpoints to obtain long-lived access tokens. Security teams should audit third-party app permissions, enforce just-in-time access, and deploy identity protection solutions that flag anomalous token issuance patterns.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-29

This analysis details how threat actors bypass traditional credential harvesting by targeting the Microsoft 365 device code authentication flow. By redirecting users to legitimate Microsoft login pages, attackers capture authorization codes that grant direct account access. Infrastructure defenders should implement application consent policies, restrict device code flows to managed devices, and monitor for unauthorized token grants.

___________________________________


# **[Access granted: phishing with device code authorization for account takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.j.3**

Source: ketch Published: 2026-11-29

This report examines how attackers leverage device code authorization flows to achieve account takeover without stealing passwords. By manipulating user consent on legitimate authentication portals, threat actors obtain valid access tokens. IT infrastructure teams should implement continuous authentication monitoring, restrict OAuth app registrations, and educate users on recognizing device code phishing prompts.

___________________________________


# **[Russian hackers exploit Zimbra flaw in Ukrainian govt attacks](https://www.bleepingcomputer.com/news/security/russian-apt28-military-hackers-exploit-zimbra-flaw-in-ukrainian-govt-attacks/)**

**PIR: 1.h**

Source: ketch Published: 2026-11-29

APT28 leveraged a critical vulnerability in Zimbra Collaboration Suite to compromise Ukrainian government networks, often preceded by targeted phishing emails. The campaign demonstrates the convergence of social engineering and zero-day exploitation. Infrastructure defenders must prioritize patch management for collaboration platforms, deploy network segmentation, and monitor for anomalous outbound traffic indicative of command-and-control activity.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-138202 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138202)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-29

Digital Identity: Hard-coded JWT key in open-source IAM system enables trivial authentication bypass and token forgery.

*Deep dive: `TIER_2_CVE-2026-138202.md`*

___________________________________


# **[CVE-2026-132784 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-132784)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-29

Foundational TLS/mTLS library bypass enabling cross-tenant authentication pivots, directly impacting secure API gateways and backend services across regulated Finance, Healthcare, and Government deployments.

*Deep dive: `TIER_2_CVE-2026-132784.md`*

___________________________________


# **[CVE-2026-138408 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138408)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-29

Digital Identity: Directly impacts OIDC identity federation and email verification claims, enabling account takeover in relying parties that trust verified email for linking.

*Deep dive: `TIER_2_CVE-2026-138408.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine