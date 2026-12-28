# **Infrastructure Daily Brief: 2026-12-27**

**Infrastructure Daily Report TLP:GREEN Alert Id: f39dd6c5 2026-12-28 11:22:07**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-113878 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160149 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160159 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160162 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160164 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160550 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160554 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160627 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-145759 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-145781 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160179 (Tier 2)                                                         | 3.k      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.g      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.g      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.g      |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.h      |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.g      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target ...      | 1.a      |
| Threats    | CVE-2026-160087                                                                  | 1.b      |
| Threats    | CVE-2026-160086                                                                  | 1.b      |
| Threats    | CVE-2026-159221                                                                  | 1.b      |
| Threats    | CVE-2026-160576                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.g**

Source: ketch Published: 2026-12-27

This deep dive exposes EvilTokens, a sophisticated framework automating device code phishing at scale. The toolchain exploits OAuth flows to harvest long-lived access tokens, enabling persistent infrastructure access. Defenders should monitor for anomalous token issuance, restrict app consent permissions, and deploy identity threat detection platforms capable of flagging EvilToken-associated indicators of compromise.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.g**

Source: ketch Published: 2026-12-27

Huntress researchers uncovered a widespread campaign leveraging device code phishing to register hundreds of rogue applications in Entra ID. Attackers trick users into authorizing malicious apps, granting persistent access without passwords. IT teams should audit Entra ID app registrations, restrict consent policies to admin-only, and monitor for unauthorized OAuth tokens to prevent long-term infrastructure compromise.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.g**

Source: ketch Published: 2026-12-27

This analysis details how device code phishing has matured into a primary vector for identity takeover. Attackers bypass traditional password theft by prompting users to authenticate via Microsoft’s device code flow, effectively circumventing MFA. Defenders must implement conditional access policies, monitor for anomalous device code registrations, and deploy detection rules targeting suspicious OAuth consent grants.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.h**

Source: ketch Published: 2026-12-27

Microsoft Threat Intelligence reveals how attackers are integrating AI to automate and personalize device code phishing campaigns. AI-generated lures increase click-through rates and adapt to security controls in real time. Defenders should prioritize behavioral analytics, deploy AI-aware email filtering, and enforce strict conditional access rules to detect and block automated identity theft attempts.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.g**

Source: ketch Published: 2026-12-27

ReversingLabs documents a campaign that explicitly abandons password harvesting in favor of device code exploitation. By redirecting users to legitimate Microsoft login portals, attackers capture valid authentication tokens. Infrastructure teams must shift focus from password-centric defenses to token monitoring, implement zero-trust access controls, and educate users on recognizing device code prompts.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target ...](https://www.microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2/)**

**PIR: 1.a**

Source: ketch Published: 2026-12-27

Threat actors launched a coordinated campaign impersonating Microsoft 365 service-health notifications. By exploiting outage anxieties, attackers tricked recipients across multiple sectors into surrendering credentials. Infrastructure defenders should monitor for spoofed service status emails, enforce strict email authentication, and educate users on verifying alerts through official channels rather than clicking embedded links.

___________________________________


# **[CVE-2026-160087](https://nvd.nist.gov/vuln/detail/CVE-2026-160087)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-26

authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in OAuth2 federated JWT handling that matches users only by username. Attackers who get a federated OIDC source to issue a JWT with a chosen username can obtain tokens as that existing user and convert the account into a service account.

___________________________________


# **[CVE-2026-160086](https://nvd.nist.gov/vuln/detail/CVE-2026-160086)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-26

authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in the proxy outpost's nginx forward-auth handler that lets requests skip session checks. Unauthenticated attackers can send crafted paths beginning with /outpost.goauthentik.io containing encoded traversal sequences, which nginx resolves to protected upstream resources, gaining anonymous read and write access to protected applications.

___________________________________


# **[CVE-2026-159221](https://nvd.nist.gov/vuln/detail/CVE-2026-159221)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-27

DBMail before 3.5.7 is vulnerable to an unauthenticated IMAP client sending an empty CRAM-MD5 response to log into any active account stored with cleartext passwords. Only configurations allowing AUTH=CRAM-MD5 with auth=sql using cleartext passwords are vulnerable. (CRAM-MD5 has been deprecated for over a decade and cleartext passwords should never be used in production environments.)

___________________________________


# **[CVE-2026-160576](https://nvd.nist.gov/vuln/detail/CVE-2026-160576)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-27

Posta before v0.24.0 contains an insufficiently protected credentials vulnerability in SMTPHandler.Update() that allows workspace editors to change a saved SMTP server's host without re-entering its password. Authenticated editors can point the server at a host they control, triggering TestConnection() to send the stored SMTP username and password through SMTP AUTH.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-113878 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-113878)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Digital Identity: Bypasses Kerberos/GSSAPI authentication validation in a core Java SSH library widely deployed across enterprise and government infrastructure.

*Deep dive: `TIER_2_CVE-2026-113878.md`*

___________________________________


# **[CVE-2026-160149 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160149)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Critical JWT authentication bypass in a public-facing payment and virtual goods platform, directly threatening financial transaction integrity and account security in the Finance/Payments sector.

*Deep dive: `TIER_2_CVE-2026-160149.md`*

___________________________________


# **[CVE-2026-160159 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160159)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Hardcoded JWT secret in a banking microservices stack enables full authentication bypass and admin takeover, directly impacting financial infrastructure and account security.

*Deep dive: `TIER_2_CVE-2026-160159.md`*

___________________________________


# **[CVE-2026-160162 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160162)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Hardcoded JWT signing key in a public-facing FastAPI app enables trivial authentication bypass and full account takeover, directly impacting Digital Identity and IdAM systems.

*Deep dive: `TIER_2_CVE-2026-160162.md`*

___________________________________


# **[CVE-2026-160164 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160164)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Critical JWT authentication bypass in a public-facing web framework enables identity forgery and admin takeover, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-160164.md`*

___________________________________


# **[CVE-2026-160550 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160550)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Healthcare sector: unauthenticated path traversal in Conquest DICOM Server exposes clinical configuration and credentials on internal hospital networks.

*Deep dive: `TIER_2_CVE-2026-160550.md`*

___________________________________


# **[CVE-2026-160554 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160554)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Unauthenticated SQLi in a payment callback endpoint exposes financial transaction data and payment gateway tokens, directly impacting financial infrastructure and regulated payment services.

*Deep dive: `TIER_2_CVE-2026-160554.md`*

___________________________________


# **[CVE-2026-160627 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160627)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Remote unauthenticated DoS in GLAuth LDAP server disrupts authentication flows, directly impacting Digital Identity and access control infrastructure.

*Deep dive: `TIER_2_CVE-2026-160627.md`*

___________________________________


# **[CVE-2026-145759 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145759)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Foundational edge load balancer vulnerability impacting availability of public-facing digital services across regulated sectors.

*Deep dive: `TIER_2_CVE-2026-145759.md`*

___________________________________


# **[CVE-2026-145781 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145781)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Foundational SSH authentication library underpinning secure remote access and bastion hosts across DPI and regulated enterprise environments.

*Deep dive: `TIER_2_CVE-2026-145781.md`*

___________________________________


# **[CVE-2026-160179 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160179)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-27

Government sector relevance due to NASA's use in aerospace and defense R&D simulations, though impact is mitigated by default-disabled components.

*Deep dive: `TIER_2_CVE-2026-160179.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine