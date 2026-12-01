# **Infrastructure Daily Brief: 2026-11-30**

**Infrastructure Daily Report TLP:GREEN Alert Id: 3bc362e5 2026-12-01 13:43:31**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-115422 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-120705 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-129243 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-137019 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2023-54424 (Tier 1)                                                          | 3.k      |
| Cyber News | CVE-2023-54425 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-125092 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-137022 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-137182 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125089 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-139990 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-92440 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-125083 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-93329 (Tier 2)                                                          | 3.k      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.h      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.g      |
| Threats    | Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale              | 1.g      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.i      |
| Threats    | Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog     | 1.e      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.h      |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.h      |
| Threats    | Access granted: phishing with device code authorization for account takeover | P | 1.h      |
| Threats    | CVE-2026-137018                                                                  | 1.b      |
| Threats    | CVE-2026-132784                                                                  | 1.b      |
| Threats    | CVE-2026-138376                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing?trk=article-ssr-frontend-pulse_little-text-block)**

**PIR: 1.h**

Source: ketch Published: 2026-11-30

EvilTokens exploits OAuth device code flows to bypass traditional MFA and credential harvesting defenses. The article outlines the attack lifecycle, technical indicators, and mitigation strategies for identity administrators. Defenders should review conditional access policies, monitor for anomalous device code authorizations, and deploy token-bound authentication to neutralize this evolving identity threat.

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.g**

Source: ketch Published: 2026-11-30

This analysis reveals a sophisticated multi-stage campaign using fake compliance portals to deploy Adversary-in-the-Middle proxies. Attackers capture live session tokens in real-time, rendering passwordless and MFA controls ineffective. Infrastructure teams are advised to enforce certificate-bound tokens, restrict legacy authentication, and implement behavioral analytics to detect proxy-mediated session hijacking.

___________________________________


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale](https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale)**

**PIR: 1.g**

Source: ketch Published: 2026-11-30

Tycoon2FA is a commercial AiTM phishing framework designed to automate MFA bypass at enterprise scale. The breakdown covers its architecture, proxy routing mechanisms, and victim targeting tactics. Security operations centers can leverage the provided IOCs and architectural insights to update WAF signatures, enhance reverse proxy detection, and harden identity providers against real-time token interception.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.i**

Source: ketch Published: 2026-11-30

This report dissects the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and proxy networks to evade takedowns. IT defenders can use these insights to enhance DNS filtering, implement proactive domain reputation monitoring, and strengthen email gateway rules against rapidly rotating phishing infrastructure.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.e**

Source: ketch Published: 2026-11-30

This campaign combines generative AI with device code phishing to create highly convincing, dynamically generated login portals. AI automates content localization and real-time victim interaction, increasing success rates. Defenders must deploy AI-aware email filtering, monitor for anomalous OAuth consent requests, and enforce strict conditional access rules to counter these adaptive, machine-driven identity attacks.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.h**

Source: ketch Published: 2026-11-30

Proofpoint examines how device code phishing has matured into a primary vector for enterprise identity takeover. The report details attacker methodologies, including QR code manipulation and mobile app abuse, alongside defensive recommendations. IT infrastructure teams should prioritize OAuth scope restrictions, implement device compliance checks, and educate users on verifying authorization prompts to mitigate this threat.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.h**

Source: ketch Published: 2026-11-30

ReversingLabs analyzes a targeted campaign exploiting Microsoft 365 device code flows to circumvent traditional credential theft. The technical breakdown highlights how attackers leverage legitimate OAuth endpoints to obtain valid access tokens. Infrastructure defenders should audit M365 consent policies, disable unnecessary device code grants, and implement token lifecycle monitoring to prevent unauthorized session establishment.

___________________________________


# **[Access granted: phishing with device code authorization for account takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.h**

Source: ketch Published: 2026-11-30

This report details how threat actors abuse device code authorization flows to achieve persistent account takeover without stealing passwords. It covers campaign infrastructure, social engineering tactics, and detection methodologies. IT teams are urged to review OAuth application permissions, enforce multi-factor authentication on consent prompts, and deploy identity threat detection tools to flag suspicious authorization patterns.

___________________________________


# **[CVE-2026-137018](https://nvd.nist.gov/vuln/detail/CVE-2026-137018)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-30

Enclave OS Mini is a Rust-based runtime for confidential applications inside Intel SGX enclaves. Prior to base version 0.25.0 and vault version 0.33.0, Enclave OS Mini's verify_oidc_token function in builds without the wasm feature decoded a JWT payload without verifying its signature. Issuer, audience, and expiration checks therefore evaluated attacker-controlled claims, allowing a remote unauthenticated caller to forge OIDC sub and roles claims and authorize vault operations, including listing

___________________________________


# **[CVE-2026-132784](https://nvd.nist.gov/vuln/detail/CVE-2026-132784)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-29

Improper Certificate Validation (CWE-295) and Improper Authentication (CWE-287) in server TLS session resumption (ServerSessionContext and NativeSsl) in Google Conscrypt versions prior to 2.10.0 (Maven packages org.conscrypt:conscrypt-openjdk-uber, org.conscrypt:conscrypt-openjdk, and org.conscrypt:conscrypt-android) allow a remote client to bypass per-connection client certificate trust verification or mTLS client-authentication requirements via TLS 1.2 session resumption (session IDs or sessio

___________________________________


# **[CVE-2026-138376](https://nvd.nist.gov/vuln/detail/CVE-2026-138376)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-11-29

AsyncSSH 1.13.1 before 2.24.2 contains an improper authentication vulnerability in SSHConnection._match_known_hosts that accumulates trusted client host keys across host-based authentication attempts on one connection. With trust_client_host enabled, attackers holding one known client host's private key can retry naming another known host and log in as users authorized only from that host.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-115422 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-115422)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Critical authorization bypass in 389 Directory Server/FreeIPA enables unauthenticated recovery of Kerberos realm keys, directly compromising core Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-115422.md`*

___________________________________


# **[CVE-2026-120705 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-120705)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

TIER 1 unauthenticated XML injection/SSRF in GeoServer, actively exploited in the wild and directly impacting government geospatial data platforms, land registries, and emergency response mapping.

*Deep dive: `TIER_1_CVE-2026-120705.md`*

___________________________________


# **[CVE-2026-129243 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-129243)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Critical authorization bypass in GeoServer enabling unauthenticated RCE, heavily impacting government and public sector geospatial data services (CISA KEV).

*Deep dive: `TIER_1_CVE-2026-129243.md`*

___________________________________


# **[CVE-2026-137019 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-137019)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Critical privilege escalation in a confidential computing identity runtime via FIDO2 registration, directly impacting Digital Identity infrastructure and IdP deployments.

*Deep dive: `TIER_2_CVE-2026-137019.md`*

___________________________________


# **[CVE-2023-54424 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2023-54424)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Unauthenticated SQLi in municipal smart parking platforms exposes citizen PII and disrupts government-managed civic infrastructure.

*Deep dive: `TIER_1_CVE-2023-54424.md`*

___________________________________


# **[CVE-2023-54425 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2023-54425)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Actively exploited unauthenticated RCE in Kedacom surveillance platforms widely deployed across government and public safety infrastructure.

*Deep dive: `TIER_2_CVE-2023-54425.md`*

___________________________________


# **[CVE-2026-125092 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125092)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Foundational API gateway authentication bypass impacting Finance, Government, Healthcare, and Digital Identity sectors relying on Kong for edge security and access control.

*Deep dive: `TIER_2_CVE-2026-125092.md`*

___________________________________


# **[CVE-2026-137022 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-137022)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Directly impacts Digital Identity infrastructure by allowing unauthenticated admin role takeover via flawed FIDO2/OIDC bootstrap logic in confidential computing runtimes.

*Deep dive: `TIER_2_CVE-2026-137022.md`*

___________________________________


# **[CVE-2026-137182 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-137182)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Critical authentication bypass in Tinyauth, a dedicated IdAM server, directly impacting Digital Identity infrastructure and access control enforcement.

*Deep dive: `TIER_2_CVE-2026-137182.md`*

___________________________________


# **[CVE-2026-125089 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125089)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Foundational API gateway flaw causing silent write failures, impacting cross-sector regulated services relying on Kong for public-facing infrastructure.

*Deep dive: `TIER_2_CVE-2026-125089.md`*

___________________________________


# **[CVE-2026-139990 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-139990)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

Unauthenticated SQLi in widely deployed open-source ITSM platform GLPI, explicitly tied to public-sector and enterprise asset/service management deployments.

*Deep dive: `TIER_2_CVE-2026-139990.md`*

___________________________________


# **[CVE-2026-92440 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-92440)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

General infrastructure API gateway flaw bypassing default auth/authz controls, directly impacting edge security for public and regulated digital services.

*Deep dive: `TIER_2_CVE-2026-92440.md`*

___________________________________


# **[CVE-2026-125083 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125083)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

TIER 2 authentication bypass in Kong Gateway's vault-auth plugin impacts API infrastructure foundational to Digital Identity, Finance, and Government service deployments.

*Deep dive: `TIER_2_CVE-2026-125083.md`*

___________________________________


# **[CVE-2026-93329 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-93329)**

**PIR: 3.k**

Source: WAVE Published: 2026-11-30

TIER 2 SSRF in Google Cloud's foundational AI agent hosting layer impacts the cloud infrastructure underpinning enterprise and public-sector AI deployments.

*Deep dive: `TIER_2_CVE-2026-93329.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine