# **Infrastructure Daily Brief: 2026-12-23**

**Infrastructure Daily Report TLP:GREEN Alert Id: 339a3c1c 2026-12-25 01:36:08**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-12096 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-12140 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-125351 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-13254 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-13255 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-13261 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-13296 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-158879 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-16698 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-16820 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-16995 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-17205 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-19495 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-130564 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-158188 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-158821 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-158933 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-158941 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159131 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159132 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159141 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159152 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159155 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159157 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-159177 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-81752 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-157171 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-158822 (Tier 2)                                                         | 3.k      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.f      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.d      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.b      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.e      |
| Threats    | Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog | 1.h      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.a      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US        | 1.g      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.c      |
| Threats    | CVE-2026-159120                                                                  | 1.b      |
| Threats    | CVE-2026-157933                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations | Huntress](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.f**

Source: ketch Published: 2026-12-23

Huntress documents a campaign exploiting device code flows to register hundreds of rogue Entra ID applications, granting attackers persistent access. The analysis highlights misconfigured consent policies and weak conditional access rules. Infrastructure administrators should enforce admin consent workflows, monitor for unauthorized app registrations, and implement just-in-time access for privileged identity management.

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.d**

Source: ketch Published: 2026-12-23

Attackers execute a multi-stage campaign using fake compliance portals to capture live authentication tokens via Adversary-in-the-Middle techniques. This bypasses MFA and password resets. IT teams must enforce token-bound policies, monitor for impossible travel and concurrent sessions, and consider certificate-based authentication to neutralize token theft.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.b**

Source: ketch Published: 2026-12-23

This campaign leverages generative AI to craft highly personalized prompts that trick users into entering device codes on malicious portals. The technique bypasses traditional URL filtering and credential harvesting defenses. Infrastructure teams should enforce conditional access policies, monitor for unusual device code validation patterns, and deploy user training focused on AI-generated social engineering.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.e**

Source: ketch Published: 2026-12-23

Microsoft details the EvilTokens toolkit, which automates device code phishing and session hijacking by intercepting OAuth flows. The report provides deep technical insights into how the framework evades detection and maintains persistence. Defenders should audit OAuth consent grants, restrict device code usage to approved applications, and deploy behavioral analytics to flag token replay attacks.

___________________________________


# **[Microsoft 365 device code phishing campaign bypasses password stealing | RL Blog](https://www.reversinglabs.com/blog/device-code-phishing-campaign)**

**PIR: 1.h**

Source: ketch Published: 2026-12-23

ReversingLabs examines a campaign that circumvents traditional password-stealing mechanisms by targeting device code authentication flows. The attack chain demonstrates how threat actors maintain session validity even after password changes. IT teams should implement token lifetime restrictions, monitor for suspicious OAuth token issuance, and deploy continuous authentication monitoring to detect compromised sessions.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.a**

Source: ketch Published: 2026-12-23

Microsoft researchers dissect the underground infrastructure supporting global phishing operations, revealing shared hosting networks, domain generation algorithms, and proxy chains used to evade takedowns. Defenders can leverage these IOCs to harden DNS filtering, implement stricter egress controls, and monitor for anomalous certificate registrations tied to known bad actors.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover | Proofpoint US](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.g**

Source: ketch Published: 2026-12-23

Proofpoint analyzes how device code phishing has evolved from simple credential harvesting to full identity takeover, leveraging modern cloud authentication protocols. The report outlines detection strategies for SIEM and EDR platforms. Defenders should prioritize monitoring for anomalous device code validation events, restrict legacy authentication, and enforce phishing-resistant multi-factor authentication.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-23

Censys traces a massive deployment of the open-source Gophish framework across multiple continents, highlighting how threat actors automate credential harvesting at scale. The analysis reveals common configuration errors and infrastructure footprints. Defenders should block known Gophish default endpoints, monitor for suspicious outbound connections to phishing-as-a-service IPs, and implement email authentication hardening.

___________________________________


# **[CVE-2026-159120](https://nvd.nist.gov/vuln/detail/CVE-2026-159120)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-23

A flaw in password reset handling in the Ops Manager login service can expose a valid password reset credential to an unauthenticated party. This affects user accounts that have no local password stored, which can happen after an instance moves from external authentication (LDAP, SAML or OIDC) to local authentication. An unauthenticated party could then set a new password on such an account and gain access with all of that user's privileges.

___________________________________


# **[CVE-2026-157933](https://nvd.nist.gov/vuln/detail/CVE-2026-157933)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-22

Hanko before 3.1.0 contains an improper authentication vulnerability in LinkAccount() that skips the email verification check for Flow API OAuth/OIDC logins. Unauthenticated attackers can sign in at a configured provider with an unverified victim email to link the identity and receive a login token for the victim's account.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-12096 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-12096)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Directly compromises enterprise IdP/SSO token validation, enabling authentication bypass and impersonation in centralized Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-12096.md`*

___________________________________


# **[CVE-2026-12140 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-12140)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

RCE in IBM Security Verify Access IAM gateways threatens national digital identity infrastructure, enabling credential theft and session hijacking across government, finance, and healthcare SSO services.

*Deep dive: `TIER_2_CVE-2026-12140.md`*

___________________________________


# **[CVE-2026-125351 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125351)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical unauthenticated RCE in internet-facing IAM gateways directly impacts Digital Identity infrastructure handling SSO, OAuth/OIDC, and credential verification.

*Deep dive: `TIER_2_CVE-2026-125351.md`*

___________________________________


# **[CVE-2026-13254 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-13254)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Digital Identity sector: Cryptographic signature bypass in IBM IAM/SSO platforms compromises authentication trust anchors and session integrity.

*Deep dive: `TIER_2_CVE-2026-13254.md`*

___________________________________


# **[CVE-2026-13255 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-13255)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Digital Identity sector: cryptographic validation flaw in core IdP/SSO platforms impacting authentication trust anchors for public and enterprise services.

*Deep dive: `TIER_2_CVE-2026-13255.md`*

___________________________________


# **[CVE-2026-13261 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-13261)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical cryptographic validation flaw in IBM Security Verify Access/Identity gateways directly impacts national Digital Identity ecosystems and SSO/federation services.

*Deep dive: `TIER_2_CVE-2026-13261.md`*

___________________________________


# **[CVE-2026-13296 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-13296)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Tier 2 authentication bypass in IBM Security Verify Access Federation Runtime directly impacts Digital Identity sector and national federated identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-13296.md`*

___________________________________


# **[CVE-2026-158879 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158879)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical OAuth authentication bypass in InsForge IdP enables trivial account takeover via unverified email linking, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-158879.md`*

___________________________________


# **[CVE-2026-16698 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-16698)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

TIER 2 token validation bypass in IBM Security Verify Access/Identity Access appliances; critical Digital Identity sector impact on SSO gateways and national identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-16698.md`*

___________________________________


# **[CVE-2026-16820 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-16820)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical unauthenticated authentication bypass in IBM Security Verify Access/Verify Identity Access, core Digital Identity gateways handling SSO and federation.

*Deep dive: `TIER_2_CVE-2026-16820.md`*

___________________________________


# **[CVE-2026-16995 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-16995)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical RCE in IBM Security Verify Access IdAM appliances impacts Digital Identity sector via SSO and access gateway compromise.

*Deep dive: `TIER_2_CVE-2026-16995.md`*

___________________________________


# **[CVE-2026-17205 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-17205)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical authentication bypass in IBM Security Verify Access/Identity gateways directly compromises enterprise SSO and IdAM infrastructure, a foundational component for regulated and public digital services.

*Deep dive: `TIER_2_CVE-2026-17205.md`*

___________________________________


# **[CVE-2026-19495 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-19495)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical unauthenticated token forgery in IBM identity gateways directly compromises SSO and federation controls, matching strict Digital Identity sector criteria.

*Deep dive: `TIER_2_CVE-2026-19495.md`*

___________________________________


# **[CVE-2026-130564 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-130564)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Directly impacts the Digital Identity sector by exploiting OAuth/OIDC SSO account-linking flows to bypass email verification and enable remote account takeover in enterprise middleware.

*Deep dive: `TIER_2_CVE-2026-130564.md`*

___________________________________


# **[CVE-2026-158188 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158188)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

TIER 2 authentication bypass in Google’s MCP Toolbox OIDC middleware, directly impacting Digital Identity and internal database access controls via missing JWT issuer validation.

*Deep dive: `TIER_2_CVE-2026-158188.md`*

___________________________________


# **[CVE-2026-158821 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158821)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Unauthenticated SQLi in a self-hosted project management platform explicitly adopted by government bodies and regulated sectors for data sovereignty, risking credential harvesting and internal data exposure.

*Deep dive: `TIER_2_CVE-2026-158821.md`*

___________________________________


# **[CVE-2026-158933 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158933)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Critical API gateway flaw enabling admin takeover and session hijacking, directly threatening Digital Identity and General Infrastructure for regulated/public services.

*Deep dive: `TIER_2_CVE-2026-158933.md`*

___________________________________


# **[CVE-2026-158941 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158941)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Unauthenticated DoS/RCE in Janus WebRTC gateways threatens Healthcare (telehealth), Government (citizen portals), and Finance (secure support) real-time communication workflows.

*Deep dive: `TIER_2_CVE-2026-158941.md`*

___________________________________


# **[CVE-2026-159131 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159131)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Unauthenticated SSRF in the Reva cloud gateway, widely deployed across European public-sector and research infrastructure, enabling trivial internal network reconnaissance.

*Deep dive: `TIER_2_CVE-2026-159131.md`*

___________________________________


# **[CVE-2026-159132 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159132)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Digital Identity sector: bypasses multi-tenant session binding and RBAC authorization, enabling cross-tenant identity spoofing and admin privilege escalation.

*Deep dive: `TIER_2_CVE-2026-159132.md`*

___________________________________


# **[CVE-2026-159141 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159141)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Authentication bypass and SSO session hijacking in a widely deployed file-sharing platform, directly impacting digital identity and access management controls.

*Deep dive: `TIER_2_CVE-2026-159141.md`*

___________________________________


# **[CVE-2026-159152 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159152)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

TIER 2 missing authentication in facileManager exposes SSH keys for DNS/DHCP/firewall management, posing high risk to Government and General Infrastructure networks.

*Deep dive: `TIER_2_CVE-2026-159152.md`*

___________________________________


# **[CVE-2026-159155 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159155)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Authorization bypass in Netmaker zero-trust VPN gateway enables cross-network lateral movement, directly impacting Government and Finance remote access and network segmentation controls.

*Deep dive: `TIER_2_CVE-2026-159155.md`*

___________________________________


# **[CVE-2026-159157 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159157)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Password reset poisoning in SonicJS enables account takeover, directly impacting Digital Identity authentication and credential recovery flows.

*Deep dive: `TIER_2_CVE-2026-159157.md`*

___________________________________


# **[CVE-2026-159177 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-159177)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Directly bypasses OIDC/ForwardAuth edge gateways, compromising Digital Identity access controls for public-facing services.

*Deep dive: `TIER_2_CVE-2026-159177.md`*

___________________________________


# **[CVE-2026-81752 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-81752)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Affects ZITADEL IdAM platforms, causing instance-wide authentication disruption and username integrity loss across tenants, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-81752.md`*

___________________________________


# **[CVE-2026-157171 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157171)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

TIER 2 remote crypto bypass in NASA CryptoLib impacts government space infrastructure and ground-station communications, aligning with the Government sector.

*Deep dive: `TIER_2_CVE-2026-157171.md`*

___________________________________


# **[CVE-2026-158822 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-158822)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-23

Healthcare sector impact via path traversal exposing PHI and triggering HIPAA compliance obligations in self-hosted medical record deployments.

*Deep dive: `TIER_2_CVE-2026-158822.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine