# **Infrastructure Daily Brief: 2026-12-22**

**Infrastructure Daily Report TLP:GREEN Alert Id: 0be55abc 2026-12-23 16:12:32**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-125632 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157933 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140457 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-143888 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151215 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157032 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157213 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157298 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157917 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157031 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157034 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140455 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157268 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-157311 (Tier 2)                                                         | 3.k      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.c      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.e      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID ...       | 1.c      |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover                        | 1.c      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.a      |
| Threats    | Storm-2372 conducts device code phishing campaign                                | 1.c      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.a      |
| Threats    | CVE-2026-156569                                                                  | 1.b      |
| Threats    | CVE-2026-156537                                                                  | 1.b      |
| Threats    | CVE-2026-135115                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

This analysis details a sophisticated campaign combining AI-generated lures with automated device code authentication flows. Attackers bypass traditional MFA by prompting users to approve legitimate-looking device codes, granting persistent access. Defenders should monitor Entra ID audit logs for unusual device registrations, enforce number matching for consent prompts, and implement AI-driven email filtering to catch dynamically generated phishing content.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Researchers expose EvilTokens, a criminal toolkit automating device code phishing and token theft. The report breaks down the attack chain from initial lure delivery to OAuth token extraction and lateral movement. IT infrastructure teams can mitigate this threat by restricting app consent policies, monitoring for suspicious OAuth grant events, and deploying identity protection rules to auto-remediate compromised sessions.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.e**

Source: ketch Published: 2026-12-22

This report dissects the rapidly evolving infrastructure behind modern phishing operations, revealing how threat actors leverage cloud services, bulletproof hosting, and automated domain generation to evade detection. IT defenders gain actionable insights into tracking infrastructure footprints, identifying shared hosting patterns, and implementing proactive DNS and proxy filtering strategies to disrupt campaigns before they reach endpoints.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID ...](https://www.huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Huntress details a campaign where device code phishing directly results in rogue Entra ID device registrations. Attackers exploit legitimate authentication to register malicious endpoints, bypassing traditional device compliance checks. Defenders must correlate Defender alerts with Entra audit logs, enforce device registration restrictions, and implement automated playbooks to quarantine suspicious devices and revoke associated tokens immediately.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Proofpoint examines the rapid proliferation of device code phishing, driven by publicly available toolkits and phishing-as-a-service models. The article outlines how attackers scale identity takeover by exploiting legitimate authentication flows. Defenders are urged to implement strict conditional access controls, educate users on verifying device code prompts, and integrate threat intelligence feeds to block emerging PhaaS infrastructure.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.a**

Source: ketch Published: 2026-12-22

Threat actors exploit widespread Microsoft 365 service disruptions to launch a high-volume phishing wave targeting healthcare, finance, and government sectors. The campaign uses urgent outage notifications to drive credential harvesting. Infrastructure defenders are advised to monitor for spoofed sender domains, analyze URL shortening services, and deploy conditional access policies to mitigate rapid credential compromise during service incidents.

___________________________________


# **[Storm-2372 conducts device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign/)**

**PIR: 1.c**

Source: ketch Published: 2026-12-22

Microsoft tracks Storm-2372, a threat actor leveraging device code phishing to compromise enterprise accounts. The campaign mimics popular messaging platforms to trick users into entering authentication codes. Infrastructure defenders should analyze email headers for spoofed messaging domains, monitor for anomalous login geographies, and enforce multi-factor authentication policies that require number matching to prevent silent approvals.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.a**

Source: ketch Published: 2026-12-22

Researchers map a widespread campaign utilizing the open-source Gophish framework across multiple continents. The analysis highlights common deployment misconfigurations, certificate patterns, and network indicators that security teams can leverage for threat hunting. Defenders learn how to detect Gophish instances via passive DNS, monitor for default administrative endpoints, and block associated infrastructure at the network perimeter.

___________________________________


# **[CVE-2026-156569](https://nvd.nist.gov/vuln/detail/CVE-2026-156569)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-21

Webmin through 2.680 contains an authentication bypass vulnerability in miniserv's full PAM conversation login that allows unauthenticated attackers to forge successful logins via whitespace field injection. Attackers can insert spaces and extra fields into the Host header or username so a failed PAM login is parsed as success, gaining root sessions and executing OS commands.

___________________________________


# **[CVE-2026-156537](https://nvd.nist.gov/vuln/detail/CVE-2026-156537)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-21

Guard Core before 3.13.0 contains an authentication bypass vulnerability in the require_auth and api_key_auth decorators because validate_auth_header accepts any Bearer or Basic prefixed value without validating credentials. Unauthenticated remote attackers can send arbitrary Bearer, Basic, or API-key header values to access protected endpoints in FastAPI Guard and other adapter applications.

___________________________________


# **[CVE-2026-135115](https://nvd.nist.gov/vuln/detail/CVE-2026-135115)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-22

An **authentication bypass** issue has been found in the gensec_ncalrpc_update_internal function in auth/gensec/ncalrpc.c of the local RPC authentication in the **Samba** package. Samba grants NT AUTHORITY\SYSTEM when the caller’s Unix socket path is /root/ncalrpc_as_system. It records that path for a peer whose user id is the server’s own, and it leaves every other peer’s bind path unchanged. A low-privileged local attacker or user who can create a private mount namespace binds a socket at that

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-125632 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125632)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Directly compromises NT hashes, machine account passwords, and SMB session keys in Samba's directory and authentication services, posing a critical risk to Digital Identity and enterprise infrastructure.

*Deep dive: `TIER_2_CVE-2026-125632.md`*

___________________________________


# **[CVE-2026-157933 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157933)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Critical account takeover in Hanko IdAM platform via OAuth/OIDC email verification bypass, directly impacting digital identity and SSO federation integrity.

*Deep dive: `TIER_2_CVE-2026-157933.md`*

___________________________________


# **[CVE-2026-140457 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140457)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Critical missing authentication in enterprise storage replication software underpins backup integrity for government, healthcare, and financial data centers.

*Deep dive: `TIER_2_CVE-2026-140457.md`*

___________________________________


# **[CVE-2026-143888 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-143888)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Affects enterprise remote access gateways, directly impacting Digital Identity and General Infrastructure by exposing credentials and configurations in regulated environments.

*Deep dive: `TIER_2_CVE-2026-143888.md`*

___________________________________


# **[CVE-2026-151215 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151215)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Finance sector relevance: SQLi in Sylius e-commerce framework impacts payment processing, transaction data integrity, and customer financial records.

*Deep dive: `TIER_2_CVE-2026-151215.md`*

___________________________________


# **[CVE-2026-157032 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157032)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Critical authentication bypass in internet-facing e-signature platform enables trivial account takeover and session token theft, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-157032.md`*

___________________________________


# **[CVE-2026-157213 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157213)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Authentication bypass in a widely used JWT verification library directly impacts Digital Identity infrastructure, OAuth/OIDC implementations, and session management gateways.

*Deep dive: `TIER_2_CVE-2026-157213.md`*

___________________________________


# **[CVE-2026-157298 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157298)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Weak PRNG in password recovery tokens enables account takeover on internet-facing email servers, directly threatening Digital Identity assurance and MFA delivery in public infrastructure.

*Deep dive: `TIER_2_CVE-2026-157298.md`*

___________________________________


# **[CVE-2026-157917 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157917)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Strong healthcare relevance due to widespread deployment in hospital PACS and telemedicine platforms for streaming DICOM medical images.

*Deep dive: `TIER_2_CVE-2026-157917.md`*

___________________________________


# **[CVE-2026-157031 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157031)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

General infrastructure backend admin tool for Redis, widely deployed in finance, healthcare, and government systems for session caching and data management.

*Deep dive: `TIER_2_CVE-2026-157031.md`*

___________________________________


# **[CVE-2026-157034 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157034)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Core enterprise email infrastructure with internet-facing RCE risk, explicitly foundational to government, finance, and healthcare communications.

*Deep dive: `TIER_2_CVE-2026-157034.md`*

___________________________________


# **[CVE-2026-140455 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140455)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

General infrastructure: unauthenticated RCE in enterprise storage replication software underpins data resilience for regulated and public-sector environments.

*Deep dive: `TIER_2_CVE-2026-140455.md`*

___________________________________


# **[CVE-2026-157268 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157268)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

General infrastructure: SSO authentication flaw in network configuration management tool enables admin takeover, impacting regulated environments relying on centralized device management.

*Deep dive: `TIER_2_CVE-2026-157268.md`*

___________________________________


# **[CVE-2026-157311 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-157311)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-22

Tier 2 hypervisor escape in Proxmox VE; general infrastructure explicitly tied to hosting critical government, healthcare, and finance services, making host compromise a systemic DPI risk.

*Deep dive: `TIER_2_CVE-2026-157311.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine