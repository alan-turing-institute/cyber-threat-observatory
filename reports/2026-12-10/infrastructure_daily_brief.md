# **Infrastructure Daily Brief: 2026-12-10**

**Infrastructure Daily Report TLP:GREEN Alert Id: fa11c3ce 2026-12-17 11:55:04**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-141110 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141111 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141112 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141113 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141117 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-96785 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-105519 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-121719 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-133567 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141115 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141120 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-149201 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-149203 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-149771 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-149957 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-39913 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-80468 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-86004 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-86007 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-86048 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-92264 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-94182 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-127269 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-139933 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141116 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-141118 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-142384 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-149210 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-92696 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-141404 (Tier 2)                                                         | 3.k      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.b      |
| Threats    | Device-code phishing campaign plants rogue devices in 305 Entra tenants          | 1.g      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.d      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.g      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.a      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.b      |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.f      |
| Threats    | Storm-2372 conducts device code phishing campaign                                | 1.e      |
| Threats    | CVE-2026-62261                                                                   | 1.b      |
| Threats    | CVE-2026-77279                                                                   | 1.b      |
| Threats    | CVE-2026-145783                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.b**

Source: ketch Published: 2026-12-10

EvilTokens represents a sophisticated evolution in device code phishing, bypassing traditional MFA by hijacking OAuth consent flows. This analysis reveals the technical mechanics behind the attack, including how attackers manipulate device authorization endpoints to steal valid access tokens. Infrastructure teams can implement conditional access policies and monitor for anomalous device registration patterns to mitigate this identity threat.

___________________________________


# **[Device-code phishing campaign plants rogue devices in 305 Entra tenants](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants)**

**PIR: 1.g**

Source: ketch Published: 2026-12-10

A widespread campaign successfully registered hundreds of rogue devices across Entra ID tenants by exploiting device code authorization flows. The report details the attack chain, from initial phishing delivery to persistent access via compromised device identities. IT administrators should audit registered devices, enforce strict device compliance policies, and disable unnecessary OAuth consent permissions to prevent tenant takeover.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.d**

Source: ketch Published: 2026-12-10

This report dissects the underground infrastructure supporting modern phishing operations, detailing how threat actors rent domains, proxy services, and hosting environments to evade detection. IT defenders will find actionable indicators of compromise and architectural patterns to block at the network perimeter. Understanding these supply-chain dynamics is critical for hardening email gateways and DNS filtering policies against evolving evasion techniques.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations)**

**PIR: 1.g**

Source: ketch Published: 2026-12-10

This analysis tracks a coordinated M365 phishing operation that abused device code flows to inject unauthorized devices into corporate directories. By mapping the campaign’s infrastructure and TTPs, the report provides detection rules for SIEM and EDR platforms. Defenders are advised to implement just-in-time device onboarding, monitor for bulk registration anomalies, and restrict legacy authentication protocols.

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.a**

Source: ketch Published: 2026-12-10

This multi-stage campaign leverages deceptive HR-themed lures to deliver advanced Adversary-in-the-Middle proxies. Attackers capture live session cookies and MFA tokens in real-time, rendering passwordless and standard MFA controls ineffective. Defenders should prioritize deploying phishing-resistant MFA methods, implementing token binding, and monitoring for suspicious proxy traffic patterns to protect enterprise identity perimeters.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.b**

Source: ketch Published: 2026-12-10

Threat actors are increasingly leveraging generative AI to automate device code phishing at scale, dynamically generating convincing landing pages and adapting to user behavior. This breakdown examines how AI accelerates the attack lifecycle and evades traditional content filters. Infrastructure defenders must enhance behavioral analytics, restrict OAuth app consent flows, and deploy AI-driven detection models to counter these adaptive campaigns.

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.f**

Source: ketch Published: 2026-12-10

Intelligence partners reveal a novel zero-click phishing technique that requires no user interaction, exploiting vulnerabilities in email rendering engines to deliver payloads. The campaign targets Western enterprises with highly tailored infrastructure. Defenders must prioritize patch management, deploy sandboxed email rendering, and implement network segmentation to contain potential zero-day exploitation attempts.

___________________________________


# **[Storm-2372 conducts device code phishing campaign](https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign)**

**PIR: 1.e**

Source: ketch Published: 2026-12-10

Attributed to the state-sponsored group Storm-2372, this campaign weaponizes device code phishing to target high-value government and defense contractors. The report outlines the group’s infrastructure reuse, custom phishing kits, and post-compromise lateral movement tactics. Infrastructure teams should monitor for known threat actor domains, enforce strict conditional access rules, and segment critical identity workloads.

___________________________________


# **[CVE-2026-62261](https://nvd.nist.gov/vuln/detail/CVE-2026-62261)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-11

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, server-side Groovy script compilation permits compile-time transformations such as @groovy.transform.ASTTest and @Grab to execute arbitrary code before the runtime-only org.kohsuke.groovy.sandbox controls apply. CompilerConfiguration lacks a SecureASTCustomizer and does not reject these transformations. An authenticated user with script validation or creation rights in any realm, including a delegated realm admini

___________________________________


# **[CVE-2026-77279](https://nvd.nist.gov/vuln/detail/CVE-2026-77279)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-11

OpenDJ is an LDAPv3 compliant directory service. Prior to 5.1.2, the DSMLv2 SOAP gateway, opendj-dsml-servlet, dereferences attacker-supplied xsd:anyURI values server-side without a scheme allowlist, egress filtering or a size cap, and is reachable without authentication by default. A remote unauthenticated attacker can submit a DSML add or modify request containing a URI that causes server-side requests to internal services and cloud metadata endpoints. The same dereferencing operation permits 

___________________________________


# **[CVE-2026-145783](https://nvd.nist.gov/vuln/detail/CVE-2026-145783)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-10

In server mode, when kerberos is listed in AUTHENTICATION_SOURCES, pgAdmin 4 logs a user in with a Kerberos ticket that the client presents in an Authorization header of the Negotiate scheme. The code that checks the header started from a successful result and replaced it only when the scheme was Negotiate. A login request with no password and an Authorization header of any other scheme, such as Basic or Bearer, was therefore treated as a successful Kerberos authentication, although no ticket wa

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-141110 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141110)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical authentication bypass in Citrix NetScaler SVM compromises identity-aware proxies and exposes LDAP/RADIUS credentials, directly impacting Digital Identity and Government sectors.

*Deep dive: `TIER_2_CVE-2026-141110.md`*

___________________________________


# **[CVE-2026-141111 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141111)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical unauthenticated RCE in Citrix NetScaler Gateway/AAA, a foundational public-facing identity and remote access platform widely deployed across government, finance, and healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-141111.md`*

___________________________________


# **[CVE-2026-141112 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141112)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Foundational edge infrastructure (Citrix NetScaler) directly supporting authentication, session management, and access control across Government, Finance, Healthcare, and Digital Identity sectors.

*Deep dive: `TIER_2_CVE-2026-141112.md`*

___________________________________


# **[CVE-2026-141113 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141113)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical edge proxy vulnerability impacting Digital Identity, Government, Finance, and Healthcare deployments reliant on Citrix NetScaler for federated access and SSL-VPN.

*Deep dive: `TIER_2_CVE-2026-141113.md`*

___________________________________


# **[CVE-2026-141117 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141117)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Core public-facing gateway and load balancer infrastructure (Citrix NetScaler) critical for secure remote access and identity-aware proxying across government, finance, and healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-141117.md`*

___________________________________


# **[CVE-2026-96785 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-96785)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical authentication bypass in Dromara MaxKey SSO/IAM platform enables unauthenticated account takeover, directly impacting Digital Identity infrastructure and downstream enterprise/government services.

*Deep dive: `TIER_2_CVE-2026-96785.md`*

___________________________________


# **[CVE-2026-105519 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-105519)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

General Infrastructure / Government: Foundational IIS web server actively exploited in-the-wild and on CISA KEV, impacting public-facing government and enterprise services.

*Deep dive: `TIER_2_CVE-2026-105519.md`*

___________________________________


# **[CVE-2026-121719 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-121719)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Authentication bypass in Shibboleth WordPress plugin impacts SSO and identity provisioning for government and higher-education portals.

*Deep dive: `TIER_2_CVE-2026-121719.md`*

___________________________________


# **[CVE-2026-133567 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-133567)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

CISA-developed network monitoring platform for government and critical infrastructure (Energy, Water, IT) with an auth bypass enabling unauthenticated access to internal SOC/ICS dashboards.

*Deep dive: `TIER_2_CVE-2026-133567.md`*

___________________________________


# **[CVE-2026-141115 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141115)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

TIER 2 remote DoS in Citrix NetScaler ADC/Gateway SSL/TLS stack; foundational edge infrastructure explicitly tied to Finance payment gateways and Government citizen portals.

*Deep dive: `TIER_2_CVE-2026-141115.md`*

___________________________________


# **[CVE-2026-141120 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141120)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical internet-facing load balancer/SSL-VPN gateway flaw impacting Government and Finance sector availability and remote access infrastructure.

*Deep dive: `TIER_2_CVE-2026-141120.md`*

___________________________________


# **[CVE-2026-149201 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-149201)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

TIER 2 authorization flaw in nopCommerce e-commerce platform enables staff-to-admin privilege escalation and MFA bypass, directly impacting Finance sector payment processing and customer account security.

*Deep dive: `TIER_2_CVE-2026-149201.md`*

___________________________________


# **[CVE-2026-149203 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-149203)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

TIER 2 privilege escalation in Vendure headless commerce framework directly impacts the Finance sector by compromising payment processing, transaction data, and e-commerce infrastructure.

*Deep dive: `TIER_2_CVE-2026-149203.md`*

___________________________________


# **[CVE-2026-149771 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-149771)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Tier 2 unauthenticated RCE in OpenNMS network management platform, a foundational infrastructure tool widely deployed across government, healthcare, and finance sectors for operational visibility.

*Deep dive: `TIER_2_CVE-2026-149771.md`*

___________________________________


# **[CVE-2026-149957 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-149957)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Directly impacts self-hosted IdAM/SSO infrastructure (VoidAuth) via unauthenticated LDAP DoS, disrupting authentication and session management for digital identity services.

*Deep dive: `TIER_2_CVE-2026-149957.md`*

___________________________________


# **[CVE-2026-39913 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-39913)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Unauthenticated PHI disclosure in a Radiology Information System (RIS/PACS) directly impacts healthcare data privacy and compliance.

*Deep dive: `TIER_2_CVE-2026-39913.md`*

___________________________________


# **[CVE-2026-80468 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-80468)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Impacts Turkish public universities and research institutions (Government sector) via unauthenticated SQLi on a publicly funded research management platform.

*Deep dive: `TIER_2_CVE-2026-80468.md`*

___________________________________


# **[CVE-2026-86004 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-86004)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Government sector: unauthenticated CRUD and stored XSS in a public-facing legal documentation system deployed by Indonesian government institutions.

*Deep dive: `TIER_2_CVE-2026-86004.md`*

___________________________________


# **[CVE-2026-86007 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-86007)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Unauthenticated path traversal in a public-facing Indonesian government legal documentation portal (ILDIS), enabling credential harvesting and data exfiltration.

*Deep dive: `TIER_2_CVE-2026-86007.md`*

___________________________________


# **[CVE-2026-86048 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-86048)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Finance sector: Critical vulnerability in a decentralized perpetual futures exchange allowing unauthenticated manipulation of index prices to extract USDC from settlement vaults.

*Deep dive: `TIER_2_CVE-2026-86048.md`*

___________________________________


# **[CVE-2026-92264 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-92264)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Widely deployed by French municipalities and government bodies, this unauthenticated path traversal in the Lutece portal framework risks credential theft and full system compromise.

*Deep dive: `TIER_2_CVE-2026-92264.md`*

___________________________________


# **[CVE-2026-94182 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-94182)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Government & General Infrastructure: TIER 2 unauthenticated credential oracle in enterprise print management software enables AD/LDAP harvesting across public-sector networks.

*Deep dive: `TIER_2_CVE-2026-94182.md`*

___________________________________


# **[CVE-2026-127269 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-127269)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Widely deployed enterprise UI framework affecting web portals across Digital Identity, Healthcare, Finance, and Government sectors, enabling client-side XSS in form validation flows.

*Deep dive: `TIER_2_CVE-2026-127269.md`*

___________________________________


# **[CVE-2026-139933 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-139933)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical Teams SDK flaw enables unauthenticated bot impersonation, impacting enterprise collaboration workflows widely deployed across government, finance, and healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-139933.md`*

___________________________________


# **[CVE-2026-141116 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141116)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Foundational enterprise load balancer/gateway used across finance, government, and healthcare sectors; memory corruption in GSLB risks DoS/RCE on public-facing infrastructure.

*Deep dive: `TIER_2_CVE-2026-141116.md`*

___________________________________


# **[CVE-2026-141118 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141118)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Impacts foundational internet-edge infrastructure (Citrix NetScaler) widely deployed across government, finance, and healthcare for secure access and load balancing.

*Deep dive: `TIER_2_CVE-2026-141118.md`*

___________________________________


# **[CVE-2026-142384 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-142384)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Unauthenticated RCE in Fortinet email gateways and network appliances impacts general digital infrastructure resilience across widely deployed enterprise and government networks.

*Deep dive: `TIER_2_CVE-2026-142384.md`*

___________________________________


# **[CVE-2026-149210 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-149210)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Tier 2 missing authorization in Corteza low-code platform enables cross-tenant data breach/deletion, impacting public and private sector enterprise deployments.

*Deep dive: `TIER_2_CVE-2026-149210.md`*

___________________________________


# **[CVE-2026-92696 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-92696)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Critical load balancer management flaw enables unauthenticated TLS key and config exfiltration, impacting public-sector and regulated enterprise infrastructure relying on HAProxy for secure service delivery.

*Deep dive: `TIER_2_CVE-2026-92696.md`*

___________________________________


# **[CVE-2026-141404 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-141404)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-10

Tier 2 unauthenticated DoS in Apache HTTP Server mod_http2, a foundational web platform critical to public-facing government, finance, and healthcare digital services.

*Deep dive: `TIER_2_CVE-2026-141404.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine