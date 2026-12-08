# **Infrastructure Daily Brief: 2026-12-07**

**Infrastructure Daily Report TLP:GREEN Alert Id: 3d71399f 2026-12-08 12:17:55**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-103639 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146633 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146634 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146635 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146636 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-77476 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-96781 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-96783 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-96784 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-104088 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-143522 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-145693 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146579 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146604 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-62375 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-62970 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-88990 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-97388 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-142119 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-146598 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-84991 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-88991 (Tier 2)                                                          | 3.k      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.f.1    |
| Threats    | Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK                      | 1.g.3    |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Se | 1.d.2    |
| Threats    | Device Code Phishing is an Evolution in Identity Takeover                        | 1.h.1    |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.e.1    |
| Threats    | The Infrastructure Behind Phishing | Zerot Security Research                     | 1.f.2    |
| Threats    | Microsoft 365 Device Code Phishing Campaign Bypasses Password Theft ...          | 1.d.2    |
| Threats    | Device Code Phishing Hits 340+ Microsoft 365 Orgs Across Five Countries ...      | 1.j.3    |
| Threats    | CVE-2026-145755                                                                  | 1.b      |
| Threats    | CVE-2026-145886                                                                  | 1.b      |
| Threats    | CVE-2026-62373                                                                   | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime/)**

**PIR: 1.f.1**

Source: ketch Published: 2026-12-07

Microsoft researchers dissect the underground infrastructure powering global phishing campaigns, revealing how threat actors leverage cloud services, domain generation algorithms, and bulletproof hosting to evade takedowns. Defenders can use these insights to enhance DNS filtering, monitor suspicious registration patterns, and implement proactive infrastructure blocking strategies.

___________________________________


# **[Tracking BigBear 2.0 Evilginx2 Phishing Campaign | CloudSEK](https://www.cloudsek.com/blog/tracking-bigbear-2-0-evilginx2-phishing-campaign)**

**PIR: 1.g.3**

Source: ketch Published: 2026-12-07

CloudSEK tracks the BigBear 2.0 campaign utilizing Evilginx2 to bypass multi-factor authentication via reverse proxy techniques. The analysis details session cookie theft, infrastructure pivoting, and detection signatures. Infrastructure teams should prioritize proxy-aware WAF rules, monitor for anomalous TLS handshakes, and enforce certificate pinning where feasible.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing | Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing/)**

**PIR: 1.d.2**

Source: ketch Published: 2026-12-07

Microsoft Security researchers expose EvilTokens, a sophisticated toolkit exploiting Microsoft’s Device Authorization Grant flow. Attackers trick users into entering codes that grant full account access without passwords. Defenders must restrict OAuth consent policies, monitor for unusual device code approvals, and implement conditional access rules to block risky authentication flows.

___________________________________


# **[Device Code Phishing is an Evolution in Identity Takeover](https://www.proofpoint.com/us/blog/threat-insight/device-code-phishing-evolution-identity-takeover)**

**PIR: 1.h.1**

Source: ketch Published: 2026-12-07

Proofpoint highlights the rapid proliferation of device code phishing driven by publicly available toolkits and phishing-as-a-service models. The campaign bypasses traditional credential harvesting by leveraging OAuth flows for persistent access. IT defenders should audit third-party app permissions, deploy user training focused on code-entry prompts, and enforce strict conditional access policies.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/)**

**PIR: 1.e.1**

Source: ketch Published: 2026-12-07

Microsoft details a campaign combining AI-generated lures with automated device code phishing to scale account compromises. Threat actors use machine learning to craft highly personalized emails and dynamically generate authentication codes. Defenders must enhance email filtering with AI-detection models, monitor for rapid sequential code approvals, and restrict device code flows to trusted networks.

___________________________________


# **[The Infrastructure Behind Phishing | Zerot Security Research](https://research.zerot-security.com/the-infrastructure-behind-phishing/)**

**PIR: 1.f.2**

Source: ketch Published: 2026-12-07

Zerot Security Research maps the technical architecture supporting modern phishing operations, including fast-flux DNS, compromised legitimate sites, and cloud-based hosting. The report provides actionable IOCs and architectural patterns for SOC teams to integrate into threat intelligence feeds, enhancing early detection and automated takedown workflows.

___________________________________


# **[Microsoft 365 Device Code Phishing Campaign Bypasses Password Theft ...](https://cybersecuritynews.com/microsoft-365-device-code-phishing-campaign/)**

**PIR: 1.d.2**

Source: ketch Published: 2026-12-07

ReversingLabs documents an active campaign exploiting Microsoft 365’s Device Authorization Grant to bypass password theft entirely. Using realistic business lures and polished kits, attackers achieve near-invisible account takeovers. Infrastructure teams should disable unnecessary OAuth grants, implement continuous access evaluation, and deploy behavioral analytics to detect anomalous authentication patterns.

___________________________________


# **[Device Code Phishing Hits 340+ Microsoft 365 Orgs Across Five Countries ...](https://thehackernews.com/2026/03/device-code-phishing-hits-340-microsoft.html)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-07

The Hacker News reports widespread device code phishing targeting over 340 Microsoft 365 organizations across five countries. By abusing OAuth flows, attackers hijack persistent tokens for long-term access. Defenders must prioritize token lifecycle management, enforce short-lived access tokens, and integrate identity threat detection platforms to flag suspicious OAuth consent events.

___________________________________


# **[CVE-2026-145755](https://nvd.nist.gov/vuln/detail/CVE-2026-145755)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-06

The OpenSAML C++ library before 3.3.2, as used by the Shibboleth Service Provider (e.g., before 3.6.1 on Windows), combines message processing and security features in a way that lets an unauthenticated remote attacker submit forged SAML assertions to the SAML 2 Enhanced Client/Proxy (ECP) endpoint, which is enabled by default. The forged messages can appear to come from any trusted Identity Provider and contain any attacker-chosen data, letting the attacker create a session and bypass access co

___________________________________


# **[CVE-2026-145886](https://nvd.nist.gov/vuln/detail/CVE-2026-145886)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-07

A vulnerability has been found in chrisvel tududi up to 1.5.0. The impacted element is the function provisionUser of the file backend/modules/oidc/provisioningService.js of the component OIDC SSO Provisioning. Such manipulation leads to improper authentication. The attack may be performed from remote. Upgrading to version 1.6.0-rc.1 is sufficient to resolve this issue. The name of the patch is c435317bbe2d70890f0f5c45d4a889edfadba459. The affected component should be upgraded.

___________________________________


# **[CVE-2026-62373](https://nvd.nist.gov/vuln/detail/CVE-2026-62373)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-07

OpenDJ is an LDAPv3 compliant directory service. Prior to 5.1.2, the JMX connection handler unmarshals invoke() MBean operation arguments without the connector-wide jmx.remote.rmi.server.serial.filter.pattern or JVM-wide jdk.serialFilter after authentication. A directory user with the JMX_READ privilege can supply arbitrary object graphs when the handler is enabled, which may cause resource exhaustion or remote code execution if a suitable gadget is present on the server classpath. The handler i

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-103639 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-103639)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Critical authentication bypass in ZTNA captive portals enables unauthenticated admin takeover, directly impacting Digital Identity and Government/Finance network access controls.

*Deep dive: `TIER_2_CVE-2026-103639.md`*

___________________________________


# **[CVE-2026-146633 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146633)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Directly impacts Digital Identity infrastructure by bypassing OIDC audience validation in a core IdAM SDK, enabling session hijacking and account takeover.

*Deep dive: `TIER_2_CVE-2026-146633.md`*

___________________________________


# **[CVE-2026-146634 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146634)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Directly compromises core IdAM authentication flows and session integrity in the Digital Identity sector via OAuth token theft.

*Deep dive: `TIER_2_CVE-2026-146634.md`*

___________________________________


# **[CVE-2026-146635 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146635)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

TIER 2 open redirect in SuperTokens Python SDK enables full account takeover via Apple OAuth callback token leakage, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-146635.md`*

___________________________________


# **[CVE-2026-146636 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146636)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Directly compromises OAuth authentication flows and session integrity in IdAM systems, posing account takeover risks for Digital Identity platforms.

*Deep dive: `TIER_2_CVE-2026-146636.md`*

___________________________________


# **[CVE-2026-77476 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-77476)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Hits the Digital Identity sector by breaking core IAM/SSO authorization boundaries in MaxKey, enabling cross-application ticket reuse and lateral movement within enterprise identity ecosystems.

*Deep dive: `TIER_2_CVE-2026-77476.md`*

___________________________________


# **[CVE-2026-96781 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-96781)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Directly compromises core IAM/SSO infrastructure (OAuth/OIDC/SAML), enabling full identity provider takeover and lateral movement across integrated digital services.

*Deep dive: `TIER_2_CVE-2026-96781.md`*

___________________________________


# **[CVE-2026-96783 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-96783)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Critical IAM/SSO vulnerability allowing unauthenticated JWT forgery and full admin takeover, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-96783.md`*

___________________________________


# **[CVE-2026-96784 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-96784)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Critical unauthenticated passkey registration bypass in MaxKey SSO/IAM platform enables full account takeover, directly impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-96784.md`*

___________________________________


# **[CVE-2026-104088 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-104088)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Critical authorization bypass in OpenBao enables unauthenticated token issuance with elevated policies, directly impacting Digital Identity and secrets management infrastructure.

*Deep dive: `TIER_2_CVE-2026-104088.md`*

___________________________________


# **[CVE-2026-143522 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-143522)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

TIER 2 Linux kernel remote DoS flaw underpins all public-facing digital infrastructure, requiring immediate patching for government, finance, and healthcare cloud/gateway deployments.

*Deep dive: `TIER_2_CVE-2026-143522.md`*

___________________________________


# **[CVE-2026-145693 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-145693)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Actively exploited XSS in Microsoft Exchange OWA threatens foundational enterprise email and national communication backbones, requiring immediate emergency mitigation.

*Deep dive: `TIER_2_CVE-2026-145693.md`*

___________________________________


# **[CVE-2026-146579 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146579)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Directly impacts Digital Identity infrastructure by enabling OAuth token theft and account takeover in public-facing authentication endpoints.

*Deep dive: `TIER_2_CVE-2026-146579.md`*

___________________________________


# **[CVE-2026-146604 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146604)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Unauthenticated SQLi in a public-facing e-commerce platform enables admin credential theft and payment/transaction data exposure, directly impacting the Finance sector.

*Deep dive: `TIER_2_CVE-2026-146604.md`*

___________________________________


# **[CVE-2026-62375 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-62375)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

TIER 2 DoS in OpenDJ LDAP directory service directly threatens Digital Identity infrastructure by disrupting authentication and authorization backends.

*Deep dive: `TIER_2_CVE-2026-62375.md`*

___________________________________


# **[CVE-2026-62970 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-62970)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Authentication bypass in Nextcloud MCP Server risks AI agent privilege escalation and data leakage in government, healthcare, and finance deployments relying on self-hosted collaboration stacks.

*Deep dive: `TIER_2_CVE-2026-62970.md`*

___________________________________


# **[CVE-2026-88990 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-88990)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

RCE in Silverstripe CMS workflow module widely deployed across government and public-sector digital services.

*Deep dive: `TIER_2_CVE-2026-88990.md`*

___________________________________


# **[CVE-2026-97388 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-97388)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Finance sector: Critical SSRF in e-commerce PayPal plugin enables unauthenticated OAuth token theft and fraudulent refunds, directly impacting payment processing rails and merchant accounts.

*Deep dive: `TIER_2_CVE-2026-97388.md`*

___________________________________


# **[CVE-2026-142119 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-142119)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Unauthenticated RCE in a widely deployed enterprise collaboration suite frequently adopted by public-sector and regulated organizations for document management and remote access.

*Deep dive: `TIER_2_CVE-2026-142119.md`*

___________________________________


# **[CVE-2026-146598 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-146598)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Bastion/PAM gateway DoS disrupts secure remote access to regulated sector systems (government, finance, healthcare).

*Deep dive: `TIER_2_CVE-2026-146598.md`*

___________________________________


# **[CVE-2026-84991 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-84991)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

Disrupts Digital Identity and Finance workflows by enabling unauthenticated DoS against OTP delivery and transaction alert webhooks.

*Deep dive: `TIER_2_CVE-2026-84991.md`*

___________________________________


# **[CVE-2026-88991 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-88991)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-07

SSTI/RCE in Silverstripe CMS UserForms module, widely deployed across government and municipal web infrastructure.

*Deep dive: `TIER_2_CVE-2026-88991.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine