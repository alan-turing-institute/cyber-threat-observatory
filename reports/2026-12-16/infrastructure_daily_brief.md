# **Infrastructure Daily Brief: 2026-12-16**

**Infrastructure Daily Report TLP:GREEN Alert Id: 04c50336 2026-12-17 16:05:21**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-125644 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125645 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125648 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-131525 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-137554 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-147604 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125643 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-131524 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-149632 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151293 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-151754 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-154389 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125639 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-125646 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-140986 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-153344 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-154030 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-77712 (Tier 2)                                                          | 3.k      |
| Cyber News | CVE-2026-135192 (Tier 2)                                                         | 3.k      |
| Threats    | Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale              | 1.b      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.e      |
| Threats    | Device-code phishing campaign plants rogue devices in 305 Entra tenants          | 1.c      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.g      |
| Threats    | Hostile Harbor Phishing Kit Launches a Scripted Account Takeover in Seconds      | 1.a      |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.f      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.a      |
| Threats    | CVE-2026-145678                                                                  | 1.b      |
| Threats    | CVE-2026-154365                                                                  | 1.b      |
| Threats    | CVE-2026-152677                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale](https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale)**

**PIR: 1.b**

Source: ketch Published: 2026-12-16

A deep dive into the Tycoon2FA AiTM kit reveals how reverse-proxy techniques bypass multi-factor authentication by intercepting and relaying sessions in real time. The report provides technical indicators, deployment patterns, and mitigation strategies for identity teams to detect and block AiTM attacks across enterprise environments.

___________________________________


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-16

This technical breakdown exposes EvilTokens, a malicious framework exploiting Microsoft’s device code authentication flow to register rogue devices and steal access tokens. Defenders gain actionable insights into token theft mechanics, Entra ID registration anomalies, and configuration hardening steps to neutralize device-code abuse.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.e**

Source: ketch Published: 2026-12-16

This analysis dissects the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and proxy networks to evade takedowns. IT defenders can use these indicators to harden DNS filtering, implement infrastructure-based blocking, and improve threat hunting for compromised internal assets.

___________________________________


# **[Device-code phishing campaign plants rogue devices in 305 Entra tenants](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants)**

**PIR: 1.c**

Source: ketch Published: 2026-12-16

Researchers document a widespread campaign abusing device code flows to silently register unauthorized devices across hundreds of Entra ID tenants. The article outlines detection queries for suspicious device registrations, token refresh patterns, and administrative controls to limit device consent and prevent lateral identity compromise.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.g**

Source: ketch Published: 2026-12-16

This report examines how attackers integrate generative AI to automate device code phishing lures, dynamically adapting prompts and landing pages to evade content filters. Infrastructure teams learn how AI-driven personalization increases success rates and how to deploy behavioral analytics and conditional access policies to counter automated identity theft.

___________________________________


# **[Hostile Harbor Phishing Kit Launches a Scripted Account Takeover in Seconds](http://huntress.com/blog/hostile-harbor-phishing-kit)**

**PIR: 1.a**

Source: ketch Published: 2026-12-16

Huntress researchers detail the Hostile Harbor kit, which automates account takeover by chaining credential harvesting with rapid session hijacking scripts. The post includes IOC lists, behavioral indicators for SIEM correlation, and identity governance recommendations to limit blast radius and enforce step-up authentication for sensitive actions.

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.f**

Source: ketch Published: 2026-12-16

A joint intelligence disclosure reveals a zero-click phishing technique requiring no user interaction, leveraging exploit chains to deliver payloads via crafted links. The advisory shares threat actor TTPs, affected software versions, and network-level detection rules to help defenders patch vulnerabilities and monitor for silent execution artifacts.

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.a**

Source: ketch Published: 2026-12-16

Attackers exploit real-time M365 service disruptions to distribute credential-harvesting emails mimicking official status pages. The analysis provides email headers, malicious URL patterns, and user education recommendations to reduce click-through rates and strengthen email authentication defenses against opportunistic phishing waves.

___________________________________


# **[CVE-2026-145678](https://nvd.nist.gov/vuln/detail/CVE-2026-145678)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-16

In PgBouncer 1.6.0 through 1.26.1, when auth_query returns a NULL password for a user, the string "md5" is stored as that user's password and accepted as valid. With the default auth_query, this applies to roles whose password has expired; with any auth_query, to roles without a password. An unauthenticated remote attacker who knows the name of such a role can log in as that role. This defeats the fix for CVE-2025-2291.

___________________________________


# **[CVE-2026-154365](https://nvd.nist.gov/vuln/detail/CVE-2026-154365)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-16

Many Notes before 0.19.0 contains an improper authentication vulnerability in OAuthController::store() that links OAuth identities to existing accounts by matching only email addresses. Attackers controlling an identity provider account with an unverified email matching a victim's can log in through OpenID Connect, Keycloak or Authentik to take over the victim's account and vaults.

___________________________________


# **[CVE-2026-152677](https://nvd.nist.gov/vuln/detail/CVE-2026-152677)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-16

A vulnerability has been identified in Mendix Forgot Password (All versions >= V6.4.0 < V6.6.0). The Forgot Password Module lets users reset their password and then signs them in automatically. For this it creates a short-lived sign-in token and stores it in the app's database. In affected versions, the module's access rules allow anyone who is not logged in to read that stored token. A token is valid for about 5 seconds. An attacker who keeps requesting these tokens can obtain one while a user 

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-125644 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125644)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Authentication bypass in widely deployed enterprise file transfer platform directly impacts Healthcare, Finance, and Government data exchange workflows.

*Deep dive: `TIER_2_CVE-2026-125644.md`*

___________________________________


# **[CVE-2026-125645 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125645)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Authentication bypass in internet-facing MOVEit Transfer MFT platforms directly threatens regulated data pipelines in Healthcare, Finance, and Government sectors.

*Deep dive: `TIER_2_CVE-2026-125645.md`*

___________________________________


# **[CVE-2026-125648 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125648)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Unauthenticated remote flaw in Progress MOVEit Transfer, a critical MFT platform widely deployed in Finance and Government for secure data exchange.

*Deep dive: `TIER_2_CVE-2026-125648.md`*

___________________________________


# **[CVE-2026-131525 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-131525)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Authentication bypass in widely deployed Cisco SSL VPN gateways circumvents identity verification and MFA, directly impacting Digital Identity and General Infrastructure across Government, Finance, and Healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-131525.md`*

___________________________________


# **[CVE-2026-137554 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-137554)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Critical unauthenticated bypass in Red Hat 389 Directory Server compromises core LDAP and certificate trust infrastructure, directly impacting Digital Identity and access management fabrics.

*Deep dive: `TIER_2_CVE-2026-137554.md`*

___________________________________


# **[CVE-2026-147604 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-147604)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Core OAuth/OIDC provider vulnerability enabling authentication bypass, directly impacting Digital Identity infrastructure and public-facing identity services.

*Deep dive: `TIER_2_CVE-2026-147604.md`*

___________________________________


# **[CVE-2026-125643 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125643)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

TIER 2 improper certificate validation in Progress MOVEit Transfer, an internet-facing enterprise file transfer platform explicitly deployed across Healthcare, Finance, and Government for secure data exchange.

*Deep dive: `TIER_2_CVE-2026-125643.md`*

___________________________________


# **[CVE-2026-131524 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-131524)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

General infrastructure: foundational Cisco firewall/VPN appliances securing perimeter access, with active exploitation impacting regulated and public-sector deployments.

*Deep dive: `TIER_2_CVE-2026-131524.md`*

___________________________________


# **[CVE-2026-149632 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-149632)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Directly impacts Digital Identity infrastructure by bypassing authentication and session management in widely deployed web frameworks used for public and regulated services.

*Deep dive: `TIER_2_CVE-2026-149632.md`*

___________________________________


# **[CVE-2026-151293 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151293)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

TIER 2 info disclosure in MediaWiki OAuth extension impacts Digital Identity and Government/regulated sectors relying on private wikis for internal knowledge management.

*Deep dive: `TIER_2_CVE-2026-151293.md`*

___________________________________


# **[CVE-2026-151754 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-151754)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Critical email security gateway vulnerability impacting foundational communications infrastructure widely deployed across government, finance, and healthcare sectors.

*Deep dive: `TIER_2_CVE-2026-151754.md`*

___________________________________


# **[CVE-2026-154389 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-154389)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Finance sector relevance: nopCommerce is a widely deployed e-commerce engine processing payments and customer financial data, making privilege escalation a direct threat to merchant transaction integrity and financial data security.

*Deep dive: `TIER_2_CVE-2026-154389.md`*

___________________________________


# **[CVE-2026-125639 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125639)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

General enterprise file transfer infrastructure explicitly noted for deployment in Finance and Government environments for secure external document exchange.

*Deep dive: `TIER_2_CVE-2026-125639.md`*

___________________________________


# **[CVE-2026-125646 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-125646)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

General infrastructure file transfer platform widely deployed across Healthcare, Finance, and Government sectors; authentication bypass risks regulated data exchange.

*Deep dive: `TIER_2_CVE-2026-125646.md`*

___________________________________


# **[CVE-2026-140986 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-140986)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Critical HTTP/2 desync in foundational Java middleware enables session hijacking and auth bypass, directly impacting enterprise and public-sector application server deployments.

*Deep dive: `TIER_2_CVE-2026-140986.md`*

___________________________________


# **[CVE-2026-153344 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-153344)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Unauthenticated authentication bypass in a public-facing Hospital Management System, directly impacting healthcare data access and patient record security.

*Deep dive: `TIER_2_CVE-2026-153344.md`*

___________________________________


# **[CVE-2026-154030 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-154030)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Foundational Java HTTP/2 framework (Grizzly/GlassFish) powers public-facing API gateways and enterprise web services across regulated sectors.

*Deep dive: `TIER_2_CVE-2026-154030.md`*

___________________________________


# **[CVE-2026-77712 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-77712)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

Foundational Java HTTP/2 framework underpinning public-facing enterprise APIs and regulated sector services; unauthenticated DoS threatens service availability.

*Deep dive: `TIER_2_CVE-2026-77712.md`*

___________________________________


# **[CVE-2026-135192 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-135192)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-16

TIER 2 session fixation in Apache Wicket, a foundational Java web framework affecting authentication flows in public-facing enterprise and civic web applications.

*Deep dive: `TIER_2_CVE-2026-135192.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine