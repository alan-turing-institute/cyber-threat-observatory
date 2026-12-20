# **Infrastructure Daily Brief: 2026-12-12**

**Infrastructure Daily Report TLP:GREEN Alert Id: dadd1d25 2026-12-18 09:50:21**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-150644 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150650 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150666 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150674 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150439 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150513 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150675 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150680 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150432 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-150670 (Tier 2)                                                         | 3.k      |
| Threats    | Unmasking EvilTokens: Getting to the root of device code phishing                | 1.c      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.e      |
| Threats    | Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM | 1.b      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.c      |
| Threats    | Device-code phishing campaign plants rogue devices in 305 Entra tenants          | 1.c      |
| Threats    | Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite             | 1.b      |
| Threats    | UK and partners expose Russian state-supported actors for new ‘zero-click’ phish | 1.g      |
| Threats    | High volume phishing campaign uses Microsoft 365 outage lures to target multiple | 1.a      |
| Threats    | CVE-2026-62261                                                                   | 1.b      |
| Threats    | CVE-2026-77279                                                                   | 1.b      |
| Threats    | CVE-2026-150341                                                                  | 1.b      |
| Threats    | CVE-2026-121840                                                                  | 1.b      |
| Threats    | CVE-2026-121844                                                                  | 1.b      |
| Threats    | CVE-2026-63488                                                                   | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Unmasking EvilTokens: Getting to the root of device code phishing](https://microsoft.com/en-us/security/blog/2026/09/22/unmasking-eviltokens-getting-to-the-root-of-device-code-phishing)**

**PIR: 1.c**

Source: ketch Published: 2026-12-12

This technical deep dive examines the EvilTokens framework, which automates device code phishing to harvest long-lived access tokens. The report details how attackers manipulate OAuth 2.0 flows to maintain persistent access without triggering MFA. Defenders should disable unnecessary device code grants, implement token lifetime restrictions, and deploy identity protection rules to detect anomalous consent and token refresh patterns.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.e**

Source: ketch Published: 2026-12-12

This analysis maps the underground infrastructure supporting large-scale phishing operations, detailing how threat actors leverage bulletproof hosting, domain generation algorithms, and compromised legitimate services to evade takedowns. IT defenders can use these indicators to enhance DNS sinkholing, block malicious ASN ranges, and implement stricter email authentication policies. The report highlights infrastructure-sharing patterns across multiple threat groups, offering actionable IOCs for n

___________________________________


# **[Breaking the code: Multi-stage ‘code of conduct’ phishing campaign leads to AiTM token compromise](https://microsoft.com/en-us/security/blog/2026/05/04/breaking-the-code-multi-stage-code-of-conduct-phishing-campaign-leads-to-aitm-token-compromise)**

**PIR: 1.b**

Source: ketch Published: 2026-12-12

Attackers deployed a multi-stage phishing campaign using fake corporate compliance portals to harvest real-time authentication tokens via live proxy techniques. The campaign bypassed MFA by capturing session cookies and OAuth tokens during active user logins. Defenders should prioritize deploying AiTM detection tools, enforcing conditional access policies that validate device compliance, and monitoring for anomalous token issuance patterns in Entra ID logs.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.c**

Source: ketch Published: 2026-12-12

Attackers utilized AI-generated landing pages to distribute device code authorization prompts, tricking users into granting OAuth consent to malicious applications. This technique bypasses traditional credential harvesting by directly compromising identity tokens. Defenders must enforce strict OAuth app consent policies, monitor for unauthorized device registrations in Entra ID, and restrict device code flows to approved corporate applications only.

___________________________________


# **[Device-code phishing campaign plants rogue devices in 305 Entra tenants](https://bleepingcomputer.com/news/security/device-code-phishing-campaign-plants-rogue-devices-in-305-entra-tenants)**

**PIR: 1.c**

Source: ketch Published: 2026-12-12

A widespread campaign successfully registered hundreds of rogue devices across Entra ID tenants by exploiting device code authorization flows. These devices were used to establish persistent access and evade conditional access restrictions. IT administrators should audit device registration logs, enforce device compliance requirements for authentication, and implement automated alerts for bulk device additions from unmanaged locations.

___________________________________


# **[Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite](https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite)**

**PIR: 1.b**

Source: ketch Published: 2026-12-12

This campaign exploits AI-generated calendar invites to lure users into live proxy phishing pages that mirror legitimate Microsoft 365 login flows. By routing traffic through trusted CDN infrastructure, attackers evade traditional URL filtering. Network defenders should inspect TLS handshake anomalies, monitor for unexpected proxy headers, and implement DNS-level blocking for newly registered domains mimicking corporate branding.

___________________________________


# **[UK and partners expose Russian state-supported actors for new ‘zero-click’ phishing campaign targeting Western organisations](https://ncsc.gov.uk/news/uk-and-partners-expose-russian-state-supported-actors-for-new-zero-click-phishing-campaign)**

**PIR: 1.g**

Source: ketch Published: 2026-12-12

Intelligence sharing reveals a state-sponsored campaign using zero-click exploitation techniques disguised as phishing payloads to compromise high-value targets. Unlike traditional phishing, this method requires no user interaction, leveraging unpatched vulnerabilities in email clients and document parsers. Infrastructure defenders must prioritize patch management, deploy endpoint detection with exploit mitigation features, and monitor for suspicious process spawning indicative of zero-day execu

___________________________________


# **[High volume phishing campaign uses Microsoft 365 outage lures to target multiple industry sectors](https://microsoft.com/en-us/security/blog/2026/11/16/high-volume-phishing-campaign-uses-microsoft-365-outage-lures-target-multiple-industry-sectors-2)**

**PIR: 1.a**

Source: ketch Published: 2026-12-12

Threat actors capitalized on a recent M365 service disruption to distribute mass phishing emails impersonating Microsoft support. The campaign leveraged urgency and fake service status pages to harvest credentials. Infrastructure teams should monitor for spikes in login failures, validate email sender reputation via DMARC/DKIM, and educate users on verifying official outage communications through trusted channels rather than email links.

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


# **[CVE-2026-150341](https://nvd.nist.gov/vuln/detail/CVE-2026-150341)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-11

Incus before 7.7.0 contains an authentication bypass vulnerability that allows remote attackers to access the API by presenting any JWT signed by the configured OIDC issuer when oidc.audience is unset. Attackers can replay tokens issued to other applications, userless tokens, or ID tokens, or claim unverified email addresses, to gain full control of the Incus server or impersonate users.

___________________________________


# **[CVE-2026-121840](https://nvd.nist.gov/vuln/detail/CVE-2026-121840)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-11

A flaw was found in the Quarkus HTTP security component, which is used to manage access controls for web applications. The issue occurs when the system incorrectly merges different security policies for the same web path, causing it to ignore required authentication rules in favor of public access rules. An unauthenticated attacker could exploit this to bypass security protections and access restricted parts of the application.

___________________________________


# **[CVE-2026-121844](https://nvd.nist.gov/vuln/detail/CVE-2026-121844)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-11

A flaw was found in the Quarkus HTTP security component, which is used to protect web applications and services. The issue occurs because the security layer and the web router handle special characters in web addresses differently. An attacker can use specially crafted addresses with encoded slashes and matrix parameters to trick the security system into allowing access to protected parts of the application without authentication.

___________________________________


# **[CVE-2026-63488](https://nvd.nist.gov/vuln/detail/CVE-2026-63488)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-11

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, certificate authentication passes client-certificate Subject DN attribute values, including CN and UID, to AMCertStore.setSearchFilter, which concatenates the values into LDAP search filters without RFC 4515 escaping. An attacker able to present a client certificate containing LDAP filter metacharacters can alter the filter before authentication completes, notably in portal-gateway certificate authentication. The 

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-150644 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150644)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Directly compromises open-source identity providers handling OAuth/SAML authentication, enabling account takeover and session token theft in regulated digital identity deployments.

*Deep dive: `TIER_2_CVE-2026-150644.md`*

___________________________________


# **[CVE-2026-150650 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150650)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Unauthenticated path traversal in openIMIS exposes healthcare and government insurance credentials, risking mass data breaches in public health schemes.

*Deep dive: `TIER_2_CVE-2026-150650.md`*

___________________________________


# **[CVE-2026-150666 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150666)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Direct Healthcare sector impact: token replay in OpenEMR's patient portal enables unauthenticated PHI access, threatening clinical data confidentiality and HIPAA compliance.

*Deep dive: `TIER_2_CVE-2026-150666.md`*

___________________________________


# **[CVE-2026-150674 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150674)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Critical authentication bypass in a core open-source IdAM library enables full account takeover via email OTP manipulation, directly impacting digital identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-150674.md`*

___________________________________


# **[CVE-2026-150439 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150439)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Unauthenticated admin access to OutSystems PDF module exposes plaintext credentials and disrupts services, directly impacting government, healthcare, and finance platforms relying on this low-code infrastructure for public service delivery.

*Deep dive: `TIER_2_CVE-2026-150439.md`*

___________________________________


# **[CVE-2026-150513 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150513)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

TIER 2 authorization bypass in nginx-sso SSO reverse proxy directly impacts Digital Identity infrastructure by allowing authenticated users to bypass ACL deny rules.

*Deep dive: `TIER_2_CVE-2026-150513.md`*

___________________________________


# **[CVE-2026-150675 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150675)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Directly impacts Digital Identity infrastructure by enabling 2FA bypass and auth secret disclosure in the Better Auth open-source identity framework.

*Deep dive: `TIER_2_CVE-2026-150675.md`*

___________________________________


# **[CVE-2026-150680 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150680)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Healthcare: Missing authorization in OpenEMR's telehealth module allows credential theft and session hijacking, impacting clinical EHR systems and patient data confidentiality.

*Deep dive: `TIER_2_CVE-2026-150680.md`*

___________________________________


# **[CVE-2026-150432 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150432)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

General infrastructure low-code platform widely deployed for citizen-facing services; unauthenticated SSRF risks cloud credential theft and internal reconnaissance.

*Deep dive: `TIER_2_CVE-2026-150432.md`*

___________________________________


# **[CVE-2026-150670 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-150670)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-12

Compromises OAuth2 identity binding in a public-facing monitoring dashboard, enabling account takeover via CSRF.

*Deep dive: `TIER_2_CVE-2026-150670.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine