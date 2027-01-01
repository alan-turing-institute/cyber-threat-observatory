# **Infrastructure Daily Brief: 2026-12-30**

**Infrastructure Daily Report TLP:GREEN Alert Id: f530e2af 2027-01-01 06:02:41**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-162418 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162435 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160280 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162084 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162085 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162394 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162621 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162484 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-162589 (Tier 2)                                                         | 3.k      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.h      |
| Threats    | Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite             | 1.g      |
| Threats    | Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale              | 1.g      |
| Threats    | Joint advisory: state-sponsored spear-phishing campaigns targeting ...           | 1.i      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.f      |
| Threats    | Storm-2372 conducts device code phishing campaign                                | 1.i      |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.f      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.a      |
| Threats    | CVE-2026-63468                                                                   | 1.b      |
| Threats    | CVE-2026-161472                                                                  | 1.b      |
| Threats    | CVE-2026-161494                                                                  | 1.b      |
| Threats    | CVE-2026-161882                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.h**

Source: ketch Published: 2026-12-30

Analysis of the underground infrastructure supporting large-scale phishing operations, detailing domain registration patterns, hosting providers, and proxy networks. Provides actionable indicators for network defenders to block malicious infrastructure at the DNS and proxy layers.

___________________________________


# **[Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite](https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite)**

**PIR: 1.g**

Source: ketch Published: 2026-12-30

Examines an adversary-in-the-middle campaign using live proxy technology to intercept MFA tokens during fake AI meeting invites. Offers infrastructure defenders guidance on identifying proxy traffic patterns, blocking malicious domains, and deploying certificate pinning to mitigate session hijacking.

___________________________________


# **[Inside Tycoon2FA: How a leading AiTM phishing kit operated at scale](https://microsoft.com/en-us/security/blog/2026/03/04/inside-tycoon2fa-how-a-leading-aitm-phishing-kit-operated-at-scale)**

**PIR: 1.g**

Source: ketch Published: 2026-12-30

Deep dive into the Tycoon2FA adversary-in-the-middle kit, revealing its architecture, token interception methods, and deployment tactics. Provides identity and network defenders with IOCs, proxy detection signatures, and architectural recommendations to neutralize MFA-bypass campaigns.

___________________________________


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting ...](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.i**

Source: ketch Published: 2026-12-30

Five Eyes joint advisory warning critical infrastructure operators of state-sponsored spear-phishing targeting energy, transport, and water sectors. Provides threat actor attribution, infrastructure indicators, and defensive guidance for network and identity teams to secure high-value assets.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.f**

Source: ketch Published: 2026-12-30

Breakdown of a campaign leveraging AI-generated lures to bypass MFA via OAuth device code flows. Highlights detection strategies for identity defenders, including monitoring for anomalous consent grants and implementing conditional access policies to restrict device code authentication.

___________________________________


# **[Storm-2372 conducts device code phishing campaign](https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign)**

**PIR: 1.i**

Source: ketch Published: 2026-12-30

Analysis of a state-sponsored campaign exploiting OAuth device code flows to compromise enterprise accounts. Highlights threat actor TTPs, infrastructure footprints, and defensive measures for identity teams, including enhanced monitoring of consent grants and restricting device code usage.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations?hnt=z77taakcinhb)**

**PIR: 1.f**

Source: ketch Published: 2026-12-30

Documents a campaign abusing M365 device code authentication to register rogue Entra ID applications. Outlines detection queries for identity logs, steps to revoke malicious app registrations, and infrastructure hardening practices to prevent unauthorized OAuth consent.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.a**

Source: ketch Published: 2026-12-30

Traces a widespread campaign utilizing the open-source Gophish framework across multiple continents. Details infrastructure mapping techniques, email header analysis, and network-level blocking strategies for security teams to identify and dismantle distributed phishing operations.

___________________________________


# **[CVE-2026-63468](https://nvd.nist.gov/vuln/detail/CVE-2026-63468)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-29

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, the /xacml/policies import endpoint allows a realm administrator to select Java classes through the DataType attribute of AttributeValue elements in an imported XACML policy. XACMLPrivilegeUtils.createDefaultObject() invokes Class.forName(className).newInstance() before checking the entitlement type, so static initializers and no-argument constructors execute before a later instanceof check can reject the class. T

___________________________________


# **[CVE-2026-161472](https://nvd.nist.gov/vuln/detail/CVE-2026-161472)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-29

A flaw was found in the UserPolicyProvider component of Keycloak. The issue occurs because the system uses a substring matching method instead of an exact match when evaluating user policies. This allows a client manager to gain the authorization rights of a target user by using a portion of that user name or ID. As a result, an attacker could access sensitive information or perform actions intended only for the target user.

___________________________________


# **[CVE-2026-161494](https://nvd.nist.gov/vuln/detail/CVE-2026-161494)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-29

The XWiki OpenID Connect extension provides various tools to use the OAuth2 and OpenID Connect protocols in XWiki. It is not bundled with XWiki Standard by default and must be installed manually; only instances where token authentication is enabled are affected.



An access token is not properly bound to the user it was created for. A user with an account who can create a token can use this to be authenticated as superadmin, and then execute arbitrary code on the server.



The vulnerability ha

___________________________________


# **[CVE-2026-161882](https://nvd.nist.gov/vuln/detail/CVE-2026-161882)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-29

MailFlow before 4.8.1 contains an improper authentication vulnerability that allows invited users to hijack SSO identities by registering accounts with unconfirmed usernames in backend/src/routes/auth.js. Attackers can register using a pending SSO user's email as username, so the first SSO sign-in in backend/src/routes/oidc.js links their account and may grant administrator rights.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-162418 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162418)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Unauthenticated authorization bypass in a healthcare LIMS API exposing protected health information (PHI) and diagnostic results.

*Deep dive: `TIER_2_CVE-2026-162418.md`*

___________________________________


# **[CVE-2026-162435 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162435)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Digital Identity: Critical authentication bypass in Pangolin SSO gateway allows unauthenticated access via path normalization flaw.

*Deep dive: `TIER_2_CVE-2026-162435.md`*

___________________________________


# **[CVE-2026-160280 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160280)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Directly impacts session integrity and authorization in web frameworks used for identity providers and public-facing portals, enabling privilege escalation via unbound encrypted cookies.

*Deep dive: `TIER_2_CVE-2026-160280.md`*

___________________________________


# **[CVE-2026-162084 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162084)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Unauthenticated SSRF and arbitrary file write in JeecgBoot, a low-code platform widely deployed by government agencies for citizen service portals and digital transformation (Government sector).

*Deep dive: `TIER_2_CVE-2026-162084.md`*

___________________________________


# **[CVE-2026-162085 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162085)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Unauthenticated RCE in JeecgBoot, a low-code platform widely deployed by government agencies and state-owned enterprises for internal administrative workflows.

*Deep dive: `TIER_2_CVE-2026-162085.md`*

___________________________________


# **[CVE-2026-162394 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162394)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Foundational hardware-rooted attestation framework vulnerable to unauthenticated trust-data poisoning, impacting zero-trust and critical infrastructure integrity pipelines.

*Deep dive: `TIER_2_CVE-2026-162394.md`*

___________________________________


# **[CVE-2026-162621 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162621)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Finance sector relevance due to authorization bypass allowing destruction of transaction and payment records in internet-facing ecommerce deployments.

*Deep dive: `TIER_2_CVE-2026-162621.md`*

___________________________________


# **[CVE-2026-162484 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162484)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Affects SCADA/ICS in energy and water treatment (critical infrastructure), though report notes no direct mapping to the four core DPI sectors.

*Deep dive: `TIER_2_CVE-2026-162484.md`*

___________________________________


# **[CVE-2026-162589 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-162589)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-30

Foundational email/collaboration platform widely deployed across public sector and enterprise environments; XSS enables account takeover on internet-facing services.

*Deep dive: `TIER_2_CVE-2026-162589.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine