# **Infrastructure Daily Brief: 2026-12-28**

**Infrastructure Daily Report TLP:GREEN Alert Id: 0364b6f6 2026-12-29 23:04:32**

All data contained is **TLP GREEN**. Recipients may share **TLP GREEN** information with peers and partner organizations within the IT infrastructure and digital public infrastructure community, but not via public channels unless reclassified.

## Index

| CATEGORY   | SOURCE                                                                           | PIR(s)   |
|------------|----------------------------------------------------------------------------------|----------|
| Cyber News | CVE-2026-145722 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-145723 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-160694 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160870 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160887 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160897 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160675 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160777 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-161164 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138589 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-138598 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160620 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160790 (Tier 1)                                                         | 3.k      |
| Cyber News | CVE-2026-160819 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160836 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160954 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-161287 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-161320 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160617 (Tier 2)                                                         | 3.k      |
| Cyber News | CVE-2026-160956 (Tier 2)                                                         | 3.k      |
| Threats    | Joint advisory: state-sponsored spear-phishing campaigns targeting critical infr | 1.b      |
| Threats    | The hidden network: Inside the phishing infrastructure ecosystem powering global | 1.h      |
| Threats    | Inside an AI‑enabled device code phishing campaign                               | 1.g      |
| Threats    | Access granted: phishing with device code authorization for account takeover     | 1.j.3    |
| Threats    | M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrat | 1.g      |
| Threats    | Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign             | 1.a      |
| Threats    | Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite             | 1.e      |
| Threats    | Storm-2372 conducts device code phishing campaign                                | 1.b      |
| Threats    | CVE-2026-160651                                                                  | 1.b      |
| Threats    | CVE-2026-160691                                                                  | 1.b      |
| Threats    | CVE-2026-160661                                                                  | 1.b      |
| Threats    | CVE-2026-160674                                                                  | 1.b      |
| Threats    | CVE-2026-159221                                                                  | 1.b      |
| Threats    | CVE-2026-160667                                                                  | 1.b      |
| Threats    | CVE-2026-160835                                                                  | 1.b      |

---

## Top Stories


_No top stories selected for this edition._


## Threats


# **[Joint advisory: state-sponsored spear-phishing campaigns targeting critical infrastructure](https://suvat.uk/blog/five-eyes-advisory.html)**

**PIR: 1.b**

Source: ketch Published: 2026-12-28

A Five Eyes joint advisory warns critical infrastructure operators of state-sponsored spear-phishing campaigns targeting energy, transport, and water sectors. The report details advanced lures, infrastructure indicators, and sector-specific targeting patterns. Defenders receive actionable guidance on email gateway tuning, identity protection controls, and incident response procedures to safeguard national infrastructure against coordinated credential harvesting efforts.

___________________________________


# **[The hidden network: Inside the phishing infrastructure ecosystem powering global cybercrime](https://microsoft.com/en-us/security/blog/2026/10/14/the-hidden-network-inside-the-phishing-infrastructure-ecosystem-powering-global-cybercrime)**

**PIR: 1.h**

Source: ketch Published: 2026-12-28

Microsoft researchers dissect the underground infrastructure supporting global phishing operations, mapping domain registration patterns, hosting providers, and proxy networks. The report highlights how threat actors rapidly provision and rotate assets to evade takedowns, offering defenders actionable indicators for DNS sinkholing, certificate transparency monitoring, and upstream blocking strategies.

___________________________________


# **[Inside an AI‑enabled device code phishing campaign](https://microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign)**

**PIR: 1.g**

Source: ketch Published: 2026-12-28

Microsoft details a sophisticated campaign exploiting the OAuth device code authorization flow, enhanced by AI-generated landing pages and dynamic content. Attackers bypass traditional email filters by directing users to legitimate Microsoft login portals, capturing session tokens for account takeover. The analysis provides defenders with telemetry patterns, conditional access policy recommendations, and detection rules for monitoring anomalous device code requests.

___________________________________


# **[Access granted: phishing with device code authorization for account takeover](https://proofpoint.com/us/blog/threat-insight/access-granted-phishing-device-code-authorization-account-takeover)**

**PIR: 1.j.3**

Source: ketch Published: 2026-12-28

Proofpoint analyzes a rising trend where attackers abuse device code authorization to bypass traditional phishing defenses and achieve account takeover. By directing victims to official login portals, threat actors capture valid tokens without handling passwords directly. The report provides detection logic for SIEM platforms, conditional access policy templates, and user awareness strategies to mitigate token-based identity theft.

___________________________________


# **[M365 Device Code Phishing Campaign Leads to Hundreds of Rogue Entra ID Registrations](https://huntress.com/blog/device-code-phishing-m365-registrations?hnt=z77taakcinhb)**

**PIR: 1.g**

Source: ketch Published: 2026-12-28

Huntress documents a campaign exploiting M365 device code flows to register hundreds of rogue Entra ID applications. Attackers leverage compromised credentials to deploy malicious apps that exfiltrate data and maintain persistence. Infrastructure defenders gain visibility into application consent monitoring, Entra ID audit log analysis, and automated response playbooks to revoke unauthorized registrations and secure identity infrastructure.

___________________________________


# **[Gophish at Global Scale: Tracing a Multi-Continent Phishing Campaign](https://censys.com/blog/gophish-at-global-scale-tracing-a-multi-continent-phishing-campaign)**

**PIR: 1.a**

Source: ketch Published: 2026-12-28

Censys analysts track a widespread campaign leveraging the open-source Gophish framework across multiple continents. By correlating certificate transparency logs, IP reputation data, and web server fingerprints, the report reveals how attackers scale credential harvesting operations. Infrastructure defenders gain insights into detecting Gophish deployments, identifying shared hosting abuse, and implementing network-level controls to disrupt campaign infrastructure.

___________________________________


# **[Trusted Until the Last Click: The Live Proxy Behind a Fake AI Invite](https://infoblox.com/blog/threat-intelligence/2026/12/trusted-until-the-last-click-the-live-proxy-behind-a-fake-ai-invite)**

**PIR: 1.e**

Source: ketch Published: 2026-12-28

Infoblox researchers expose a phishing technique using live proxy servers to mirror legitimate AI collaboration platforms in real time. Attackers intercept and forward traffic, maintaining trusted SSL certificates and UI elements to harvest credentials. The report outlines DNS resolution anomalies, proxy header artifacts, and network monitoring strategies to identify and block live proxy infrastructure before credential compromise occurs.

___________________________________


# **[Storm-2372 conducts device code phishing campaign](https://microsoft.com/en-us/security/blog/2025/02/13/storm-2372-conducts-device-code-phishing-campaign)**

**PIR: 1.b**

Source: ketch Published: 2026-12-28

Microsoft tracks Storm-2372, a state-sponsored threat actor, deploying targeted device code phishing against government and defense contractors. The campaign leverages customized lures and legitimate OAuth endpoints to harvest high-value credentials. Defenders receive threat actor TTPs, infrastructure indicators, and guidance on hardening identity providers, monitoring for suspicious device code flows, and implementing multi-factor authentication safeguards.

___________________________________


# **[CVE-2026-160651](https://nvd.nist.gov/vuln/detail/CVE-2026-160651)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

sshpiper before 1.6.4 contains an authentication bypass vulnerability in the kubernetes and yaml plugins, whose TestPassword() functions return true without configured htpasswd or authorized_keys. Unauthenticated remote attackers connecting with a matching username can log in with any password and reach upstream hosts or pods using stored keys, secrets or pods/exec access.

___________________________________


# **[CVE-2026-160691](https://nvd.nist.gov/vuln/detail/CVE-2026-160691)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

Geode Server (geode-sdk/server) 0.39.2 before 0.61.2 treats a GitHub app installation token scoped to a single repository, including a GitHub Actions GITHUB_TOKEN, as proof of the repository owner's identity when the POST /v1/login/github/token endpoint cannot determine a user from the submitted token. A remote attacker who can run a GitHub Actions workflow in any repository owned by the victim (for example, as a collaborator or as a contributor whose pull requests trigger workflows), or who obt

___________________________________


# **[CVE-2026-160661](https://nvd.nist.gov/vuln/detail/CVE-2026-160661)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

TREK 5.0.0 before 5.2.0 contains an authentication bypass vulnerability because the email_self_asserted backfill migration skips admin-created accounts, letting the OIDC login guard link SSO identities by email. Authenticated members who changed their email to a colleague's before upgrading can capture the colleague's next SSO login, read their data, and potentially gain admin privileges.

___________________________________


# **[CVE-2026-160674](https://nvd.nist.gov/vuln/detail/CVE-2026-160674)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

The Magic Cloud OAuth module before 1.0.1 contains a cross-site scripting and open redirect vulnerability in authorize.get.hl that serves the consent page without validating redirect_uri when client_id is absent. Attackers can send a link with a javascript: redirect_uri so a victim clicking Deny runs script in the Magic server origin or is redirected to attacker sites.

___________________________________


# **[CVE-2026-159221](https://nvd.nist.gov/vuln/detail/CVE-2026-159221)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-27

DBMail before 3.5.7 is vulnerable to an unauthenticated IMAP client sending an empty CRAM-MD5 response to log into any active account stored with cleartext passwords. Only configurations allowing AUTH=CRAM-MD5 with auth=sql using cleartext passwords are vulnerable. (CRAM-MD5 has been deprecated for over a decade and cleartext passwords should never be used in production environments.)

___________________________________


# **[CVE-2026-160667](https://nvd.nist.gov/vuln/detail/CVE-2026-160667)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

Magic before 24.5.19 contains an insufficiently protected credentials vulnerability in the mail plugin helpers that allows sandboxed users to leak configured mail credentials via empty server override fields. Users permitted mail.smtp.send or mail.pop3.fetch can supply a [server] override with an attacker-controlled host and empty username and password nodes, causing authentication to the attacker's server with configured SMTP or POP3 credentials.

___________________________________


# **[CVE-2026-160835](https://nvd.nist.gov/vuln/detail/CVE-2026-160835)**

**PIR: 1.b**

Source: vulners/duckdb Published: 2026-12-28

pgwire 0.37.0 through 0.44.0 contains an improper authentication vulnerability in SimpleOidcValidator::validate() that accepts any RS256 token from the configured issuer without audience validation. Attackers can replay a victim's access token issued for another OAuth client of the same identity provider to log in as the victim's database user.

___________________________________



## Policy and standards



## Infrastructure operations



## Cyber news


# **[CVE-2026-145722 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-145722)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Actively exploited unauthenticated RCE in internet-facing ZTNA gateways widely deployed by French government and public sector entities for secure remote access.

*Deep dive: `TIER_1_CVE-2026-145722.md`*

___________________________________


# **[CVE-2026-145723 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-145723)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical ZTNA gateway privilege escalation exploited in the wild, directly impacting government deployments and digital identity/session mediation infrastructure.

*Deep dive: `TIER_1_CVE-2026-145723.md`*

___________________________________


# **[CVE-2026-160694 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160694)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical SAML authentication bypass in a widely used .NET identity library, directly impacting Digital Identity, government, healthcare, and finance SSO deployments.

*Deep dive: `TIER_2_CVE-2026-160694.md`*

___________________________________


# **[CVE-2026-160870 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160870)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Directly compromises OAuth token exchange and identity authentication flows in public-facing API gateways, impacting Digital Identity infrastructure.

*Deep dive: `TIER_2_CVE-2026-160870.md`*

___________________________________


# **[CVE-2026-160887 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160887)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical authentication bypass in a public-facing identity access gateway/SSO federation point, breaking multi-tenant session isolation and enabling cross-organization resource access.

*Deep dive: `TIER_2_CVE-2026-160887.md`*

___________________________________


# **[CVE-2026-160897 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160897)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical MFA bypass in an open-source IdAM/SSO provider directly impacts the Digital Identity sector by undermining core authentication and multi-factor controls.

*Deep dive: `TIER_2_CVE-2026-160897.md`*

___________________________________


# **[CVE-2026-160675 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160675)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical unverified password change flaw in a web framework enables unauthenticated root account takeover, directly impacting Digital Identity and authentication infrastructure.

*Deep dive: `TIER_2_CVE-2026-160675.md`*

___________________________________


# **[CVE-2026-160777 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-160777)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical unauthenticated RCE in an MSP PSA platform that manages IT infrastructure for government and financial sector clients, enabling credential theft and lateral movement into managed environments.

*Deep dive: `TIER_1_CVE-2026-160777.md`*

___________________________________


# **[CVE-2026-161164 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-161164)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Impacts Digital Identity and General Infrastructure by bypassing TLS certificate validation, undermining trust chains for government, financial, and identity-anchored Node.js services.

*Deep dive: `TIER_2_CVE-2026-161164.md`*

___________________________________


# **[CVE-2026-138589 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138589)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

TIER 2 unauthenticated remote DoS in internet-facing enterprise video conferencing infrastructure, with explicit secondary relevance to Government and Healthcare deployments relying on secure remote collaboration.

*Deep dive: `TIER_2_CVE-2026-138589.md`*

___________________________________


# **[CVE-2026-138598 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-138598)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Unauthenticated info disclosure in enterprise video conferencing infrastructure explicitly noted for deployment across Government, Healthcare, and Finance.

*Deep dive: `TIER_2_CVE-2026-138598.md`*

___________________________________


# **[CVE-2026-160620 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160620)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Privilege escalation in widely deployed enterprise print management software impacts government and healthcare document workflows and internal infrastructure security.

*Deep dive: `TIER_2_CVE-2026-160620.md`*

___________________________________


# **[CVE-2026-160790 (Tier 1)](https://nvd.nist.gov/vuln/detail/CVE-2026-160790)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Critical telecom infrastructure vulnerability enabling unauthenticated credential theft and call interception, explicitly impacting enterprise and public sector voice networks.

*Deep dive: `TIER_1_CVE-2026-160790.md`*

___________________________________


# **[CVE-2026-160819 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160819)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Widely adopted in government and public sector for internal knowledge management, making it a relevant general infrastructure target for state-facing collaboration platforms.

*Deep dive: `TIER_2_CVE-2026-160819.md`*

___________________________________


# **[CVE-2026-160836 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160836)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Foundational PostgreSQL/OIDC authentication library flaw enabling superuser impersonation, impacting regulated data layers relying on secure database access.

*Deep dive: `TIER_2_CVE-2026-160836.md`*

___________________________________


# **[CVE-2026-160954 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160954)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

TIER 2 unauthenticated SQLi in internet-facing SOGo groupware, a foundational collaboration stack explicitly deployed across public and commercial sectors for enterprise email and calendar services.

*Deep dive: `TIER_2_CVE-2026-160954.md`*

___________________________________


# **[CVE-2026-161287 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-161287)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

Foundational Node.js TLS/crypto library posing a supply-chain DoS risk to Digital Identity, Finance, and Government services relying on public-facing TLS termination.

*Deep dive: `TIER_2_CVE-2026-161287.md`*

___________________________________


# **[CVE-2026-161320 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-161320)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

TIER 2 certificate validation bypass in node-forge compromises TLS trust chains, directly impacting secure communications and digital identity verification in regulated environments.

*Deep dive: `TIER_2_CVE-2026-161320.md`*

___________________________________


# **[CVE-2026-160617 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160617)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

General enterprise infrastructure widely deployed in government and healthcare IT; API configuration exposure can accelerate lateral movement in regulated networks.

*Deep dive: `TIER_2_CVE-2026-160617.md`*

___________________________________


# **[CVE-2026-160956 (Tier 2)](https://nvd.nist.gov/vuln/detail/CVE-2026-160956)**

**PIR: 3.k**

Source: WAVE Published: 2026-12-28

TIER 2 authenticated RCE in SOGo groupware, explicitly noted as deployed across public sectors and enterprises.

*Deep dive: `TIER_2_CVE-2026-160956.md`*

___________________________________



---

**Value feedback:** Submit items for the next edition via your CyberObs watch desk contact.

--- NOTIFICATION ---

This report is derived from open-source and API-sourced information. No warranty is provided. The recipient is solely responsible for decisions based on this material.

**TLP GREEN** | Review Precedence: Routine