# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-18 03:15:43Z
- **Reports folder:** `/root/cyberobs-backfill-20261210/reports/2026-12-11`
- **Included count:** 22

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-104878 | Core Digital Identity risk: OpenAM IdP flaw allows unauthenticated manipulation of legacy federation endpoints, compromising session integrity and cross-provider trust. | Legacy federation protocols can undermine modern identity stacks. CVE-2026-104878 in OpenAM highlights the risk of unauthenticated Liberty ID-FF endpoints, enabling attackers to sever federated links and force mass logouts without credentials. |
| 5 | 2 | CVE-2026-111050 | Finance sector; business logic flaw in FOSSBilling PayPal adapter allows invoice credit manipulation and revenue theft in public-facing billing portals. | FOSSBilling deployments face direct financial integrity risks as a TIER 2 flaw enables attackers to redirect PayPal payments to victim invoices via manipulated IPN callbacks. Upgrade to v0.8.8 immediately to enforce HMAC signing and prevent unauthorized service activation. |
| 5 | 2 | CVE-2026-121844 | Critical authentication bypass in Quarkus/Keycloak policy enforcers directly impacts Digital Identity infrastructure and public-sector IdAM deployments. | A critical path-normalization flaw in Quarkus and Red Hat Keycloak allows unauthenticated access to protected endpoints, posing a direct risk to Digital Identity and public-sector IdAM deployments. Patching or shifting to method-level security annotations is strongly advised. |
| 5 | 2 | CVE-2026-62261 | Critical authenticated RCE in OpenAM, a foundational IdAM platform underpinning government, healthcare, and finance digital identity infrastructure. | OpenAM deployments face a critical RCE risk via a Groovy sandbox bypass, threatening the trust layer of public-facing SSO and federation services. Prompt patching to 16.1.2 is essential for digital identity providers. |
| 5 | 2 | CVE-2026-63463 | Unauthenticated stored SSRF in OpenAM, a core enterprise IdAM platform handling OIDC/SAML authentication and token issuance for public and private services. | Unauthenticated SSRF in OpenAM allows attackers to register persistent callbacks on a legacy endpoint, enabling internal network probing and cloud metadata harvesting. Critical for organizations relying on OpenAM as a public-facing identity provider. |
| 5 | 2 | CVE-2026-63488 | Pre-auth LDAP injection in OpenAM IAM platform enables authentication bypass and directory enumeration, directly impacting Digital Identity infrastructure and federated SSO deployments. | A pre-authentication LDAP injection in OpenAM (CVE-2026-63488) allows attackers to bypass IAM authentication and enumerate directory data. Organizations relying on federated identity and SSO should patch to 16.1.2 or restrict certificate authentication immediately. |
| 4 | 2 | CVE-2026-103924 | Finance and Digital Identity: Authorization bypass in FOSSBilling exposes client password hashes and API tokens, impacting billing platforms and credential management. | FOSSBilling users face a TIER 2 risk: staff with export permissions can accidentally leak client password hashes and API tokens via CSV exports. Patch to v0.8.6 or restrict the client:export role to protect financial and identity data. |
| 4 | 2 | CVE-2026-111047 | Targets financial billing operations and payment routing integrity, directly aligning with the Finance sector criteria for regulated transaction systems. | A case-sensitivity bypass in FOSSBilling allows compromised staff accounts to hijack bank details and invoice routing, underscoring how subtle logic flaws can threaten financial transaction integrity. While authentication limits mass exploitation, regulated billing platforms must prioritize patching to prevent payment fraud. |
| 4 | 2 | CVE-2026-111051 | Finance: Authorization bypass in FOSSBilling Stripe callback enables payment redirection to arbitrary invoices, threatening transaction integrity and revenue assurance. | Billing platforms running FOSSBilling are exposed to a high-severity payment bypass (CVE-2026-111051) that lets attackers credit Stripe payments to wrong invoices. Upgrade to v0.8.8 now to secure financial transaction routing and prevent revenue leakage. |
| 4 | 2 | CVE-2026-111052 | Finance sector relevance; FOSSBilling handles invoicing, payment gateways, and transaction processing, making session persistence a direct threat to financial data integrity. | FOSSBilling session flaw lets attackers retain admin access even after password resets, threatening financial data and payment workflows in ISP and hosting environments. Patch to v0.8.8 immediately. |
| 4 | 2 | CVE-2026-119082 | Direct authentication bypass in a widely deployed WordPress passwordless/MFA plugin, compromising session management and account access for public-facing digital identity services. | A critical authentication flaw in a popular WordPress passwordless login plugin allows unauthenticated attackers to hijack admin sessions by intercepting OTPs. Organizations relying on WordPress for citizen-facing or enterprise identity services should verify plugin configurations and patch immediately to protect digital identity infrastructure. |
| 4 | 2 | CVE-2026-121840 | Authorization bypass in Quarkus/Keycloak impacts digital identity and access management (IdAM) platforms used in public sector and enterprise environments. | A critical authorization bypass in Quarkus and Keycloak could allow unauthenticated access to restricted endpoints. Organizations relying on these frameworks for digital identity and cloud-native infrastructure should review policy configurations and apply patches promptly. |
| 4 | 2 | CVE-2026-129747 | Impacts government-regulated critical infrastructure (energy, water, utilities) via unauthenticated RCE in widely deployed OT/SCADA platforms. | Unauthenticated RCE in industrial OT platforms poses a direct threat to national critical infrastructure. Operators of energy and water utilities must patch or segment networks immediately to prevent lateral movement and process manipulation. |
| 4 | 2 | CVE-2026-134908 | Hardcoded credential in SCADA/OT MQTT modules enables silent DoS of critical alarm systems, directly impacting government-regulated energy infrastructure and national grid operations. | A trivial hardcoded password in widely deployed SCADA/OT modules can silently halt critical energy grid alarms. For public infrastructure operators, this TIER 2 vulnerability underscores why network segmentation and rapid patching remain non-negotiable for national energy security. |
| 4 | 2 | CVE-2026-141544 | Digital Identity: Rate-limiting bypass in OTP authentication flows enables brute-force account takeover in web applications. | A TIER 2 vulnerability in Convex Auth allows attackers to bypass OTP rate limits and brute-force verification codes, risking account takeover for internet-facing web apps. Patch to v0.0.95+ or enforce 8+ digit codes to secure your identity flows. |
| 4 | 2 | CVE-2026-144056 | Directly impacts Digital Identity infrastructure via SAML/SSO authentication and session handling in widely deployed WordPress environments. | A TIER 2 PHP object injection in a popular SAML SSO plugin highlights the hidden risks in identity federation layers. Even with user-interaction barriers, compromised authentication gateways can lead to full system takeover—prompt patching and WAF rules are essential for public-facing portals. |
| 4 | 2 | CVE-2026-68542 | Finance sector: FOSSBilling payment processing vulnerability enables unauthenticated financial fraud and service activation via forged PayPal IPN callbacks. | Unpatched billing platforms face direct financial fraud risk as attackers exploit a logic flaw to forge PayPal payment notifications and activate services without paying. Patch to v0.8.4 or apply WAF rules immediately. |
| 4 | 2 | CVE-2026-77279 | Unauthenticated SSRF and local file read in OpenDJ LDAP directory service directly compromises core digital identity infrastructure and credential stores. | Core LDAP directories like OpenDJ anchor enterprise and public-sector identity management. This unauthenticated SSRF flaw in the DSMLv2 gateway enables internal pivoting and credential harvesting, underscoring why backend identity infrastructure requires the same rigorous hardening as public-facing IdPs. |
| 4 | 2 | CVE-2026-81874 | Cross-tenant authorization bypass in API key management middleware undermines multi-tenant access control and token scoping critical to digital public service API gateways. | A TIER 2 flaw in Express.js API middleware allows compromised admin tokens to bypass tenant boundaries, highlighting the critical need for strict token scoping and authorization checks in multi-tenant digital public infrastructure. |
| 3 | 2 | CVE-2026-141170 | General infrastructure: Actively exploited SSTI in a widely deployed enterprise CMS that underpins public-facing citizen and corporate digital portals. | A critical, actively exploited SSTI in Magnolia CMS (CVE-2026-141170) enables unauthenticated RCE on public-facing websites. Though it requires optional form/registration modules, its prevalence in enterprise and public-sector digital experiences demands immediate patching for DPI operators. |
| 3 | 2 | CVE-2026-150208 | Impacts NASA-AMMOS Bundle Security Library used in government space communications and research infrastructure, posing a DoS/RCE risk to DTN ground stations. | A heap corruption flaw in NASA’s Bundle Security Library could disrupt government space-ground communications and research networks. While requiring a specific crypto config, the vulnerability highlights the need for rigorous validation in specialized public-sector infrastructure. |
| 2 | 2 | CVE-2026-57592 | General infrastructure (enterprise video management) explicitly tied to government, finance, and healthcare facility deployments. | TIER 2 alert: Unauthenticated admin escalation in Hikvision HikCentral Professional threatens critical facility security across government and regulated sectors; enforce network segmentation and patch promptly. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-102288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-102347.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103925.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-105819.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110538.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-111049.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119676.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120972.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125936.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125937.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125938.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12603.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126983.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127925.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132225.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132226.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136494.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136498.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150006.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150007.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150008.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150016.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150025.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150026.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150030.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150085.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150086.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150128.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150129.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150135.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150136.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150137.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150203.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150204.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150264.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150266.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150310.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150311.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150312.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150313.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150314.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150315.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150316.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150317.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150319.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150320.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150321.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150322.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150325.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150326.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150328.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150329.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150330.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150331.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150332.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150333.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150334.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150335.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150336.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150338.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150339.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150340.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150341.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150342.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150344.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150345.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150346.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150347.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150348.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150350.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150351.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150352.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150354.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150359.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150361.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150441.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150442.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150494.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150496.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-57591.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-57593.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62366.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62962.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63347.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-68544.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-91031.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-73521.md` — heuristic TIER 3/4
