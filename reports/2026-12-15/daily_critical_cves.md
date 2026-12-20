# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-20 03:25:56Z
- **Reports folder:** `/root/cyberobs-backfill-20261210/reports/2026-12-15`
- **Included count:** 28

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-112206 | Critical unauthenticated DoS in Keycloak's PAR endpoint crashes JVM and takes down core Digital Identity authentication services. | Keycloak deployments face a trivial, unauthenticated DoS that can crash authentication services in under a minute. With no official workarounds, patching this TIER 2 vulnerability is urgent for any organization relying on open-source IdAM for public or enterprise access. |
| 5 | 2 | CVE-2026-114461 | TIER 2 logic flaw in Keycloak's WebAuthn authenticator enables silent identity swapping and MFA bypass, directly impacting Digital Identity infrastructure. | Keycloak administrators: A new TIER 2 vulnerability allows attackers to silently swap identities and bypass MFA during passwordless login flows. Patch your IdP immediately to protect national and enterprise digital identity ecosystems. |
| 5 | 2 | CVE-2026-127227 | Critical authentication bypass in Keycloak IdAM/SSO gateways enables session hijacking and admin takeover, directly impacting the Digital Identity sector. | Keycloak deployments face a critical session hijacking flaw that bypasses MFA and passwords for any local user, including admins. Public-facing IdP operators must patch immediately to protect digital identity infrastructure. |
| 5 | 2 | CVE-2026-127448 | Critical unauthenticated LDAP flaw in Oracle Internet Directory compromises core enterprise and government identity management infrastructure, enabling mass credential theft and lateral movement. | A critical, unauthenticated flaw in Oracle Internet Directory (CVE-2026-127448) could grant attackers full control over enterprise and government identity directories. While typically shielded by network segmentation, this TIER 2 vulnerability underscores the need for strict internal firewall rules and prompt patching to protect core IdAM infrastructure. |
| 5 | 2 | CVE-2026-127451 | Critical unauthenticated takeover of Oracle Internet Directory (LDAP) directly compromises enterprise identity stores and SSO integrations, posing severe lateral movement risks for Digital Identity infrastructure. | Enterprise identity stores are prime targets for lateral movement. This critical, unauthenticated flaw in Oracle Internet Directory (LDAP) could grant attackers full control over authentication systems, making immediate patching and network segmentation essential for Digital Identity infrastructure. |
| 5 | 2 | CVE-2026-127454 | Unauthenticated RCE in Oracle Internet Directory (LDAP) compromises core enterprise identity stores, directly threatening authentication and access control infrastructure for public-sector and regulated digital services. | A critical, unauthenticated RCE in Oracle Internet Directory highlights the hidden risks in internal identity infrastructure. Even behind firewalls, compromised LDAP servers can become pivot points for credential theft and lateral movement across government and enterprise networks. Prioritize segmentation and patching to protect your digital identity backbone. |
| 5 | 2 | CVE-2026-133222 | TIER 2 MFA bypass in Keycloak IdAM allows token exchange circumvention, directly impacting Digital Identity and SSO deployments. | Keycloak administrators: A TIER 2 flaw (CVE-2026-133222) enables MFA bypass via link-only IdP token exchange. Patch your IdAM gateways immediately to secure enterprise and citizen-facing SSO flows. |
| 5 | 2 | CVE-2026-133227 | Core IdAM platform (Keycloak) vulnerable to default-config account takeover via email misdirection, directly impacting digital identity and credential recovery workflows. | A default configuration in Keycloak could silently redirect password reset emails to attacker-controlled domains, enabling account takeover. For digital identity providers, enabling UTF-8 SMTP or patching is critical to protect citizen and enterprise credentials. |
| 5 | 2 | CVE-2026-133434 | Digital Identity: Bypasses token revocation in Keycloak client registration, risking secret exposure and IdAM config takeover. | Keycloak operators: a TIER 2 authentication bypass lets attackers reuse revoked tokens to steal client secrets and alter OAuth configurations. Apply vendor patches immediately to secure your identity provider endpoints. |
| 5 | 2 | CVE-2026-135100 | Foundational IdAM platform (Keycloak) vulnerability enabling full realm takeover, directly impacting digital identity authentication and authorization infrastructure. | Keycloak admins: a missing authorization check in the client registration endpoint could let attackers with `manage-clients` roles seize full realm control. Patch to 26.6.10+ to protect your digital identity infrastructure. |
| 5 | 2 | CVE-2026-135702 | Critical OAuth/OIDC authentication bypass in a widely used identity federation library, enabling account takeover in public-facing digital services across government, healthcare, and finance. | A critical flaw in a popular Apple Sign-In library allows attackers to hijack user accounts by forging email claims during OAuth callbacks. For DPI operators relying on federated identity, this underscores the need to validate signed tokens over untrusted callback parameters. |
| 5 | 2 | CVE-2026-152870 | Targets SAML 2.0 assertion decryption in federated identity/SSO flows, directly impacting Digital Identity infrastructure. | SAML is the backbone of enterprise and government SSO. This TIER 2 flaw in the popular gosaml2 library exposes padding oracle attacks that could decrypt user assertions and session tokens. Patching and enforcing signed responses is critical for identity providers and service providers alike. |
| 5 | 2 | CVE-2026-152871 | Critical SAML metadata signature wrapping flaw in python3-saml enables full authentication bypass, directly threatening federated identity (IdAM/SSO) foundations across government, finance, and healthcare sectors. | A critical flaw in the widely used python3-saml library allows attackers to bypass SSO authentication by forging IdP metadata. Organizations relying on federated identity for citizen, patient, or financial services should prioritize patching to prevent full account takeover. |
| 4 | 2 | CVE-2026-127137 | Foundational DDS middleware with unauthenticated network exploitability, explicitly tied to Healthcare, Government, and Finance critical infrastructure deployments. | Unauthenticated heap overflow in RTI Connext DDS middleware poses lateral movement risks across internal enterprise and OT networks. Critical for sectors relying on real-time data distribution, including healthcare devices, defense systems, and high-frequency trading platforms. |
| 4 | 2 | CVE-2026-127432 | Unauthenticated data manipulation in Oracle Fusion Middleware, a foundational integration platform widely deployed in Finance and Government digital infrastructure for payment processing and citizen service portals. | Unauthenticated SOAP flaws in enterprise middleware can silently corrupt critical data flows. For Finance and Government systems relying on Oracle Fusion Middleware, patching and strict API gateway controls are essential to protect payment and citizen service integrations. |
| 4 | 2 | CVE-2026-127507 | Unauthenticated RCE in Oracle Database XDB threatens core Finance and Government backend systems, with active wild scanning targeting critical national infrastructure deployments. | Oracle Database’s default-enabled XDB component is under active wild scanning for a pre-auth RCE that grants full OS command execution. Finance and government sectors relying on Oracle backends must immediately restrict TCP 1521 access and patch to protect critical transaction and citizen data systems. |
| 4 | 2 | CVE-2026-127510 | Unauthenticated data exposure in Oracle Financial Services Enterprise Case Management directly impacts financial institutions' fraud and compliance operations. | Financial institutions using Oracle's Enterprise Case Management must patch immediately: a Tier 2 flaw allows unauthenticated access to critical fraud and compliance data over internal networks. |
| 4 | 2 | CVE-2026-146736 | Healthcare sector: SQLi in a WordPress EHR/clinic management plugin exposes patient records and clinical workflows. | Unauthenticated SQL injection in a widely used WordPress clinic management plugin threatens patient privacy and healthcare data integrity. Healthcare providers should patch KiviCare immediately to prevent sensitive record exfiltration. |
| 4 | 2 | CVE-2026-147407 | Foundational Java networking library (Netty) with TLS certificate validation bypass impacting enterprise and regulated sector deployments (Finance, Government, Healthcare). | A TIER 2 vulnerability in Netty’s TLS trust validation could enable MitM attacks across enterprise and regulated services. Patching or switching certificate bundle formats is critical for Finance, Government, and Healthcare infrastructure relying on Java-based gateways. |
| 4 | 2 | CVE-2026-147451 | Authentication bypass in ISP management portals circumvents 2FA and IP restrictions, directly impacting Digital Identity and Finance sectors. | IPv6 misconfigurations can silently bypass 2FA and IP allow-lists in public-facing ISP portals. Ensure dual-stack validation is enforced to protect critical billing and identity workflows. |
| 3 | 2 | CVE-2026-127566 | TIER 2 unauthenticated data compromise in Oracle BI EE, a foundational analytics platform explicitly tied to Finance, Healthcare, and Government reporting deployments. | Enterprise analytics platforms underpin critical reporting in regulated sectors. This TIER 2 flaw in Oracle BI EE allows unauthenticated internal data access, underscoring the need for strict network segmentation and timely patching in Finance, Healthcare, and Government environments. |
| 3 | 2 | CVE-2026-138254 | General infrastructure CMS explicitly tied to government, healthcare, and finance deployments; unauthenticated SSTI enables info disclosure and file deletion on public-facing forms. | Public-facing TYPO3 forms are vulnerable to unauthenticated SSTI, risking credential leaks and file deletion across government, healthcare, and finance deployments. Patch immediately or restrict finisher configurations. |
| 3 | 2 | CVE-2026-139850 | General infrastructure risk: JWT parsing flaw in Red Hat Edge Manager enables privilege escalation and RCE on enrolled edge devices, impacting civic and industrial fleet management deployments. | Edge fleet management platforms are critical to modern digital infrastructure, but a JWT parsing flaw in Red Hat Edge Manager could let attackers hijack entire device fleets. Patching and strict API segmentation are essential to protect civic and industrial edge deployments from administrative takeover. |
| 3 | 2 | CVE-2026-147410 | Foundational Java networking stack (Netty) DoS disrupts public-facing enterprise and public-sector web services and APIs. | A ready-to-exploit DoS in Netty’s kqueue transport can exhaust file descriptors on macOS/BSD servers, disrupting public-facing Java APIs and microservices. Patch to 4.2.22.Final or switch to NIO transport to protect critical infrastructure. |
| 3 | 2 | CVE-2026-147424 | Foundational Java networking library (Netty) underpins critical DPI stacks like Keycloak (Digital Identity) and Kafka (Finance/Government), making this memory corruption risk relevant to regulated backend services. | Netty’s default allocator shields most deployments, but custom configurations in identity and data pipeline backends could expose critical DPI services to JVM crashes or RCE. Patching and allocator audits are essential for infrastructure resilience. |
| 3 | 2 | CVE-2026-151937 | Unauthenticated RCE in widely deployed edge routers threatens perimeter security for public sector and regulated enterprise networks. | Unauthenticated RCE in DrayTek Vigor edge routers (CVE-2026-151937) poses a critical perimeter risk for public and regulated networks. With a public PoC and internet-exposed defaults, DPI operators should prioritize firmware upgrades to protect citizen-facing and enterprise services. |
| 3 | 2 | CVE-2026-152629 | TIER 2 authorization bypass in PowerDNS-Admin enables cross-zone DNS manipulation, impacting foundational naming infrastructure critical to all regulated public and enterprise services. | DNS management interfaces are often internet-facing for automation, but a path traversal flaw in PowerDNS-Admin lets scoped API keys hijack or delete unrelated zones. Patching is critical for any organization relying on DNS for public or regulated services. |
| 2 | 2 | CVE-2026-127438 | TIER 2 unauthenticated RCE in Oracle MFT, a general infrastructure middleware that processes regulated data for Finance, Healthcare, and Government B2B exchanges. | Unauthenticated RCE (CVSS 9.8) in Oracle Managed File Transfer highlights the risk to foundational data-exchange infrastructure. While sector-agnostic, MFT servers routinely handle regulated financial, healthcare, and government data, making immediate patching and network hardening critical for DPI-adjacent environments. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-10541.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107110.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107111.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-111423.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114922.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114936.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115818.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119380.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127241.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127430.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127434.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127435.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127437.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127440.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127442.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127443.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127444.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127445.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127446.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127449.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127450.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127452.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127453.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127455.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127456.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127457.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127458.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127459.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127460.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127461.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127462.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127463.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127468.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127470.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127471.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127482.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127484.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127489.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127492.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127505.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127506.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127508.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127511.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127512.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127513.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127514.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127520.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127521.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127523.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127524.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127525.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127527.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127528.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127529.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127530.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127531.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127532.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127533.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127534.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127536.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127537.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127539.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127540.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127541.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127542.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127543.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127544.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127551.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127572.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127582.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127583.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128848.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133431.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133468.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133564.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138268.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138658.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138659.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138660.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139814.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140285.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140311.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141189.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142554.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144713.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144714.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145711.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146956.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147147.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147409.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147450.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148591.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149352.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149849.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149891.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149915.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150196.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150197.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150230.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150269.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150476.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150478.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150479.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150480.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150482.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150484.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150588.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151234.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151562.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151564.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151699.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152067.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152115.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152137.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152155.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152213.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152636.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152684.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152697.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152749.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152760.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152804.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152863.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152864.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152868.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152877.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152917.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152937.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152944.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152945.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152946.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152948.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152949.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152952.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152962.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152963.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152967.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152968.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152975.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152976.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152977.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153073.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153078.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153083.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18455.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18456.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18475.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19850.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-58221.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67464.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-73681.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75787.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75788.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75790.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77126.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77284.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77629.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84262.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84263.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84264.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86598.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86599.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-92898.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-92901.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-92902.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-97861.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-137717.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-92900.md` — heuristic TIER 3/4
