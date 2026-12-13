# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-13 02:00:12Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-09`
- **Included count:** 32

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-123423 | MFA bypass in widely deployed open-source EHR system enables persistent API access to patient PHI, directly impacting healthcare digital infrastructure. | Healthcare systems relying on OpenEMR face critical MFA bypass risks that allow attackers to hijack OAuth2 sessions and access patient records. Patching internet-facing EHR portals is essential to protect clinical data and maintain trust in digital health infrastructure. |
| 5 | 2 | CVE-2026-133557 | Foundational DNS resolver RCE directly impacts government and enterprise digital infrastructure that underpins all regulated DPI sectors. | A critical RCE in Unbound’s DNS-over-QUIC processing threatens the foundational DNS infrastructure relied upon by governments and enterprises. While exploitation requires specific opt-in configurations, the network-reachable nature of this flaw demands immediate patching or DoQ disablement for national digital services. |
| 5 | 2 | CVE-2026-145480 | Core open-source identity provider (OAuth2/OIDC/SAML) with auth bypass and credential extraction via CQL injection, directly impacting digital identity infrastructure. | A TIER 2 flaw in the open-source Authorizer identity server allows unauthenticated attackers to bypass authentication and extract user credentials via CQL injection. While limited to Cassandra backends, it underscores the critical need to harden public-facing IdAM endpoints in digital public infrastructure. |
| 5 | 2 | CVE-2026-145717 | Critical unauthenticated RCE in F5 BIG-IP APM, a core IdAM gateway widely deployed in government and finance; added to CISA KEV with active exploitation. | F5 BIG-IP APM faces active exploitation via an unauthenticated RCE flaw, prompting a CISA KEV mandate. As a cornerstone of digital identity and remote access infrastructure, this Tier 2 vulnerability demands immediate mitigation for public sector and financial organizations. |
| 5 | 2 | CVE-2026-146404 | Core open-source IdAM server vulnerability enabling token theft and account takeover via open redirects, directly impacting digital identity and SSO ecosystems. | A critical open redirect in the popular Authorizer IdAM server exposes OAuth tokens and magic links to interception. Organizations relying on self-hosted identity providers must patch immediately to prevent mass account takeovers. |
| 5 | 2 | CVE-2026-148881 | Healthcare sector: Authenticated IDOR in widely deployed OpenEMR EHR allows cross-patient deletion of medical records and audit trails, impacting data integrity and HIPAA compliance. | Critical healthcare infrastructure alert: A Tier 2 IDOR in OpenEMR EHR systems lets authenticated users permanently delete patient records and audit trails. Healthcare providers must patch to v8.6.0 immediately to protect data integrity and maintain HIPAA compliance. |
| 5 | 2 | CVE-2026-148884 | Healthcare sector: IDOR in OpenEMR patient portal enables unauthorized access to Protected Health Information (PHI), triggering HIPAA compliance risks for clinics and hospitals. | Healthcare infrastructure alert: A Tier 2 IDOR flaw in OpenEMR's patient portal allows authenticated users to bypass authorization and access other patients' clinical data. Clinics and health systems should patch to 8.6.0 or disable the portal to protect PHI and maintain HIPAA compliance. |
| 5 | 2 | CVE-2026-148892 | Core Healthcare EHR vulnerability enabling mass PHI disclosure via patient portal IDOR, impacting HIPAA/GDPR compliance. | OpenEMR's patient portal IDOR (CVE-2026-148892) allows authenticated users to dump all clinical records, posing a severe HIPAA compliance risk for healthcare providers. Patch to v8.6.0 immediately to protect patient data. |
| 5 | 2 | CVE-2026-149138 | Critical unauthenticated account takeover in FortiAuthenticator IAM appliance directly threatens enterprise and public-sector digital identity infrastructure (SAML IdP, MFA, credential management). | A critical flaw in Fortinet FortiAuthenticator allows unauthenticated attackers to bypass password recovery and take over IAM accounts. For organizations relying on this appliance for SAML IdP and MFA, patching is urgent to protect core digital identity services. |
| 5 | 2 | CVE-2026-35511 | Core open-source IdAM/SSO server flaw enabling zero-click OAuth account takeover, directly impacting digital identity infrastructure and regulated enterprise authentication flows. | A critical authentication bypass in Authorizer, a widely deployed open-source IdP, allows attackers to hijack accounts via routine OAuth logins with zero user interaction. Organizations relying on self-hosted identity gateways for citizen or enterprise access should prioritize patching to v2.4.0-rc.16 immediately. |
| 5 | 2 | CVE-2026-64674 | Authorization bypass in enterprise key management and access control platform allows authenticated users to escalate privileges and manipulate vault roles/tokens, impacting Digital Identity infrastructure. | Enterprise key management systems are critical for digital identity, but a recent flaw in Cryptomator Hub lets authenticated users bypass council checks to seize vault admin rights. Patching is essential to protect zero-knowledge access controls and prevent unauthorized credential/token manipulation. |
| 4 | 2 | CVE-2026-0342 | Targets SAML authentication in PAN-OS, a core IdAM/SSO mechanism widely deployed in government and enterprise digital infrastructure. | Active exploitation of a SAML authentication flaw in Palo Alto firewalls threatens digital identity infrastructure. Organizations relying on federated SSO for public or enterprise services must patch immediately to prevent DoS and unauthorized internal access. |
| 4 | 2 | CVE-2026-122991 | Core cloud provisioning infrastructure (OpenStack Ironic) with unauthenticated RCE impact, explicitly supporting government and telecom cloud deployments. | Unauthenticated token leaks in OpenStack Ironic can lead to full bare-metal node compromise. While internal by design, this TIER 2 flaw demands immediate network segmentation and patching for government and telecom cloud operators relying on OpenStack infrastructure. |
| 4 | 2 | CVE-2026-128822 | RCE in a core Turkish e-government portal (e-BAP) enabling full compromise of citizen-facing public administration services. | A TIER 2 OS command injection in Turkey's national e-BAP portal highlights the persistent risks to internet-facing government infrastructure. Even with an authentication barrier, RCE in civic service platforms demands immediate patching to protect citizen data and public trust. |
| 4 | 2 | CVE-2026-131913 | Core DNS infrastructure vulnerability impacting availability for Digital Identity, Finance, Healthcare, and Government services relying on Unbound resolvers. | DNS resolvers like Unbound form the silent backbone of digital public infrastructure. This TIER 2 DoS vulnerability underscores why hardening non-default configurations is essential to maintain service availability across government, finance, and healthcare networks. |
| 4 | 2 | CVE-2026-140900 | Critical unauthenticated authorization bypass in HCL Commerce directly impacts Finance DPI by exposing payment processing, customer accounts, and transaction data on public-facing e-commerce infrastructure. | Enterprise e-commerce platforms handling payments and customer accounts are prime targets for unauthenticated authorization bypasses. This TIER 2 flaw in HCL Commerce underscores the need for strict server-side validation and WAF controls to protect financial transaction infrastructure from data breaches and admin takeover. |
| 4 | 2 | CVE-2026-143948 | Foundational Node.js runtime DoS impacts public-facing APIs and microservices across all DPI sectors (Identity, Finance, Healthcare, Government). | A single unauthenticated request can freeze Node.js event loops, taking down public-facing APIs and microservices. As a foundational runtime powering digital identity, finance, and government services, this TIER 2 DoS demands immediate patching to protect critical public infrastructure. |
| 4 | 2 | CVE-2026-147420 | TIER 2 HTTP request smuggling in foundational Netty library impacts Red Hat Keycloak (Digital Identity) and broad enterprise/government infrastructure, enabling bypass of authentication gateways. | A default-config HTTP request smuggling flaw in Netty (CVE-2026-147420) threatens identity platforms like Keycloak and enterprise gateways. Patch or adjust aggregator settings to prevent attackers from bypassing auth controls and poisoning request queues. |
| 4 | 2 | CVE-2026-147431 | Impacts Red Hat Keycloak and enterprise API gateways via authority confusion, bypassing access controls and routing in Digital Identity and general infrastructure deployments. | A TIER 2 flaw in Netty's HTTP/2 codec enables unauthenticated authority confusion, potentially bypassing access controls in critical IdAM platforms like Keycloak and enterprise API gateways. Patching is the only mitigation for this gateway-exposed vulnerability. |
| 4 | 2 | CVE-2026-147577 | Critical unauthenticated RCE in Fortinet security management platforms widely deployed across Government, Finance, and Healthcare sectors, with confirmed in-wild exploitation and CISA KEV listing. | Actively exploited RCE in FortiManager/FortiAnalyzer threatens the security backbone of regulated sectors. While typically internal, compromised management consoles can cascade to full network takeover—patch or restrict access immediately. |
| 4 | 2 | CVE-2026-148922 | TIER 2 SSRF in OpenEMR EHR system enables internal network probing and credential theft, directly impacting healthcare delivery infrastructure and patient data confidentiality. | Healthcare infrastructure alert: A TIER 2 SSRF in OpenEMR (CVE-2026-148922) allows authenticated users to leak API tokens and scan internal hospital networks via the FaxSMS module. Clinics should patch to 8.6.0 or disable the integration immediately. |
| 4 | 2 | CVE-2026-149077 | TIER 2 remote heap overflow in NASA JPL's ION-DTN stack directly impacts Government and defense space communications infrastructure. | A TIER 2 vulnerability in NASA JPL’s ION-DTN networking stack highlights how specialized space and defense communication protocols remain critical attack surfaces. Unauthenticated remote DoS risks underscore the need for rigorous input validation in government critical infrastructure. |
| 4 | 2 | CVE-2026-149133 | Foundational perimeter firewall vulnerability impacting national digital infrastructure availability, though mitigated by a disabled-by-default configuration. | A memory leak in Fortinet FortiOS could disrupt critical perimeter firewalls across public and regulated sectors, but default-disabled IKE-over-TLS settings provide a strong initial barrier. Patching or disabling the feature remains essential for national infrastructure resilience. |
| 4 | 2 | CVE-2026-83804 | Unauthenticated RCE in a public-facing VoIP billing platform directly impacts Finance sector operations and critical telecommunications infrastructure. | A critical unauthenticated RCE in MagnusBilling exposes internet-facing telecom billing systems to remote command execution, threatening financial transaction integrity and communication service continuity. Organizations relying on VoIP billing infrastructure should prioritize patching and restrict endpoint exposure immediately. |
| 3 | 2 | CVE-2026-123639 | General infrastructure runtime (Erlang/OTP) underpins telecom, finance, and government services; TLS handshake DoS impacts availability of regulated backend systems. | Erlang/OTP’s ssl library faces a high-impact DoS via malformed TLS chains, threatening backend availability for finance and government services relying on mTLS. Patch or lower handshake limits to protect critical infrastructure. |
| 3 | 2 | CVE-2026-133565 | Foundational Erlang OTP runtime underpins finance and government backend systems; integer overflow enables remote DoS or memory leak in network-facing nodes. | Erlang OTP powers critical telecom and financial backends—this Tier 2 integer overflow can crash VMs or leak memory if non-default packet limits are used. Patch or tighten socket configs to protect your infrastructure. |
| 3 | 2 | CVE-2026-142383 | TIER 2 CVSS 9.8 unauthenticated admin bypass on FortiWeb WAF; foundational security infrastructure critical for protecting regulated and public-facing web services. | Critical unauthenticated path traversal in FortiWeb management GUI (CVSS 9.8) risks full WAF compromise. While architecturally internal, this TIER 2 flaw highlights the necessity of strict network segmentation and rapid patching for all public-sector and regulated web infrastructure. |
| 3 | 2 | CVE-2026-143941 | Foundational Node.js runtime flaw impacting public-facing APIs and microservices across regulated sectors, though limited to specific HTTP/2 file-serving implementations. | A Tier 2 Node.js flaw could crash public-facing APIs and microservices via a simple HTTP/2 stream reset. While it requires a specific file-serving API, the broad use of Node.js in government and finance backends makes patching a priority for infrastructure resilience. |
| 3 | 2 | CVE-2026-147419 | Foundational Java networking library for API gateways and proxies deployed across enterprise and public-sector environments, enabling request smuggling and access control bypass. | HTTP request smuggling in Netty's core HTTP codec could bypass security controls in public-sector and enterprise API gateways. Patching is critical as no workarounds exist. |
| 3 | 2 | CVE-2026-147423 | Tier 2 remote DoS in Netty HTTP/2 library, a foundational Java networking component underpinning regulated sector deployments (finance, healthcare, government, identity) and Red Hat enterprise stacks. | A trivial, unauthenticated HTTP/2 DoS in Netty could take down public-facing Java services across finance, healthcare, and government sectors. Patching this foundational library is critical before attackers automate the exploit. |
| 3 | 2 | CVE-2026-149105 | Tier 2 missing authentication in Lakasir POS exposes unauthenticated access to sales ledgers and transactional pricing data, directly impacting retail finance operations. | Retail finance infrastructure isn't immune to silent data leaks: an unauthenticated flaw in Lakasir POS allows attackers to pull sales ledgers and supplier pricing without credentials. Even internally deployed POS systems need strict network segmentation and prompt patching to protect transactional data. |
| 3 | 2 | CVE-2026-149137 | Unauthenticated RCE in Fortinet security management and log aggregation appliances, which serve as foundational compliance and monitoring infrastructure for regulated DPI environments. | CVE-2026-149137 introduces unauthenticated RCE in FortiAnalyzer/FortiManager, threatening the security management backbone of regulated environments. Though internally deployed, compromise enables lateral movement and log tampering, making immediate patching and strict network segmentation critical for DPI resilience. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2024-58345.md` — heuristic TIER 3/4
- `TIER_3_CVE-2024-58346.md` — heuristic TIER 3/4
- `TIER_3_CVE-2024-58347.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0332.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0333.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0334.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0335.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0340.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0341.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-0343.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-116963.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123428.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124275.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126533.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129343.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129515.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129557.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130175.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136220.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136269.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137111.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137447.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142385.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142386.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142388.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143943.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144316.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144435.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147024.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147385.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147488.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147492.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147495.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147496.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147498.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147499.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147500.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147501.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147793.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147794.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147797.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147798.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147801.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147802.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147804.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147811.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147852.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147855.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147880.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147881.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147895.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147905.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147931.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147952.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147954.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147967.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147972.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147975.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147982.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147984.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147987.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148012.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148033.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148037.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148044.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148048.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148065.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148066.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148077.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148086.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148089.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148091.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148121.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148124.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148140.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148633.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148705.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148718.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148854.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148855.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148856.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148857.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148858.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148860.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148866.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148868.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148869.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148873.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148874.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148875.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148878.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148879.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148880.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148886.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148887.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148888.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148889.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148896.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148897.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148898.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148900.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148901.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148903.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148905.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148907.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148908.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148909.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148910.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148911.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148912.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148913.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148914.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148915.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148919.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148921.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148923.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148924.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148925.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148926.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148927.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148928.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148929.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148930.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148931.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148933.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148940.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148942.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148946.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148947.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148949.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149018.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149019.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149020.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149026.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149064.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149069.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149087.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149092.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149098.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149134.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149136.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149140.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16031.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21610.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21611.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21612.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21613.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21614.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47142.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-49273.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-52847.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-52881.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62358.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62944.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62980.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-62981.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63013.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63185.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63480.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-74246.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77510.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77511.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77512.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77513.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77566.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77624.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-81191.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-82400.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-82687.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-83802.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84401.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86525.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-87049.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-92148.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-92218.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95855.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95856.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95858.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-96631.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-149135.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-81857.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-82711.md` — heuristic TIER 3/4
