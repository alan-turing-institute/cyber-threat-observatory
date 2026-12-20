# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-20 03:15:29Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-18`
- **Included count:** 30

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-151236 | Core memory allocator for SSSD, FreeIPA, and Samba AD DC underpins public-sector and enterprise identity management and directory services. | A heap overflow in libtalloc threatens the backbone of open-source identity infrastructure. SSSD, FreeIPA, and Samba deployments face unauthenticated crash risks, demanding immediate patching for government and enterprise directories. |
| 5 | 2 | CVE-2026-155592 | Critical cross-tenant authorization bypass in ZITADEL IdAM platform directly compromises OIDC token security, SSO federation, and multi-tenant identity isolation (Digital Identity sector). | A critical flaw in ZITADEL allows attackers to hijack other tenants' OIDC projects and steal authentication tokens by default. For any organization relying on cloud-native IdAM or SSO, patching this cross-tenant bypass is urgent to protect identity boundaries. |
| 5 | 2 | CVE-2026-155593 | Digital Identity sector: Unauthenticated SAML endpoint in ZITADEL IdAM allows bulk user profile and admin enumeration, compromising identity data integrity. | ZITADEL's default SAML endpoint exposes user profiles and admin accounts without authentication, creating a high reconnaissance risk for identity providers. Patch to v4.20.8 or block the endpoint immediately to protect your digital identity infrastructure. |
| 5 | 2 | CVE-2026-155594 | Critical privilege escalation in ZITADEL IdAM platform breaks multi-tenant identity isolation and grants full instance admin control, directly impacting Digital Identity infrastructure. | A critical authorization flaw in ZITADEL allows low-privilege users to escalate to full IdP admin, threatening multi-tenant identity isolation and SSO/MFA services. Patching and strict role governance are essential for digital identity providers. |
| 5 | 2 | CVE-2026-155596 | Digital Identity sector: core IdAM/SSO platform flaw enabling cross-tenant role escalation and silent access removal, directly impacting authorization boundaries. | A TIER 2 flaw in ZITADEL allows authenticated users to bypass organizational boundaries and escalate roles across tenants. For DPI and regulated sectors relying on SSO and MFA, this underscores the critical need for strict IdAM patching and cross-tenant audit monitoring. |
| 5 | 2 | CVE-2026-155597 | Directly compromises Digital Identity infrastructure by enabling full user impersonation and authorization bypass in a core IAM/SSO platform. | A critical privilege escalation in ZITADEL allows organization admins to hijack any user identity on the instance, including instance administrators. For DPI and regulated sectors relying on open-source IAM/SSO, this underscores the urgent need to patch identity platforms and restrict public organization registration. |
| 5 | 2 | CVE-2026-155599 | Critical MFA bypass in VoidAuth IdP/SSO service undermines core authentication controls for digital identity and federated access. | Identity providers are the gatekeepers of digital public infrastructure. A critical flaw in VoidAuth allows attackers to bypass TOTP MFA via password-reset endpoints, highlighting the need for rigorous authentication logic validation in SSO and IdAM deployments. |
| 5 | 2 | CVE-2026-155626 | Core IdP/SSO flaw in GoTrue enables account takeover via OAuth/SAML login, directly impacting Digital Identity infrastructure. | A critical flaw in GoTrue allows attackers to hijack accounts when users log in via OAuth or SAML. Organizations relying on this open-source IdP for digital identity services should patch immediately or disable password grants. |
| 5 | 2 | CVE-2026-155668 | Directly impacts the Digital Identity sector by enabling cross-tenant session hijacking and token theft in an internet-facing SSO/identity access gateway. | A TIER 2 flaw in Pangolin SSO gateways allows low-privilege admins to hijack sessions and steal tokens across tenants via misconfigured DNS redirects. Patch to v1.27.2 or disable org creation to secure your identity perimeter. |
| 5 | 2 | CVE-2026-59108 | Directly impacts Estonia's national SSO platform, compromising citizen session data and e-government service availability (Digital Identity & Government sectors). | A path normalization flaw in Estonia’s national SSO gateway allows unauthenticated attackers to bypass access controls and extract citizen session data. Highlights the critical need for strict input validation and proxy hardening in public-facing identity infrastructure. |
| 4 | 2 | CVE-2026-108370 | Unauthenticated RCE in IBM TRIRIGA, a facilities management platform widely deployed across government and municipal infrastructure for civic asset tracking. | Critical unauthenticated RCE in IBM TRIRIGA poses a lateral movement risk for government and municipal networks managing public infrastructure. With no workarounds available, agencies relying on this ERP for facilities tracking must prioritize patching to 5.0.11+ and enforce strict internal segmentation. |
| 4 | 2 | CVE-2026-110515 | Strong Digital Identity relevance; bypasses ACLs in an internet-facing identity access gateway, threatening authorization controls and remote access services in regulated environments. | CVE-2026-110515 exposes a critical authorization bypass in Secomea GateManager, allowing low-privilege users to circumvent ACLs on identity access gateways. DPI operators should prioritize patching and enforce strict account controls to protect remote access infrastructure. |
| 4 | 2 | CVE-2026-128971 | High relevance to Digital Identity (eIDAS e-signatures) and Government/Finance sectors; unauthenticated RCE in internal trust-service microservice. | Unauthenticated RCE in a widely deployed e-signature platform highlights the risks of internal microservice exposure. Trust-service providers and public sector agencies must enforce strict network segmentation to protect digital identity workflows. |
| 4 | 2 | CVE-2026-138673 | Finance sector: unauthenticated bypass in e-commerce payment module enables direct transaction manipulation and PCI-DSS violations. | Critical TIER 2 flaw in PrestaShop's SanalPosPRO payment module allows unauthenticated attackers to bypass checkout security. Finance sector operators must patch immediately to prevent unauthorized transactions and regulatory breaches. |
| 4 | 1 | CVE-2026-149359 | TIER 1 perimeter bypass in WAAP gateways actively exploited in the wild, directly threatening the trust boundary of public-facing APIs and web applications across regulated sectors. | Active exploitation of a TIER 1 bypass in UBIKA WAAP gateways is letting encoded attacks slip past perimeter defenses. DPI operators must prioritize patching these edge controls to protect citizen-facing APIs and public digital services from direct compromise. |
| 4 | 2 | CVE-2026-152144 | Unauthenticated SQLi in DigiWin EasyFlow .NET, widely deployed across Taiwanese government and municipal agencies for workflow and identity/access management. | Unauthenticated SQL injection in DigiWin EasyFlow .NET poses a high risk to Taiwanese public sector deployments. Network segmentation and prompt patching are critical to prevent internal data breaches and lateral movement in government workflow systems. |
| 4 | 2 | CVE-2026-154219 | Unauthenticated HTTP/2 DoS in Eclipse GlassFish/Grizzly, a foundational Jakarta EE middleware explicitly deployed across government, finance, and healthcare public-facing services. | Foundational Java app servers like Eclipse GlassFish quietly power critical public and regulated services worldwide. This unauthenticated HTTP/2 DoS underscores why baseline middleware hardening and upstream rate-limiting are non-negotiable for DPI resilience. |
| 4 | 2 | CVE-2026-155439 | Foundational edge load balancer with unauthenticated DoS risk, explicitly tied to government, finance, and healthcare public-facing architectures. | HAProxy administrators enabling QUIC should patch immediately: a remote, unauthenticated DoS flaw can crash edge load balancers, disrupting public-facing services across government, finance, and healthcare. Disabling QUIC or upgrading mitigates the risk. |
| 4 | 2 | CVE-2026-155440 | Foundational edge load balancer flaw enabling trivial unauthenticated DoS, directly threatening availability of public-facing digital services across regulated sectors. | A single malformed HTTP/2 frame can crash HAProxy by default, taking down all proxied public services. For DPI operators, this TIER 2 flaw underscores the critical need to patch edge load balancers or disable HTTP/2 on untrusted frontends to maintain service continuity. |
| 4 | 2 | CVE-2026-155648 | RCE in Girder's large_image plugin threatens Healthcare and Government research infrastructure by compromising clinical imaging archives and sensitive research datasets. | Healthcare and research institutions relying on Girder for digital pathology and medical imaging archives should prioritize patching CVE-2026-155648. This authenticated RCE vulnerability could allow attackers to pivot into clinical networks and exfiltrate sensitive patient and research data. |
| 4 | 2 | CVE-2026-96621 | General infrastructure: Internet-facing email gateways are foundational to DPI, enabling critical government communications, financial alerts, healthcare notifications, and identity verification flows. | A public ReDoS flaw in Haraka mail servers can stall entire SMTP gateways with zero authentication, threatening the availability of critical email flows for government, finance, and healthcare. Patch to v1.4.2 or harden header limits to keep national digital communications resilient. |
| 3 | 2 | CVE-2026-135364 | Compromises certificate-based trust in LXD container management, a foundational infrastructure layer widely adopted in government cloud deployments. | Internal infrastructure trust isn't immune to token capture. This LXD flaw highlights why government and regulated cloud operators must enforce strict certificate validation and least-privilege token policies. |
| 3 | 1 | CVE-2026-155111 | TIER 1 actively exploited RCE in internet-facing enterprise UC platform supporting government and regulated sector communications. | Actively exploited, unauthenticated RCE in Mitel MiCollab’s internet-facing conferencing module demands immediate patching. Critical for government and enterprise IT teams relying on unified communications for secure remote operations. |
| 3 | 2 | CVE-2026-155112 | Actively exploited RCE in internet-facing enterprise UC platform explicitly tied to government, healthcare, and finance deployments. | A confirmed in-the-wild command injection flaw in Mitel MiCollab highlights the risks of internet-facing enterprise communications platforms. While authentication is required, regulated sectors relying on this infrastructure for collaboration should prioritize patching and hardening immediately. |
| 3 | 2 | CVE-2026-155121 | Unauthenticated RCE in internet-facing enterprise unified communications platform frequently deployed in government and financial sectors. | Critical unauthenticated RCE in Mitel MiCollab’s messaging component poses immediate risk to internet-facing enterprise and public-sector communications. Apply vendor hardening scripts and network segmentation now to protect directory and collaboration services. |
| 3 | 2 | CVE-2026-155181 | General infrastructure: Tier 2 root RCE on internet-facing business router/firewall critical to regulated enterprise and public sector network edges. | Authenticated root RCE in DrayTek Vigor2960 routers highlights the persistent risk to internet-facing edge infrastructure. Even with credential barriers, compromised admin access on Tier 2 network gear can bypass perimeter defenses across government, finance, and healthcare deployments. |
| 3 | 2 | CVE-2026-155183 | Critical command injection in internet-facing DrayTek Vigor2960 routers/firewalls, impacting general enterprise and public-sector network edge infrastructure. | Internet-facing firewalls and VPN gateways remain prime targets. This TIER 2 command injection in DrayTek Vigor2960 firmware highlights the persistent risk to network edge infrastructure, urging admins to enforce MFA and patch immediately. |
| 3 | 2 | CVE-2026-94553 | Impacts government and enterprise network monitoring infrastructure (nfdump/nfcapd), risking loss of critical network visibility and telemetry via unauthenticated DoS. | Network visibility is the backbone of secure public infrastructure. This TIER 2 flaw in nfdump’s flow collector can crash government and enterprise monitoring stacks with just two packets—patching and segmenting internal collectors is essential to maintain operational awareness. |
| 2 | 2 | CVE-2026-144443 | General infrastructure: Foundational Java framework for public-sector and enterprise web services/APIs, requiring patching to prevent unauthenticated DoS. | Public-sector and enterprise APIs built on Eclipse Vert.x face unauthenticated DoS risks from route-matching flaws. Patch to 4.5.38/5.2.5 or refactor multi-parameter routes to keep digital services available. |
| 2 | 2 | CVE-2026-146888 | General infrastructure: actively exploited, internet-facing enterprise unified communications platform with broad cross-sector deployment and CISA KEV listing. | Actively exploited RCE in Mitel MiCollab’s internet-facing conferencing service underscores the risk of unpatched enterprise communications infrastructure. Deploy vendor hardening scripts and restrict network access immediately while patching. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-102526.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-102528.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107374.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108369.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115335.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122033.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124675.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124676.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124677.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126688.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127164.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127165.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134911.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135362.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135366.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135371.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137925.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142106.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142704.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144184.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144287.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144764.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144838.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146833.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147838.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148688.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149239.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149935.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149937.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150035.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150089.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151678.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151697.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152128.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152143.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152146.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152147.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152148.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152150.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152680.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152683.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152748.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153031.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153033.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153034.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153038.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153040.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153047.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153049.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153050.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153051.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153053.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153054.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153055.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153056.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153057.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153059.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153060.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153061.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153831.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154210.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154258.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154404.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154405.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154579.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154625.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154903.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155240.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155261.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155490.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155510.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155595.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155627.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155649.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155650.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155651.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155664.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155669.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155670.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155673.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155682.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155687.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155688.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155706.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155710.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155712.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155716.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155718.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155722.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155749.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155760.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155808.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155809.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155893.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155906.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155919.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18088.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-78297.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-81183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-81184.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-81487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85754.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-94554.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-94555.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95802.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95803.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-97700.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-153052.md` — heuristic TIER 3/4
