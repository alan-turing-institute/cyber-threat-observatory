# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-11 21:44:28Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-08`
- **Included count:** 95

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-110796 | Critical authentication bypass in ZITADEL IdP enables full account takeover via malicious passkey enrollment, directly impacting Digital Identity infrastructure. | A critical flaw in the open-source ZITADEL identity provider allows attackers to bypass MFA and passwords by enrolling malicious passkeys during login. Organizations relying on ZITADEL for SSO and digital identity must patch immediately to prevent widespread account takeovers. |
| 5 | 2 | CVE-2026-110801 | Critical authentication bypass in a core IdP platform enabling silent account takeover, directly impacting Digital Identity infrastructure and SSO/OIDC deployments. | A critical authentication bypass in ZITADEL’s Login V1 UI allows attackers to silently hijack accounts bound to external IdPs, posing a direct threat to enterprise and public-sector identity infrastructure. Organizations relying on OIDC/SAML SSO should verify Login V2 migration and disable manual external account creation immediately. |
| 5 | 2 | CVE-2026-118158 | Unauthenticated RCE in Microsoft Exchange Server directly impacts Government, Finance, Healthcare, and Digital Identity sectors as a foundational, internet-exposed communication and identity-integrated platform. | Critical unauthenticated RCE in Microsoft Exchange Server demands immediate patching for public sector and regulated enterprises. As a foundational platform for government communications, healthcare data, and financial operations, this TIER 2 flaw underscores the urgent need to secure internet-facing email gateways and integrated identity services. |
| 5 | 1 | CVE-2026-129245 | Critical authentication bypass in GeoServer, a foundational platform for national mapping agencies and public-sector geospatial data services, actively exploited in the wild. | GeoServer, a cornerstone of government and civic geospatial infrastructure, faces active exploitation via a default authentication bypass. Public-sector GIS deployments must patch immediately to prevent unauthenticated administrative takeover and chained RCE. |
| 5 | 2 | CVE-2026-130196 | Foundational enterprise collaboration platform (SharePoint) with unauthenticated RCE, critically impacting Government, Healthcare, Finance, and Digital Identity sectors relying on it for portals and document management. | Unauthenticated RCE in Microsoft SharePoint (CVE-2026-130196) poses a critical risk to national digital infrastructure. With zero exploitation barriers and widespread use across government, healthcare, and finance portals, immediate patching is essential to prevent full server compromise and data exfiltration. |
| 5 | 2 | CVE-2026-132566 | Core Windows Kerberos/Active Directory vulnerability enabling unauthenticated RCE, directly impacting Digital Identity infrastructure across government, finance, and healthcare sectors. | A critical, unauthenticated RCE in Windows Kerberos (CVE-2026-132566) threatens the backbone of enterprise and public-sector identity management. With no wild exploitation yet, now is the time to patch domain controllers and harden internal network segmentation before attackers weaponize this TIER 2 threat. |
| 5 | 2 | CVE-2026-132572 | Unauthenticated RCE in internet-facing Microsoft Exchange directly impacts government agencies and digital identity workflows by compromising core email, authentication, and Active Directory integration. | Unauthenticated remote code execution in Microsoft Exchange poses a critical risk to government and enterprise digital identity infrastructure. With default internet exposure and deep Active Directory ties, patching this TIER 2 vulnerability is essential to protect public sector communications and authentication workflows. |
| 5 | 2 | CVE-2026-133289 | Unauthenticated DoS targeting ASP.NET Core Identity's Unicode normalization disrupts authentication endpoints widely deployed in government, finance, and healthcare digital infrastructure. | A TIER 2 DoS flaw in ASP.NET Core Identity allows attackers to exhaust CPU resources on public-facing login and registration endpoints without authentication. Organizations running civic, banking, or healthcare portals on .NET should prioritize patching or deploy rate-limiting to protect critical identity services. |
| 5 | 2 | CVE-2026-142372 | Critical authentication bypass in a widely used OAuth2/OIDC library enables session hijacking, directly impacting Digital Identity infrastructure and public-facing access controls. | A critical flaw in a popular OAuth2/OIDC authentication library allows attackers to hijack user sessions by exploiting fallback registration logic. Organizations relying on this stack for digital identity and SSO must patch immediately to prevent account takeovers. |
| 5 | 1 | CVE-2026-142748 | Foundational .NET Framework runtime underpins critical public-sector and regulated enterprise web services; unauthenticated RCE actively exploited and added to CISA KEV. | Critical, actively exploited RCE in Microsoft’s .NET Framework (“NemesIIS”) threatens internet-facing government and enterprise portals. With no effective interim mitigations for on-premises IIS, immediate patching is essential to protect critical digital public infrastructure. |
| 5 | 2 | CVE-2026-145700 | Critical unauthenticated RCE in Microsoft Tunnel VPN Gateway, a foundational secure access and Conditional Access component widely deployed across government, healthcare, and finance to enforce digital identity and device compliance. | A critical, unauthenticated RCE in Microsoft’s Tunnel VPN Gateway threatens the secure access perimeter for thousands of regulated organizations. With no user interaction required, this TIER 2 flaw underscores the urgent need to patch identity-governed network bridges before threat actors weaponize them. |
| 5 | 2 | CVE-2026-146765 | Government sector relevance; RCE in hosted SaaS used by law enforcement and public safety agencies for license plate tracking and legal data. | CVE-2026-146765 highlights risks in public safety SaaS, where an authenticated OS command injection in Flock Safety's platform could have exposed cross-agency license plate and legal data. Though patched, this TIER 2 flaw underscores the critical need for strict permission auditing and credential hygiene in government-facing digital infrastructure. |
| 5 | 2 | CVE-2026-146773 | Authentication bypass in a law enforcement SaaS platform compromises investigator accounts and sensitive public safety data, directly impacting Government and Digital Identity sectors. | A TIER 2 authentication flaw in Flock Nova allowed account takeover via email collision, exposing sensitive law enforcement investigative data. While server-side patched, it underscores the critical need for robust identity binding in government-facing SaaS platforms. |
| 5 | 2 | CVE-2026-147665 | TIER 2 DNSSEC validation bypass in Hickory DNS undermines foundational name resolution integrity, directly impacting government services, financial routing, and digital identity systems. | DNSSEC isn't just a technical checkbox—it's the bedrock of trust for government portals and financial routing. This TIER 2 bypass in Hickory DNS shows why patching core naming infrastructure is non-negotiable for DPI resilience. |
| 4 | 2 | CVE-2026-113473 | Unauthenticated SQLi in OT building automation modules deployed across Government utilities, Healthcare campuses, and Finance data centers, risking critical infrastructure control. | Critical infrastructure operators should prioritize patching METZ CONNECT EWIO2 modules (CVE-2026-113473), as an unauthenticated SQL injection could grant full control over building automation systems in hospitals, utilities, and data centers. Network segmentation remains a vital compensating control until firmware v3.0.0 is deployed. |
| 4 | 2 | CVE-2026-120701 | Unauthenticated SSRF in GeoServer, a widely deployed platform for government geospatial mapping, land registries, and emergency response systems. | Public-facing geospatial servers are prime targets for network reconnaissance. This unauthenticated SSRF in GeoServer highlights the need for strict WPS process controls and outbound traffic filtering in government and civic infrastructure deployments. |
| 4 | 2 | CVE-2026-120704 | Foundational GIS infrastructure widely deployed by government agencies for public mapping, land registry, and emergency response systems. | GeoServer RCE via JDBC config highlights the risks of exposed admin consoles in critical government GIS infrastructure. Patching and restricting admin access are vital for protecting public mapping and land registry services. |
| 4 | 2 | CVE-2026-120707 | TIER 2 vulnerability in GeoServer's GeoFence extension enables unauthenticated bypass of IP controls, directly impacting government GIS portals and civic geospatial data services. | Confirmed in-the-wild exploitation of a GeoServer flaw is exposing protected geospatial datasets by spoofing proxy headers. Public-sector GIS portals and civic data platforms should prioritize patching or harden reverse proxies to prevent unauthorized map layer scraping. |
| 4 | 2 | CVE-2026-120708 | TIER 2 access control bypass in GeoServer's ACL module exposes sensitive geospatial data, directly impacting Government land registries, infrastructure mapping, and public utility systems. | Geospatial platforms like GeoServer are critical for government land registries and infrastructure mapping. This TIER 2 header spoofing flaw bypasses IP-based access controls, risking exposure of sensitive public data. Ensure reverse proxies sanitize X-Forwarded-For headers and patch to 2.27.7+. |
| 4 | 2 | CVE-2026-122199 | TIER 2 RCE in Windows RRAS impacts foundational remote access and routing infrastructure critical to Government and public-sector networks. | Windows RRAS RCE (CVE-2026-122199) highlights the persistent risk in foundational remote access infrastructure. Government and enterprise networks relying on RRAS for VPN/routing should prioritize patching and network segmentation to protect critical public services. |
| 4 | 2 | CVE-2026-122202 | TIER 2 Windows LSA use-after-free enables RCE and credential theft, directly impacting Digital Identity and General Infrastructure authentication workflows in enterprise and government environments. | Windows LSA vulnerabilities remain a critical threat to digital identity infrastructure. CVE-2026-122202 highlights the need for strict credential hygiene and network segmentation to protect government and enterprise authentication systems. |
| 4 | 2 | CVE-2026-122217 | Foundational hypervisor flaw impacting enterprise and government virtualization infrastructure, enabling unauthenticated network privilege escalation and potential VM escape. | A TIER 2 flaw in Microsoft Hyper-V underscores the risk to foundational DPI infrastructure: unauthenticated network privilege escalation on internal hypervisors can enable full host compromise and VM escape. Regulated and government environments must prioritize patching and strict network segmentation to limit lateral movement. |
| 4 | 2 | CVE-2026-122277 | Foundational hypervisor vulnerability impacting enterprise virtualization across government, finance, and healthcare sectors; enables guest-to-host escape and full infrastructure compromise. | A TIER 2 Hyper-V escape flaw highlights the critical need for strict network segmentation and rapid patching in virtualized DPI environments. Even internal-only hypervisor vulnerabilities can cascade into full infrastructure compromise if guest boundaries are breached. |
| 4 | 2 | CVE-2026-122851 | Foundational Windows DNS vulnerability with unauthenticated RCE, explicitly critical to government, finance, healthcare, and digital identity operations. | Unauthenticated RCE in Windows DNS (CVE-2026-122851) poses a systemic risk to public and regulated services. As DNS underpins digital identity, healthcare, finance, and government operations, prompt patching and network segmentation are critical for DPI resilience. |
| 4 | 2 | CVE-2026-122899 | Foundational Windows OS RCE vulnerability underpinning government, finance, healthcare, and identity infrastructure deployments. | Windows Search RCE (CVE-2026-122899) targets the core OS layer powering critical public and regulated services. While user interaction is required, timely patching remains essential for DPI environments relying on Windows Server and endpoints. |
| 4 | 2 | CVE-2026-122907 | General infrastructure vulnerability in Windows OS explicitly tied to government and enterprise IT stacks, requiring coordinated patching. | Windows Shell RCE (CVE-2026-122907) demands immediate attention for government and enterprise IT teams. While user interaction is required, the network-based vector and widespread deployment make patching critical for protecting public and regulated infrastructure. |
| 4 | 2 | CVE-2026-125133 | Core enterprise collaboration platform with RCE via SQLi, explicitly deployed across Government, Finance, and Healthcare intranets and extranets. | Microsoft SharePoint Server faces a high-impact SQL injection flaw (CVE-2026-125133) enabling remote code execution. While authentication is required, the vulnerability poses a significant risk to government, healthcare, and financial intranets/extranets relying on SharePoint for collaboration and citizen services. Prioritize patching for public-facing instances. |
| 4 | 2 | CVE-2026-125548 | Unauthenticated RCE in Windows POS subsystem directly impacts retail payment processing and transaction handling infrastructure (Finance sector). | Retail and finance infrastructure faces a silent threat: an unauthenticated RCE in Windows POS systems enables rapid lateral movement across internal payment networks. Patching and network segmentation are critical to protect transaction data and backend financial services. |
| 4 | 2 | CVE-2026-125570 | Critical unauthenticated RCE in Windows OpenSSH, a foundational remote administration stack widely deployed across public-sector and enterprise IT infrastructure. | Critical unauthenticated RCE in Windows OpenSSH demands immediate attention for public-sector and enterprise IT teams. While optional, its widespread use for secure remote administration makes patching and network segmentation essential to protect government and regulated infrastructure. |
| 4 | 2 | CVE-2026-128008 | Foundational web server (IIS) hosting public-facing citizen, government, and enterprise services; unauthenticated RCE directly threatens DPI endpoint availability and integrity. | Unauthenticated RCE in Microsoft IIS (CVE-2026-128008) poses a direct threat to public-facing digital services. While no wild exploits exist yet, the default internet exposure of IIS endpoints makes patching and WAF filtering critical for protecting citizen-facing and enterprise web infrastructure. |
| 4 | 2 | CVE-2026-128183 | General infrastructure (Microsoft IIS) explicitly linked to Digital Identity, Healthcare, Finance, and Government deployments; TIER 2 authenticated tampering risk. | CVE-2026-128183 in Microsoft IIS (TIER 2) highlights the need for strict access controls in DPI web servers. Even with an authentication barrier, improper authorization flaws risk tampering with critical services across government, finance, and healthcare sectors. |
| 4 | 2 | CVE-2026-129242 | High relevance to Government and General Infrastructure; GeoServer is a core component of civic geospatial infrastructure and public-sector mapping services. | GeoServer, a staple of government and municipal geospatial infrastructure, faces a Tier 2 deserialization flaw actively exploited in the wild. While it requires admin access, its role in civic mapping and utilities makes patching and network segmentation critical for public-sector resilience. |
| 4 | 2 | CVE-2026-129293 | Widely deployed by government agencies for public GIS, land registry, and emergency response mapping; admin session hijack compromises critical civic infrastructure services. | GeoServer powers critical government GIS and land registry platforms worldwide. This stored XSS flaw allows attackers to hijack admin sessions and seize full control of public-facing geospatial services—patching is essential for civic infrastructure resilience. |
| 4 | 2 | CVE-2026-130187 | Foundational enterprise productivity stack (Microsoft Office/365) with RCE risk, explicitly noted as deployed across Government, Finance, Healthcare, and Identity sectors. | Microsoft Office Excel RCE (CVE-2026-130187) highlights the persistent risk of document-based attacks in regulated environments. While user interaction is required, the broad deployment across government, finance, and healthcare makes patching and enforcing Protected View critical for DPI resilience. |
| 4 | 2 | CVE-2026-130205 | General enterprise productivity infrastructure explicitly tied to government, healthcare, and finance operations; RCE in widely deployed Excel requires coordinated patching across regulated sectors. | Microsoft Excel RCE (CVE-2026-130205) highlights the persistent risk of document-based attacks in regulated environments. While user interaction is required, the widespread deployment across government, healthcare, and finance makes timely patching and Safe Attachments enforcement critical for DPI resilience. |
| 4 | 2 | CVE-2026-131664 | Critical unauthenticated RCE in Microsoft Exchange Online, a foundational general infrastructure platform widely adopted by government and finance sectors for enterprise communications. | A critical, zero-authentication remote code execution flaw in Microsoft Exchange Online threatens the foundational email infrastructure of government agencies and regulated enterprises. With no customer-side mitigations available, DPI operators must prioritize vendor patch tracking and gateway anomaly monitoring. |
| 4 | 2 | CVE-2026-132575 | Unauthenticated RCE in Microsoft Exchange Server, a core communication platform ubiquitously deployed across government, finance, and healthcare digital infrastructure. | Unauthenticated remote code execution in Microsoft Exchange Server poses a critical risk to government and financial sector communications. With default public-facing exposure and no required user interaction, organizations must prioritize the December 2026 patch to protect core enterprise infrastructure. |
| 4 | 2 | CVE-2026-134143 | Authenticated RCE in Microsoft Dynamics 365, a foundational ERP/CRM platform widely deployed across Finance, Government, and Healthcare sectors for core operational workflows. | Microsoft Dynamics 365 remains a critical backbone for finance, government, and healthcare operations. This authenticated RCE flaw underscores the need for strict access controls and timely patching to protect core enterprise workflows from lateral movement and data exfiltration. |
| 4 | 2 | CVE-2026-135332 | Core Windows endpoint security component with SYSTEM-level RCE, explicitly tied to government and critical infrastructure deployments. | A critical, unauthenticated RCE in Windows Defender (CVE-2026-135332) poses a severe lateral movement risk for government and enterprise networks. While internal by default, its SYSTEM-level impact makes patching urgent for any regulated infrastructure relying on Windows endpoints. |
| 4 | 2 | CVE-2026-135352 | Critical unauthenticated RCE in default-enabled Windows/.NET QUIC stack, impacting foundational infrastructure across all regulated sectors. | Unauthenticated remote code execution in Microsoft's default QUIC transport stack poses a systemic risk to government, finance, and healthcare infrastructure. Patching Windows and .NET runtimes is urgent to secure internet-facing public services. |
| 4 | 2 | CVE-2026-135353 | Foundational Windows OS/Server vulnerability enabling unauthenticated network RCE, impacting all regulated sectors relying on Microsoft infrastructure. | Critical Windows OLE flaw (CVE-2026-135353) allows unauthenticated remote code execution across Windows 10/11 and Server. While no wild exploitation is confirmed yet, its zero-auth network reachability makes it a high-priority patch for any government, healthcare, or financial infrastructure running Microsoft stacks. |
| 4 | 2 | CVE-2026-136561 | Unauthenticated RCE in SharePoint Online, a general infrastructure platform explicitly deployed across Government, Finance, and Healthcare sectors for critical document management and collaboration. | Critical unauthenticated RCE in Microsoft SharePoint Online poses a direct risk to Government, Finance, and Healthcare tenants relying on the platform for secure collaboration. With no customer-side mitigations available, organizations must monitor vendor patching cycles and tighten external sharing policies immediately. |
| 4 | 2 | CVE-2026-139920 | SSRF in Microsoft Teams SDK impacts Government, Finance, and Healthcare integrations by enabling authenticated attackers to probe internal networks and exfiltrate data. | Microsoft Teams SDK SSRF (CVE-2026-139920) poses a Tier 2 risk to regulated sectors. While requiring authentication, the vulnerability allows internal network probing and data leakage across Government, Finance, and Healthcare integrations. Patch to v1.7.5+ and enforce egress filtering. |
| 4 | 2 | CVE-2026-141500 | Critical XXE/RCE in Adobe Experience Manager, a general infrastructure platform explicitly deployed across Government, Finance, and Healthcare for public-facing digital services. | Public-facing digital experience platforms like Adobe AEM underpin critical government and financial services. This TIER 2 XXE vulnerability underscores the importance of strict XML parsing controls and WAF rules to safeguard citizen-facing portals from remote code execution. |
| 4 | 2 | CVE-2026-142511 | TIER 2 unauthenticated credential store flaw in WatchGuard System Manager, a network management tool explicitly noted for government and critical infrastructure deployments. | Internal network security managers are prime targets: CVE-2026-142511 allows unauthenticated access to WatchGuard System Manager credential stores, posing a severe lateral movement risk for government and critical infrastructure networks. Patch to 2026.5 and enforce strict management VLAN segmentation. |
| 4 | 2 | CVE-2026-142747 | Unauthenticated RCE in Windows DNS underpins critical services across Government, Finance, and Digital Identity sectors, enabling domain controller takeover and lateral movement in regulated environments. | A TIER 2 unauthenticated RCE in Windows DNS poses a systemic risk to Government, Finance, and Identity infrastructure by enabling silent domain controller compromise. Immediate patching and DNS traffic filtering are essential to safeguard foundational DPI services. |
| 4 | 2 | CVE-2026-145705 | Foundational Windows web server stack (IIS/HTTP.sys) explicitly underpins Government, Finance, and Healthcare public portals, with unauthenticated RCE potential via credential theft. | Unauthenticated kernel memory leaks in IIS could expose ASP.NET credentials across public-facing Government, Finance, and Healthcare portals. Patch Windows HTTP.sys immediately or restrict to HTTP/1.1 to block this mass-exploitable vector. |
| 4 | 2 | CVE-2026-146763 | Cross-tenant administrative privilege escalation in a SaaS platform widely deployed by municipal governments and public safety agencies, threatening civic surveillance data integrity. | A critical cross-tenant authorization flaw in a major public safety SaaS platform exposed how municipal surveillance data could be compromised across government tenants. Though patched server-side, it underscores the need for rigorous multi-tenant isolation in civic digital infrastructure. |
| 4 | 2 | CVE-2026-146764 | Critical IAM/authorization flaw in a widely deployed public safety SaaS platform, enabling cross-tenant privilege escalation for Government and Digital Identity operations. | A critical authorization flaw in Flock Safety’s hosted platform could have allowed cross-tenant privilege escalation across municipal and federal public safety networks. While already patched server-side, it underscores the ongoing risk of broken access control in government-facing SaaS identity management. |
| 4 | 2 | CVE-2026-146769 | Unauthenticated DoS on a government/public safety SaaS platform delays critical access revocations and role changes, impacting public sector IAM and operational continuity. | Public safety agencies relying on SaaS platforms face hidden IAM risks: an unauthenticated DoS flaw in Flock Safety delayed critical access revocations, highlighting the need for robust rate-limiting in government cloud services. |
| 4 | 2 | CVE-2026-146775 | Government sector relevance; authorization bypass in SaaS platform used by public safety agencies to export location history. | CVE-2026-146775 highlights authorization risks in government-facing SaaS tools. Flock Nova, used by public safety agencies, allowed unauthorized location data exports, underscoring the need for strict RBAC in critical infrastructure platforms. |
| 4 | 2 | CVE-2026-146996 | Critical SQLi in MISP, a foundational threat intelligence platform widely deployed by national CERTs and government cyber defense agencies. | A critical SQL injection in MISP (CVE-2026-146996) threatens the integrity of national CERTs and government threat-sharing networks. Patching is urgent to prevent cross-tenant data breaches in public-sector security infrastructure. |
| 4 | 2 | CVE-2026-146998 | Critical unauthenticated RCE in MISP, a foundational threat intelligence platform widely deployed by national CSIRTs and government security operations. | Government and public-sector threat intelligence hubs running MISP face critical RCE risk via a JSON encoding flaw. Patch to v2.5.54 or disable the simdjson_plus extension to secure your CSIRT infrastructure. |
| 4 | 2 | CVE-2026-147170 | Government sector: critical RCE in MISP, a foundational threat intelligence platform widely deployed by national CSIRTs and public-sector defense agencies. | National CSIRTs and government security teams rely on MISP for threat intel sharing. This critical RCE in the JSON parser demands immediate patching to protect sensitive sovereign threat data and internal security operations. |
| 4 | 2 | CVE-2026-147394 | Impacts Digital Identity infrastructure by enabling SAML token theft and potential account takeover in enterprise password vaults. | Enterprise SSO deployments face a new threat: an open redirect flaw in Psono Server can leak SAML tokens to attackers. Ensure your vault's redirect allowlists are strict and MFA is enforced to protect critical identity flows. |
| 4 | 2 | CVE-2026-147395 | Impacts enterprise Digital Identity infrastructure by bypassing OIDC redirect validation, exposing authentication tokens and enabling credential theft in IdAM/password manager deployments. | Enterprise password managers and OIDC integrations are critical to digital identity ecosystems. This TIER 2 flaw shows how misconfigured redirect allowlists can leak auth tokens, bypassing IdP MFA and compromising vault access. Ensure strict redirect URL validation in your IdAM stack. |
| 4 | 2 | CVE-2026-147660 | Foundational DNS/DNSSEC infrastructure flaw enabling cache poisoning and trust chain bypass, directly impacting national digital infrastructure and cross-sector service resolution. | DNSSEC isn't just a protocol—it's the bedrock of trust for government, finance, and healthcare digital services. This TIER 2 flaw in Hickory DNS shows how a single cache hash collision can undermine national infrastructure resilience. Patch now to protect the resolution layer your citizens and enterprises depend on. |
| 4 | 2 | CVE-2026-53590 | Foundational DDS middleware for industrial OT and critical infrastructure networks, with explicit government/critical infrastructure deployment ties. | A default-vulnerable DoS flaw in Fast DDS middleware could disrupt OT networks and critical infrastructure control systems. While confined to local subnets, the ready-to-use PoC highlights the need for strict VLAN segmentation and patching in government and industrial deployments. |
| 4 | 2 | CVE-2026-77576 | SQL injection in pygeoapi, an open-source OGC API server extensively adopted by government agencies and national mapping agencies for public geospatial data portals. | Unauthenticated SQL injection in pygeoapi exposes government geospatial data portals to remote exploitation. Public-sector operators should patch to v0.23.5 or restrict OGR provider access immediately. |
| 4 | 2 | CVE-2026-93887 | Critical unauthenticated RCE in enterprise perimeter firewalls securing Government, Finance, and Healthcare networks, posing systemic risk to public digital infrastructure. | Enterprise firewalls form the backbone of national digital infrastructure. This critical, unauthenticated RCE in WatchGuard Fireware OS underscores the systemic risk to Government, Finance, and Healthcare sectors when perimeter defenses are breached, requiring immediate patching or configuration hardening. |
| 3 | 2 | CVE-2026-103599 | Foundational edge firewall vulnerability impacting enterprise and government network perimeters via SSRF-like FTP proxy redirection. | Edge firewalls protect critical public and enterprise infrastructure. This TIER 2 flaw in WatchGuard Fireware OS allows attackers to bypass egress controls via the FTP proxy, highlighting the need to audit legacy protocol configurations on perimeter defenses. |
| 3 | 2 | CVE-2026-104794 | Mandated cryptographic library for Chinese government and critical infrastructure; remote DoS impacts compliant public-sector and regulated enterprise services. | National cryptography standards rely on robust open-source foundations. CVE-2026-104794 shows how a missing bounds check in a mandated Go crypto library can trigger remote DoS in government and critical infrastructure deployments. Compliance requires resilience. |
| 3 | 2 | CVE-2026-120161 | Enterprise reverse proxy/load balancer that underpins Finance, Government, and Healthcare digital services, requiring config audits and patching in regulated deployments. | SAP Web Dispatcher’s internet-facing role makes it a critical choke point for regulated sectors. Even with a debug-config barrier, this TIER 2 memory corruption risk demands immediate profile audits and kernel patching across Finance, Government, and Healthcare deployments. |
| 3 | 2 | CVE-2026-122492 | Tier 2 RCE in Windows graphics component affects foundational OS infrastructure underpinning government, finance, and healthcare digital services. | A Tier 2 remote code execution vulnerability in Windows requires user interaction but poses a persistent risk to DPI endpoints and servers. Prioritize patching and EDR monitoring to protect critical public and regulated infrastructure. |
| 3 | 2 | CVE-2026-122941 | Core Windows DNS infrastructure flaw enabling unauthenticated RCE, impacting foundational networking across regulated and public sectors. | CVE-2026-122941 delivers unauthenticated RCE in Windows DNS, a critical backbone for enterprise and government networks. Patching internet-facing resolvers is essential to safeguard digital public infrastructure. |
| 3 | 2 | CVE-2026-124162 | Core Windows HTTP.sys vulnerability enabling request smuggling, directly impacting public-facing web servers and backend services across government, finance, and healthcare sectors. | HTTP request smuggling in Windows HTTP.sys (CVE-2026-124162) poses a Tier 2 risk to any public-facing web infrastructure. Patching is critical for regulated sectors relying on Windows servers to prevent cache poisoning and authentication bypass. |
| 3 | 2 | CVE-2026-125488 | TIER 2 Windows Media Foundation RCE impacts foundational OS infrastructure explicitly supporting government, finance, and healthcare deployments. | Windows Media Foundation RCE (CVE-2026-125488) underscores the need to prioritize patching for foundational OS components that underpin critical public and regulated services. Though user interaction is required, internet-exposed endpoints in DPI environments demand immediate attention. |
| 3 | 2 | CVE-2026-128142 | Foundational web server (IIS) vulnerability enabling unauthenticated RCE on public-facing infrastructure, directly impacting the security of government, finance, and healthcare digital services. | A TIER 2 unauthenticated RCE in Microsoft IIS underscores the persistent risk to public-facing web infrastructure. With high default exposure and no confirmed wild exploitation yet, DPI operators should prioritize patching and network segmentation to safeguard citizen and enterprise-facing services. |
| 3 | 2 | CVE-2026-128283 | Foundational Windows OS RCE impacting public infrastructure endpoints, requiring coordinated patching across government, finance, and healthcare enterprise fleets. | Windows endpoints underpin nearly all digital public services; this Tier 2 RCE in the Graphics Component demands immediate patching across government and regulated enterprise fleets to close a phishing-driven attack vector. |
| 3 | 2 | CVE-2026-129093 | TIER 2 unauthenticated flaw in WatchGuard System Manager exposes CA keys and logging controls, impacting government and enterprise network security management planes. | A critical unauthenticated flaw in WatchGuard System Manager (CVE-2026-129093) lets attackers steal CA keys and disable logging on internal management servers. While not internet-facing by default, this TIER 2 vulnerability underscores the need for strict network segmentation and rapid patching in government and enterprise security operations. |
| 3 | 2 | CVE-2026-129184 | Critical authentication bypass in perimeter firewalls/VPNs, foundational networking infrastructure for regulated and public digital services. | TIER 2 advisory: A critical IKEv1 authentication bypass in WatchGuard Fireware OS enables unauthenticated peer impersonation. Though tied to legacy DSA configurations, it highlights the operational risk of deprecated crypto on public-facing DPI edge infrastructure. |
| 3 | 2 | CVE-2026-129294 | Unauthenticated style manipulation in GeoServer, a foundational public-sector and enterprise GIS platform, risks map rendering integrity and stored XSS. | GeoServer deployments face a high-impact, unauthenticated vulnerability allowing attackers to corrupt public map services or inject stored XSS. Patching or restricting the OGC API Styles module is critical for public-sector GIS resilience. |
| 3 | 2 | CVE-2026-130098 | TIER 2 RCE in Microsoft Visio affects general enterprise infrastructure with explicit cross-sector deployment in government, healthcare, and finance environments. | A critical use-after-free vulnerability in Microsoft Visio (CVE-2026-130098) enables remote code execution on internal workstations. Its widespread use across government, healthcare, and finance sectors makes timely patching essential for DPI and regulated enterprise environments. |
| 3 | 2 | CVE-2026-130248 | Foundational enterprise productivity suite widely deployed in government and regulated sectors; RCE risk requires standard patching cycles. | Microsoft Excel RCE (CVE-2026-130248) highlights the persistent risk of client-side exploits in foundational enterprise tools. While requiring user interaction, its widespread deployment across government and regulated sectors makes timely patching and ASR rules essential for DPI resilience. |
| 3 | 2 | CVE-2026-132573 | Critical XSS in Microsoft Exchange OWA impacts general enterprise email infrastructure widely deployed across regulated sectors for organizational communications. | A critical, unauthenticated XSS flaw in Microsoft Exchange Server OWA (CVE-2026-132573) enables email spoofing and session hijacking via user interaction. While mitigations exist, public-facing enterprise email gateways across regulated sectors require immediate patching or emergency mitigation deployment. |
| 3 | 2 | CVE-2026-132578 | Core enterprise email infrastructure (Exchange Server) with certificate spoofing flaw, impacting public sector communications and trust boundaries. | Microsoft Exchange Server faces a Tier 2 certificate validation flaw enabling service spoofing. While complexity limits immediate exploitation, public sector and enterprise email gateways must patch promptly to protect trust boundaries and prevent phishing campaigns. |
| 3 | 2 | CVE-2026-133293 | Foundational .NET runtime RCE impacting Windows servers and cloud instances that underpin public infrastructure and regulated enterprise services. | A TIER 2 use-after-free in the Microsoft .NET runtime enables unauthenticated RCE across Windows servers and cloud deployments. While exploitation requires specific coding patterns, the widespread use of .NET in public-facing and regulated services makes patching critical for DPI resilience. |
| 3 | 2 | CVE-2026-136558 | Foundational cloud infrastructure (AKS) underpinning regulated and public-sector workloads, with high-impact privilege escalation risk requiring identity/RBAC hardening. | Critical TIER 2 flaw in Azure Kubernetes Service (AKS) enables cluster-wide privilege escalation for low-privilege accounts. While not exploited in the wild, it underscores the need for strict RBAC and Private Link controls in cloud-hosted public and enterprise infrastructure. |
| 3 | 2 | CVE-2026-136791 | General infrastructure web server with explicit deployment ties to government, finance, and healthcare legacy systems. | Adobe ColdFusion continues to power mission-critical applications across government and regulated sectors. This TIER 2 authorization flaw underscores the need for rigorous patching and least-privilege controls to protect sensitive public and financial data. |
| 3 | 2 | CVE-2026-139922 | Core Windows QUIC transport protocol RCE impacts foundational OS networking across enterprise and public-sector deployments, requiring prompt patching for regulated infrastructure. | Unauthenticated RCE in Microsoft’s QUIC stack (CVE-2026-139922) poses a foundational risk to Windows Server and enterprise networks. While not yet exploited in the wild, public-sector and regulated environments should prioritize patching to secure core transport layers. |
| 3 | 2 | CVE-2026-141571 | Tier 2 authenticated RCE in Microsoft SharePoint Server, a foundational enterprise collaboration platform widely deployed across regulated government, finance, and healthcare environments. | CVE-2026-141571 underscores the risk of deserialization flaws in core enterprise platforms like SharePoint. While requiring low-privilege authentication, the RCE impact demands immediate patching and strict access controls for organizations relying on it for critical digital services. |
| 3 | 2 | CVE-2026-142602 | Tier 2 RCE/DoS in public-facing enterprise firewall/VPN gateway; foundational perimeter security for regulated and public-sector networks. | A Tier 2 stack buffer overflow in WatchGuard Fireware OS exposes public-facing VPN gateways to potential RCE or DoS. While exploitation requires a trusted certificate, perimeter firewalls remain critical choke points for government, finance, and healthcare networks—prompting immediate patching or IKEv1 deprecation. |
| 3 | 2 | CVE-2026-142606 | Unauthenticated DoS in enterprise firewall/VPN gateways widely deployed across government and financial sectors, disrupting secure remote access and site-to-site connectivity. | Enterprise firewalls and VPN gateways form the backbone of secure government and financial networks. This unauthenticated DoS in WatchGuard Fireware OS highlights the need to patch or disable legacy IKEv1 to maintain uninterrupted public service connectivity. |
| 3 | 2 | CVE-2026-147264 | DoS in MISP threat intelligence platform, widely deployed by national CSIRTs and government agencies for critical infrastructure resilience. | An unauthenticated DoS in MISP could disrupt threat intelligence sharing for national CSIRTs and government agencies. Patch to 2.5.54 or disable the simdjson_plus extension to protect critical cyber operations. |
| 3 | 2 | CVE-2026-49861 | Foundational ROS 2/industrial middleware deployed across government, healthcare, and finance networks; single-packet DoS disrupts critical internal data distribution. | A single UDP packet can crash critical robotics and industrial control networks running Fast DDS. As this middleware underpins deployments in government, healthcare, and finance, patching or segmenting internal LANs is essential to prevent widespread operational disruption. |
| 3 | 2 | CVE-2026-70002 | Foundational Windows RDS race condition enabling unauthenticated RCE, impacting general infrastructure across all regulated DPI sectors. | Windows RDS race condition (CVE-2026-70002) offers unauthenticated remote code execution on widely deployed server infrastructure. While default NLA mitigations and high attack complexity keep it at Tier 2, DPI operators should prioritize patching and network segmentation to protect critical remote access endpoints. |
| 2 | 2 | CVE-2026-128170 | Tier 2 unauthenticated RCE in Microsoft IIS, a foundational web server hosting public-facing DPI and regulated enterprise services. | A new Tier 2 heap overflow in Microsoft IIS enables unauthenticated remote code execution on internet-facing web servers. While not sector-specific, it directly threatens the foundational infrastructure hosting government, healthcare, and financial digital services—prompt patching is essential. |
| 2 | 2 | CVE-2026-133523 | Tier 2 DoS in commercial edge firewalls deployed across government and critical infrastructure perimeters. | CVE-2026-133523 exposes a race condition in WatchGuard Fireware OS that can crash internet-facing firewalls via PPTP/GRE traffic. Though it requires non-default configuration, it highlights the importance of auditing legacy passthrough policies in government and critical infrastructure networks. |
| 2 | 2 | CVE-2026-136785 | TIER 2 critical RCE in Adobe ColdFusion, a foundational enterprise app server frequently deployed to host regulated sector (finance, healthcare, government) web services. | Critical unauthenticated RCE in Adobe ColdFusion (CVSS 9.0) demands immediate patching for enterprises hosting citizen-facing or regulated web applications. While exploitation requires specific configurations, the network reachability and severe impact make this a priority for government and financial infrastructure teams. |
| 2 | 2 | CVE-2026-141666 | General enterprise productivity stack with explicit relevance to public sector mobile deployments; RCE risk on widely used government and corporate endpoints. | Microsoft Office for Android faces a critical RCE vulnerability (CVE-2026-141666) triggered by crafted images. Public sector and enterprise mobile deployments should prioritize patching to secure endpoints against potential data exfiltration. |
| 2 | 2 | CVE-2026-147065 | General infrastructure browser/email client explicitly noted as widely deployed in government and enterprise; sandbox escape enables endpoint compromise and lateral movement. | Mozilla Firefox and Thunderbird face a high-severity sandbox escape (CVE-2026-147065) that grants full host RCE upon user interaction. Government and enterprise IT teams should prioritize patching to ESR 153.9/162 to secure endpoints against drive-by compromises. |
| 2 | 2 | CVE-2026-147437 | TIER 2 path traversal in KServe AI/ML platform; underpins enterprise/government model serving infrastructure, requiring strict RBAC and patching. | AI infrastructure security matters: KServe path traversal (CVE-2026-147437) highlights the need for strict RBAC and model storage validation in enterprise/government Kubernetes deployments. Patch to >0.21.0. |
| 2 | 2 | CVE-2026-147640 | General infrastructure reverse proxy widely deployed as edge ingress for public-facing DPI services; unauthenticated DoS threatens availability of downstream portals. | A trivial DoS in Traefik reverse proxy can exhaust memory via Brotli compression, taking down public-facing edge services. Patch to v3.7.20+ or disable Brotli to safeguard your ingress layer. |
| 2 | 2 | CVE-2026-147655 | Foundational secrets management infrastructure supporting credential and API key security across all DPI sectors. | Secrets managers are the backbone of secure DPI deployments. This TIER 2 HA bypass in OpenBao could let attackers steal credentials or rekey encryption keys if internal network controls aren't tight. Patch now to protect your digital infrastructure. |
| 2 | 2 | CVE-2026-147845 | TIER 2 IMAP command injection in Horde Imap_Client, a foundational email library widely deployed in enterprise and government webmail portals, risking authenticated mailbox data breach and integrity loss. | Public-facing webmail systems in government and enterprise environments face a TIER 2 IMAP command injection risk (CVE-2026-147845). Attackers can manipulate email headers to breach mailbox confidentiality and integrity—patch Horde Imap_Client to 3.3.4 or disable UTF8=ACCEPT to secure citizen and staff communications. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2024-35233.md` — heuristic TIER 3/4
- `TIER_3_CVE-2025-3274.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-100984.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-101194.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-102285.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-102681.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103596.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103861.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103862.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106636.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106637.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106639.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106640.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106643.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106644.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107438.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107439.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107473.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107475.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107476.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107480.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107481.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107482.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107483.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109470.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109792.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109865.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110346.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110347.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110348.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110386.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110389.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110790.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113476.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114747.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114750.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114751.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114763.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114765.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114768.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114769.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114770.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114771.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114773.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114774.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114775.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114776.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114777.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114780.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115306.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115307.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115308.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115309.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115659.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115660.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115661.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115662.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115663.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115664.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115665.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115666.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115667.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115670.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118155.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119750.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120162.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120166.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120172.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120174.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120179.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120702.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120703.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121274.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121275.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121666.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122187.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122195.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122205.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122206.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122213.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122219.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122283.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122376.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122481.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122505.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122519.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122597.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122599.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122600.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122612.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122613.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122618.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122622.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122630.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122687.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122732.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122744.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122772.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122781.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122783.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122793.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122825.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122857.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122883.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122905.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122906.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122940.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122945.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122975.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122981.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123346.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123422.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123454.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123456.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123457.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124080.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124081.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124085.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124095.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124101.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124120.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124137.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124139.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124157.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124208.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124234.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124237.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124238.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124240.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124241.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124242.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124243.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124246.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124247.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125153.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125156.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125554.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125555.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125558.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125567.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125593.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125600.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125604.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125727.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125728.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126124.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126125.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126126.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126127.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126515.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126516.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126528.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127033.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127315.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127961.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128005.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128149.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128160.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128164.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128173.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128254.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128290.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128304.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129112.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129189.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129191.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129196.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129203.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129204.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129205.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129207.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129208.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129209.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129210.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129212.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129213.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129214.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129216.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129310.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129558.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129559.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129560.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129565.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129567.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129569.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129571.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129573.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129574.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129577.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129580.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129584.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129585.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129586.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129587.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129588.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129589.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129590.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129593.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129594.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129595.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129596.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129598.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129600.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129601.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129602.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129604.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129605.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129608.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130095.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130096.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130097.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130100.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130101.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130102.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130103.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130104.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130105.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130106.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130107.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130108.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130110.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130112.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130113.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130116.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130120.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130122.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130124.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130125.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130127.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130128.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130129.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130130.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130133.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130134.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130135.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130136.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130137.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130140.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130141.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130142.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130143.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130147.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130181.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130185.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130186.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130188.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130189.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130191.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130193.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130194.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130195.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130197.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130198.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130199.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130201.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130202.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130204.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130207.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130209.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130210.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130213.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130214.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130215.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130216.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130218.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130219.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130220.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130222.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130223.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130225.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130227.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130229.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130230.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130232.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130237.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130238.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130239.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130240.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130244.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130245.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130246.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130249.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130250.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130251.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130252.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130253.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130254.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130255.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130256.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130257.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130258.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130259.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130261.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130262.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130266.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130267.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130268.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130269.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130270.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130271.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130272.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130273.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130274.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130275.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130277.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130278.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130279.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130280.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130281.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130284.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130285.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130286.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130287.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130289.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130293.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131661.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131662.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132179.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132569.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132577.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132584.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132585.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132586.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132587.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132868.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132874.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132875.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133277.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133279.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133280.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133284.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133285.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133286.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133290.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133292.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133354.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133373.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133375.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133377.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133379.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133380.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133381.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133382.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133383.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133384.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133386.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133387.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133392.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133394.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134071.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134076.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134077.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134078.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134079.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134081.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134083.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134093.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134095.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134096.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134100.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134102.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134103.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134107.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134108.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134110.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134113.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134114.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134115.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134121.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134140.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134144.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135314.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135336.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135338.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135342.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135344.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135354.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135833.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136465.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136466.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136467.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136469.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136470.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136471.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136472.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136473.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136478.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136543.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136562.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136567.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136570.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136576.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136580.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136773.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136774.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136805.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136807.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136809.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136812.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136813.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136814.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136817.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137167.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137207.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137227.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138008.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139915.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139925.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139931.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139932.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141373.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141572.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141581.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141582.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141583.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141586.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141604.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141607.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141609.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141613.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141615.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141617.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141618.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141620.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141621.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141622.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141625.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141626.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141627.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141628.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141633.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141634.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141636.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141639.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141641.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141642.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141644.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141645.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141646.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141649.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141650.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141652.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141653.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141654.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141655.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141656.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141657.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141659.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141660.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141661.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141662.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141664.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141665.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141667.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141668.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141670.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141671.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141672.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141676.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142128.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142393.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142464.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142482.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142577.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142619.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142658.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142659.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142712.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142713.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142727.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142730.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142732.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142744.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142755.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142756.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142758.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142759.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142761.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142762.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142763.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142764.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144354.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144362.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144368.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144369.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144483.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144484.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144690.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144697.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145312.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145323.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145327.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145335.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145349.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145706.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145737.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146406.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146766.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146767.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146768.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146770.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146771.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146772.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146774.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147011.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147012.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147017.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147018.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147022.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147027.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147029.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147060.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147066.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147116.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147118.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147137.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147140.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147294.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147388.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147397.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147434.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147438.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147439.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147440.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147443.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147444.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147503.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147535.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147571.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147581.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147582.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147583.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147585.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147647.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147656.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147657.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147662.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147664.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147843.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147844.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-20961.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21608.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-44816.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45092.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45097.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45098.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45493.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-45590.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-49862.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-53589.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63340.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-66129.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-66130.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-66769.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67634.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67640.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67647.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-68556.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-70061.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76112.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76637.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77625.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-79765.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-81173.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84002.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86557.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86558.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-89109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-89123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-89132.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-96240.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-114749.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-125568.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-129603.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-135309.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-135313.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-147435.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-33859.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-77595.md` — heuristic TIER 3/4
