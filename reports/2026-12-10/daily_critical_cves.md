# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-17 11:55:03Z
- **Reports folder:** `/root/cyberobs-backfill-20261210/reports/2026-12-10`
- **Included count:** 30

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-141110 | Critical authentication bypass in Citrix NetScaler SVM compromises identity-aware proxies and exposes LDAP/RADIUS credentials, directly impacting Digital Identity and Government sectors. | A critical, actively exploited authentication bypass in Citrix NetScaler management VMs is putting government and enterprise identity gateways at risk. With public PoCs and agentic attacks already in the wild, securing internal management planes and rotating identity credentials is no longer optional. |
| 5 | 2 | CVE-2026-141111 | Critical unauthenticated RCE in Citrix NetScaler Gateway/AAA, a foundational public-facing identity and remote access platform widely deployed across government, finance, and healthcare sectors. | Public-facing identity gateways are prime targets. This critical Citrix NetScaler vulnerability enables unauthenticated RCE on infrastructure that powers remote access and SSO for government and regulated sectors—patching is mandatory before attackers weaponize it. |
| 5 | 2 | CVE-2026-141112 | Foundational edge infrastructure (Citrix NetScaler) directly supporting authentication, session management, and access control across Government, Finance, Healthcare, and Digital Identity sectors. | A critical memory-overflow in Citrix NetScaler ADC/Gateway threatens the edge layer of digital public infrastructure. With potential for RCE and DoS on internet-facing load balancers, agencies and regulated enterprises must patch immediately to protect citizen portals, banking APIs, and telehealth access. |
| 5 | 2 | CVE-2026-141113 | Critical edge proxy vulnerability impacting Digital Identity, Government, Finance, and Healthcare deployments reliant on Citrix NetScaler for federated access and SSL-VPN. | Citrix NetScaler ADC/Gateway faces a critical out-of-bounds write (CVE-2026-141113) that could enable RCE on internet-facing edge appliances. While exploitation requires specific non-default features, organizations in regulated sectors relying on NetScaler for SAML/OAuth identity federation and remote access should prioritize patching and configuration hardening. |
| 5 | 2 | CVE-2026-141117 | Core public-facing gateway and load balancer infrastructure (Citrix NetScaler) critical for secure remote access and identity-aware proxying across government, finance, and healthcare sectors. | An unauthenticated DoS vulnerability in Citrix NetScaler ADC/Gateway threatens the availability of critical public-facing gateways. Organizations relying on NetScaler for secure remote access and identity-aware routing should prioritize patching to prevent service disruption across regulated sectors. |
| 5 | 2 | CVE-2026-96785 | Critical authentication bypass in Dromara MaxKey SSO/IAM platform enables unauthenticated account takeover, directly impacting Digital Identity infrastructure and downstream enterprise/government services. | A critical auth bypass in the open-source MaxKey SSO platform allows attackers to hijack accounts via mobile login when MFA is disabled. For Digital Identity teams, this underscores the risk of configuration drift in core IAM gateways and the need to enforce default security controls. |
| 4 | 2 | CVE-2026-105519 | General Infrastructure / Government: Foundational IIS web server actively exploited in-the-wild and on CISA KEV, impacting public-facing government and enterprise services. | Actively exploited IIS vulnerability (CVE-2026-105519) now on CISA KEV enables unauthenticated auth bypass and conditional RCE. Government and enterprise teams hosting public web services should prioritize the out-of-band patch and WAF mitigations immediately. |
| 4 | 2 | CVE-2026-121719 | Authentication bypass in Shibboleth WordPress plugin impacts SSO and identity provisioning for government and higher-education portals. | A high-severity auth bypass in the Shibboleth WordPress plugin lets attackers spoof SSO sessions and provision accounts. Critical for public-sector and university identity federations relying on custom header configurations. |
| 4 | 2 | CVE-2026-133567 | CISA-developed network monitoring platform for government and critical infrastructure (Energy, Water, IT) with an auth bypass enabling unauthenticated access to internal SOC/ICS dashboards. | A critical auth bypass in CISA’s Malcolm platform could let attackers silently access internal SOC and ICS monitoring dashboards. For government and critical infrastructure teams, this underscores the need to harden NGINX configs and enforce strict network segmentation on internal security tools. |
| 4 | 2 | CVE-2026-141115 | TIER 2 remote DoS in Citrix NetScaler ADC/Gateway SSL/TLS stack; foundational edge infrastructure explicitly tied to Finance payment gateways and Government citizen portals. | Citrix NetScaler ADC/Gateway faces a TIER 2 remote DoS vulnerability in its SSL/TLS processing engine. As a foundational edge component for financial payment gateways and government citizen portals, unpatched instances risk immediate service disruption—patching is critical for regulated infrastructure resilience. |
| 4 | 2 | CVE-2026-141120 | Critical internet-facing load balancer/SSL-VPN gateway flaw impacting Government and Finance sector availability and remote access infrastructure. | Unauthenticated DoS in default-config Citrix NetScaler gateways threatens the availability of public-sector and financial remote access services. Patching is mandatory as no workarounds exist. |
| 4 | 2 | CVE-2026-149201 | TIER 2 authorization flaw in nopCommerce e-commerce platform enables staff-to-admin privilege escalation and MFA bypass, directly impacting Finance sector payment processing and customer account security. | E-commerce platforms handling regulated financial transactions face a critical authorization gap: authenticated staff can bypass MFA and hijack admin accounts in nopCommerce. Patching to 5.00.2 and enforcing least-privilege access are essential to protect payment data and customer accounts. |
| 4 | 2 | CVE-2026-149203 | TIER 2 privilege escalation in Vendure headless commerce framework directly impacts the Finance sector by compromising payment processing, transaction data, and e-commerce infrastructure. | Headless commerce platforms power modern digital payments, but a TIER 2 flaw in Vendure’s Admin API allows authenticated admins to escalate to SuperAdmin. This risks full control over transaction data and payment workflows—patch to v3.7.4 and enforce strict API key permissions. |
| 4 | 2 | CVE-2026-149771 | Tier 2 unauthenticated RCE in OpenNMS network management platform, a foundational infrastructure tool widely deployed across government, healthcare, and finance sectors for operational visibility. | Network management platforms like OpenNMS form the silent backbone of regulated sectors. This unauthenticated RCE bypass underscores why strict internal segmentation and patching are critical to protecting government, healthcare, and financial infrastructure from lateral movement. |
| 4 | 2 | CVE-2026-149957 | Directly impacts self-hosted IdAM/SSO infrastructure (VoidAuth) via unauthenticated LDAP DoS, disrupting authentication and session management for digital identity services. | A TIER 2 DoS in VoidAuth's optional LDAP module shows how niche configurations in identity providers can still threaten critical authentication services. Keep legacy protocols disabled or patched to safeguard your IdAM availability. |
| 4 | 2 | CVE-2026-39913 | Unauthenticated PHI disclosure in a Radiology Information System (RIS/PACS) directly impacts healthcare data privacy and compliance. | Healthcare institutions running IRAD Inteli RIS should patch immediately: a TIER 2 flaw allows unauthenticated attackers to dump full patient exam histories and medical orders using predictable IDs. Protecting clinical data starts with enforcing session validation on internal portals. |
| 4 | 2 | CVE-2026-80468 | Impacts Turkish public universities and research institutions (Government sector) via unauthenticated SQLi on a publicly funded research management platform. | Unauthenticated SQL injection in a widely deployed Turkish university research platform exposes publicly funded data and institutional operations. Public sector IT teams should prioritize patching and restrict guest endpoints to safeguard civic research infrastructure. |
| 4 | 2 | CVE-2026-86004 | Government sector: unauthenticated CRUD and stored XSS in a public-facing legal documentation system deployed by Indonesian government institutions. | A TIER 2 vulnerability in Indonesia's national legal documentation system (ILDIS) allows unauthenticated attackers to deface public pages and inject stored XSS, highlighting the risks of exposed civic portals. |
| 4 | 2 | CVE-2026-86007 | Unauthenticated path traversal in a public-facing Indonesian government legal documentation portal (ILDIS), enabling credential harvesting and data exfiltration. | Government portals must secure public endpoints: CVE-2026-86007 exposes unauthenticated path traversal in Indonesia's ILDIS legal system, risking sensitive config and credential leaks. Patch to v4.2.0 or deploy WAF rules immediately. |
| 4 | 2 | CVE-2026-86048 | Finance sector: Critical vulnerability in a decentralized perpetual futures exchange allowing unauthenticated manipulation of index prices to extract USDC from settlement vaults. | DeFi protocols face critical settlement risks when relying on untrusted order-book data during market closures. CVE-2026-86048 shows how permissionless index manipulation can drain USDC vaults, highlighting the need for robust oracle anchoring in financial infrastructure. |
| 4 | 2 | CVE-2026-92264 | Widely deployed by French municipalities and government bodies, this unauthenticated path traversal in the Lutece portal framework risks credential theft and full system compromise. | French public sector portals running the Lutece framework face immediate risk from a default-enabled, unauthenticated path traversal flaw. Patch to v2.1.3 or disable the blobstore endpoint to prevent trivial credential harvesting on government infrastructure. |
| 4 | 2 | CVE-2026-94182 | Government & General Infrastructure: TIER 2 unauthenticated credential oracle in enterprise print management software enables AD/LDAP harvesting across public-sector networks. | Internal print servers are becoming identity attack surfaces. CVE-2026-94182 allows unauthenticated credential harvesting against Active Directory in government and municipal networks. Apply the vendor patch or restrict the XML-RPC allowlist now. |
| 3 | 2 | CVE-2026-127269 | Widely deployed enterprise UI framework affecting web portals across Digital Identity, Healthcare, Finance, and Government sectors, enabling client-side XSS in form validation flows. | Enterprise web portals across regulated sectors rely heavily on shared UI frameworks like Kendo UI. This TIER 2 XSS flaw in form validation highlights how a single client-side library can ripple across Digital Identity, Finance, and Government deployments—prompting a quick audit of form schemas and CSP headers. |
| 3 | 2 | CVE-2026-139933 | Critical Teams SDK flaw enables unauthenticated bot impersonation, impacting enterprise collaboration workflows widely deployed across government, finance, and healthcare sectors. | Unpatched Microsoft Teams bots are sitting ducks for identity spoofing via forged Entra tokens. With default public-facing endpoints and no user interaction required, this TIER 2 flaw demands immediate SDK upgrades across regulated enterprise and public-sector deployments. |
| 3 | 2 | CVE-2026-141116 | Foundational enterprise load balancer/gateway used across finance, government, and healthcare sectors; memory corruption in GSLB risks DoS/RCE on public-facing infrastructure. | Citrix NetScaler's GSLB component faces a high-impact memory corruption flaw (CVE-2026-141116) that could crash public-facing load balancers or enable RCE. While requiring explicit configuration, organizations in regulated sectors should verify patch status or disable unused GSLB features to protect critical routing infrastructure. |
| 3 | 2 | CVE-2026-141118 | Impacts foundational internet-edge infrastructure (Citrix NetScaler) widely deployed across government, finance, and healthcare for secure access and load balancing. | A TIER 2 memory corruption flaw in Citrix NetScaler ADC/Gateway could disrupt public-facing services across government and regulated sectors. While requiring specific policy configurations, its edge-deployment footprint makes patching a priority for DPI operators. |
| 3 | 2 | CVE-2026-142384 | Unauthenticated RCE in Fortinet email gateways and network appliances impacts general digital infrastructure resilience across widely deployed enterprise and government networks. | Email security gateways are the front door for many public and enterprise networks. This unauthenticated RCE in Fortinet FortiMail underscores the critical need for rapid patching and strict access controls to safeguard government and corporate communications infrastructure. |
| 3 | 2 | CVE-2026-149210 | Tier 2 missing authorization in Corteza low-code platform enables cross-tenant data breach/deletion, impacting public and private sector enterprise deployments. | Low-code platforms powering public services face a critical authorization flaw: CVE-2026-149210 lets authenticated users bypass tenant boundaries to steal or delete files. Patch to v2026.9.0 immediately to protect cross-tenant data isolation. |
| 3 | 2 | CVE-2026-92696 | Critical load balancer management flaw enables unauthenticated TLS key and config exfiltration, impacting public-sector and regulated enterprise infrastructure relying on HAProxy for secure service delivery. | Unauthenticated access to HAProxy OpenManager’s management API allows attackers to steal TLS private keys and full load balancer configs. For DPI operators, this underscores the need to harden internal control planes and enforce strict network segmentation on critical infrastructure. |
| 2 | 2 | CVE-2026-141404 | Tier 2 unauthenticated DoS in Apache HTTP Server mod_http2, a foundational web platform critical to public-facing government, finance, and healthcare digital services. | A Tier 2 unauthenticated DoS in Apache HTTP Server's mod_http2 module underscores the need to harden foundational web infrastructure. Public-facing services should patch to 2.4.72 or disable HTTP/2 to prevent trivial availability disruption. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-11955.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12368.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12369.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127238.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127267.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127268.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129476.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129519.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130825.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131823.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131824.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131826.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131837.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131908.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131921.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132172.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133559.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134901.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137807.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138613.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140180.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140264.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141119.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141121.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141126.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142363.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142364.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142365.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142366.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142367.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142368.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144709.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144879.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145782.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145783.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145785.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145792.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145793.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145795.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146568.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146709.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147812.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149205.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149207.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149212.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149215.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149218.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149254.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149363.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149364.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149396.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149398.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149400.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149402.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149404.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149408.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149410.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149415.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149442.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149443.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149448.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149456.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149460.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149462.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149463.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149491.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149492.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149493.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149494.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149495.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149498.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149502.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149504.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149505.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149508.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149664.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149665.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149670.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149676.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149700.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149763.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149782.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149798.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149799.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149811.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149819.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149959.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149960.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149978.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-28333.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-28334.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-55702.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-55756.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-55868.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63007.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-63009.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-71431.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-71860.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-84300.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85099.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85729.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85997.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93415.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-96796.md` — heuristic TIER 3/4
