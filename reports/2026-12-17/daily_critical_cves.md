# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-19 05:56:34Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-17`
- **Included count:** 33

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 1 | CVE-2022-51036 | Critical unauthenticated RCE in Landray OA, widely deployed across Chinese government agencies and state-owned enterprises for public sector workflow automation. | Landray OA's unauthenticated RCE (CVE-2022-51036) is actively exploited in the wild, posing a severe risk to government and state-owned enterprise digital infrastructure. Immediate patching or WAF blocking is critical to protect public sector operational continuity. |
| 5 | 2 | CVE-2026-109489 | Core Digital Identity sector impact; privilege escalation in Microsoft Entra ID compromises the central trust anchor for enterprise and public-sector authentication and access management. | A TIER 2 privilege escalation in Microsoft Entra ID could let attackers turn low-privilege accounts into full tenant admins. For DPI and regulated sectors, this underscores why strict RBAC and continuous identity monitoring are non-negotiable. |
| 5 | 2 | CVE-2026-115432 | Critical unauthenticated SQLi in Intercede MyID CMS, a core enterprise IdAM/PKI platform widely deployed in government and healthcare digital identity infrastructure. | CVE-2026-115432 exposes a critical unauthenticated SQL injection in Intercede MyID CMS, threatening core digital identity infrastructure. Organizations in government and healthcare must prioritize patching and network segmentation to protect PKI and credential databases. |
| 5 | 2 | CVE-2026-133146 | Critical privilege escalation in PingAM identity gateway compromises authentication and session boundaries, directly impacting Digital Identity infrastructure and triggering CISA KEV federal remediation. | A critical, actively exploited flaw in Ping Identity’s PingAM allows unauthenticated attackers to hijack administrative identities via self-service registration. With CISA mandating a 3-day patch window, government and enterprise IdAM teams must immediately restrict root-realm registration and apply fixes to protect digital identity gateways. |
| 5 | 2 | CVE-2026-145776 | Digital Identity sector: Unauthenticated arbitrary class instantiation in Wren:AM enterprise IdAM/SSO gateway risks service disruption and JVM security weakening for public-facing authentication endpoints. | DPI Alert: CVE-2026-145776 exposes Wren:AM IdAM gateways to unauthenticated DoS via legacy auth endpoints. Ensure reverse-proxy mitigations are active to protect digital identity infrastructure. |
| 5 | 2 | CVE-2026-146980 | Directly compromises core Digital Identity infrastructure by enabling default-vulnerable SSO session hijacking in enterprise IdP platforms. | A default-vulnerable flaw in Wren:AM/OpenAM allows attackers to steal SSO tokens via a single click, highlighting the critical need to secure cross-domain federation endpoints in digital identity stacks. |
| 5 | 2 | CVE-2026-152178 | High-severity authentication bypass in Wren:IDM allowing full admin takeover, directly impacting core digital identity management and OpenID Connect deployments. | A critical authentication bypass in Wren:IDM (CVE-2026-152178) lets attackers hijack admin roles via crafted usernames. For DPI and enterprise identity stacks, this underscores the need to harden self-service registration and validate inputs in core IdAM systems. |
| 5 | 2 | CVE-2026-152671 | TIER 2 authentication bypass in Wren:AM IAM platform enabling cross-client JWT impersonation and DoS, directly impacting Digital Identity infrastructure and SSO federation. | Wren:AM IAM flaw (CVE-2026-152671) allows attackers to forge JWTs and impersonate clients via JWKS cache poisoning. Critical for Digital Identity stacks relying on OAuth/OIDC SSO—verify dynamic registration settings and patch immediately. |
| 5 | 2 | CVE-2026-153857 | Directly compromises LDAP-backed authentication in the Digital Identity sector, enabling full account takeover via empty-password bypass across regulated environments. | A critical auth bypass in Eclipse Vert.x’s LDAP module lets attackers log in with empty passwords if backend servers allow unauthenticated binds. For DPI and regulated sectors relying on LDAP identity providers, this underscores the need to harden bind policies and patch immediately. |
| 4 | 2 | CVE-2026-124115 | Zero-click data exfiltration in Microsoft 365 Copilot impacts general enterprise infrastructure widely deployed across government, finance, and healthcare sectors. | Zero-click prompt injection in Microsoft 365 Copilot enables silent exfiltration of sensitive tenant data via Bing image fetches. Regulated sectors relying on AI-augmented productivity suites must enforce least-privilege data access and monitor for anomalous retrieval patterns. |
| 4 | 2 | CVE-2026-124132 | General Infrastructure / Government: widely deployed enterprise SaaS used across public sector and critical infrastructure, enabling covert data exfiltration via AI document generation. | Microsoft 365 Copilot’s “ReLeak” flaw demonstrates how AI productivity tools can become covert data exfiltration channels. Public and regulated organizations should prioritize patching and monitor backend document-generation traffic to protect sensitive workloads. |
| 4 | 2 | CVE-2026-125148 | Critical unauthenticated authentication bypass in Microsoft Purview, a foundational SaaS compliance and data governance platform widely deployed across regulated government, finance, and healthcare environments. | A critical, unauthenticated authentication bypass in Microsoft Purview exposes tenant data governance controls to immediate privilege escalation. Regulated sectors relying on Purview for compliance and data classification should prioritize patching to prevent unauthorized policy manipulation and data exposure. |
| 4 | 2 | CVE-2026-138269 | Finance sector: Actively exploited business logic flaw in WHMCS billing platform bypasses payment validation, causing direct financial loss and revenue leakage for service providers. | Actively exploited flaw in WHMCS lets authenticated users bypass payment checks and provision services for free. A direct hit to financial integrity for hosting and IT service providers—patch immediately and audit recent invoices. |
| 4 | 1 | CVE-2026-138442 | Critical unauthenticated RCE in ServiceNow AI Platform, widely deployed across enterprise and public-sector ITSM/workflow environments with no available mitigations. | TIER 1 alert: Unauthenticated RCE in ServiceNow AI Platform demands immediate patching for public-sector and enterprise ITSM deployments. With zero workarounds and confirmed in-wild exploitation, internet-facing instances are at critical risk. |
| 4 | 2 | CVE-2026-139928 | Unauthenticated spoofing in Microsoft Exchange Online threatens email trust chains and operational security for government and financial sector communications. | Unauthenticated spoofing in Exchange Online poses a direct threat to government and financial communications, enabling high-fidelity phishing and BEC campaigns. Organizations should reinforce DMARC/DKIM/SPF policies and monitor for authenticity bypasses while awaiting vendor patches. |
| 4 | 2 | CVE-2026-147383 | Foundational WebAssembly runtime for cloud-native and edge DPI workloads; critical sandbox escape enables host compromise across public digital service platforms. | A critical sandbox escape in Wasmtime (CVE-2026-147383) undermines the security boundary of serverless and edge DPI platforms. Enforcing trusted-module validation and strict isolation is vital to protect public-facing digital infrastructure. |
| 4 | 2 | CVE-2026-148741 | Stored XSS in a Peppol e-invoicing WordPress plugin threatens B2G/B2B financial transaction integrity and government procurement workflows. | A stored XSS flaw in a Peppol e-invoicing plugin could let attackers hijack admin sessions and disrupt B2G financial workflows. Public sector and finance teams should patch immediately to protect procurement integrity. |
| 4 | 2 | CVE-2026-149567 | Unauthenticated SSRF in VMware vCenter API Gateway impacts foundational virtualization management across government, healthcare, and finance sectors. | VMware vCenter's unauthenticated SSRF (CVE-2026-149567) poses a strategic risk to regulated sectors, enabling internal pivoting and metadata access with zero workarounds. Patching and strict egress filtering are critical for enterprise virtualization environments. |
| 4 | 2 | CVE-2026-150526 | Impacts enterprise reverse-proxy identity delegation and authorization flows, directly affecting Digital Identity and foundational infrastructure in government, finance, and healthcare sectors. | A TIER 2 flaw in Apache Traffic Server’s authproxy plugin allows authenticated users to forge identity headers and bypass access controls. Critical for DPI operators relying on reverse proxies to secure citizen-facing and financial service gateways. |
| 4 | 2 | CVE-2026-152656 | Digital Identity sector: critical unauthenticated admin takeover in an enterprise IdAM platform, compromising authentication, authorization, and identity provider trust chains. | Enterprise identity platforms are the backbone of digital public infrastructure, but misconfigured self-service registration can hand attackers full admin control. Organizations using Wren:IDM should verify registration settings and apply patches to protect critical identity workflows. |
| 4 | 2 | CVE-2026-86072 | Foundational container runtime flaw breaks tenant isolation in Kubernetes, directly impacting secure multi-tenancy deployments in Government and Finance infrastructure. | A TIER 2 flaw in Kata Containers lets compromised tenants mount arbitrary host paths, breaking the isolation guarantees that Government and Finance sectors rely on for secure multi-tenancy. Patch to v4.0.0 or lock down pod annotation permissions via RBAC to protect your cluster's trust boundary. |
| 3 | 2 | CVE-2026-148670 | General enterprise middleware (IBM WebSphere) explicitly noted for deployment across government, finance, and healthcare; SSRF risk requires configuration audit and patching. | CVE-2026-148670 exposes an SSRF flaw in IBM WebSphere that impacts regulated sectors relying on this foundational middleware. Though it requires an optional SIP feature, DPI operators should audit configurations and apply patches to secure internal infrastructure. |
| 3 | 2 | CVE-2026-150091 | TIER 2 access control bypass in Eclipse Vert.x Web, a foundational Java framework widely underpinning public-facing APIs and microservices in regulated government, finance, and healthcare environments. | A trivial URL-encoding bypass in Eclipse Vert.x Web (CVE-2026-150091) lets attackers skip authentication guards on protected routes. With a ready-to-use PoC and no exploitation barriers, Java-based public services and regulated APIs should prioritize patching to 4.5.37/5.2.4+ immediately. |
| 3 | 2 | CVE-2026-150536 | Critical HTTP request smuggling in Apache Traffic Server, a foundational public-facing edge proxy that underpins secure access to regulated and citizen-facing digital services. | Edge security is the first line of defense for public digital infrastructure. This TIER 2 request smuggling flaw in Apache Traffic Server allows unauthenticated bypass of WAFs and cache poisoning, underscoring the need for strict header validation and immediate patching across all public-facing proxy deployments. |
| 3 | 2 | CVE-2026-150577 | Critical HTTP request smuggling in Apache Traffic Server, a foundational edge proxy widely deployed in regulated/public-facing infrastructure, enabling session hijacking and backend bypass. | A CVSS 10.0 request smuggling flaw in Apache Traffic Server exposes public-facing edge proxies to session hijacking and cache poisoning. While classified as general infrastructure, its widespread use in regulated environments makes immediate patching essential for DPI resilience. |
| 3 | 2 | CVE-2026-151113 | General web infrastructure (PHP/Apache) explicitly tied to Government sector portals and public services, carrying unauthenticated RCE/DoS risk. | A critical PHP mod_php flaw threatens government portals and public web services with unauthenticated RCE or DoS. DPI operators should prioritize patching or migrate to PHP-FPM to secure foundational web stacks. |
| 3 | 2 | CVE-2026-155368 | Cross-sector cloud compliance platform widely deployed in government, finance, and healthcare; missing authorization exposes decrypted AWS/LLM credentials critical for regulated audit environments. | Cloud security tools are only as strong as their own access controls. A TIER 2 flaw in Prowler’s AI configuration endpoints lets low-privilege users extract decrypted AWS and LLM keys, posing a direct risk to regulated audit and compliance workflows across government and finance. |
| 3 | 2 | CVE-2026-63715 | General infrastructure reverse proxy widely deployed in public sector and enterprise edge networks, impacting foundational web availability. | Apache Traffic Server DoS vulnerability (CVE-2026-63715) highlights the importance of maintaining default configurations in public-facing edge proxies. While requiring non-default header limits, it underscores the need for strict patching and config hygiene in government and enterprise web infrastructure. |
| 3 | 2 | CVE-2026-92866 | General email security infrastructure foundational to Government, Finance, and Healthcare operations, with root RCE risk via the internal update mechanism. | Email filtering underpins secure communications across regulated and public sectors. This TIER 2 root RCE in Apache SpamAssassin underscores the need for strict update verification and supply-chain hygiene in DPI mail infrastructure. |
| 2 | 1 | CVE-2026-149344 | TIER 1 unauthenticated RCE in a widely deployed CMS extension actively exploited in the wild, posing immediate risk to public-facing institutional web infrastructure. | Active exploitation of a critical, unauthenticated RCE in a popular Joomla extension is turning public-facing websites into webshell gateways. DPI operators should audit CMS extensions and enforce WAF rules immediately to protect citizen-facing portals. |
| 2 | 2 | CVE-2026-150524 | General infrastructure reverse proxy deployed in public-sector networks; high-severity DoS risk if niche ESI configuration is active. | Apache Traffic Server admins: A high-severity crash vulnerability exists in the ESI plugin, but only if you've enabled a discouraged optimization flag. Patch to 9.2.17/10.2.2 or disable `--packed-node-support` to neutralize the risk. |
| 2 | 2 | CVE-2026-150579 | TIER 2 SSRF in Apache Traffic Server, a foundational reverse proxy widely deployed at the network edge for public-facing and regulated services. | TIER 2 advisory: Apache Traffic Server’s default redirect policy misclassifies internal IPs, enabling SSRF on edge proxies. Organizations using foundational networking stacks for public or regulated services should patch immediately to prevent internal network exposure. |
| 2 | 2 | CVE-2026-154822 | TIER 2 critical unauthenticated bypass in enterprise HCM platform handling payroll and PII, relevant to government and finance HR infrastructure. | Unauthenticated password reset flaw in MintHCM allows trivial admin takeover, exposing sensitive payroll and employee PII. Organizations relying on internal HCM systems for government or finance operations should verify network segmentation and patch immediately. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-103947.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103948.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103950.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103951.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114738.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-114739.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-116373.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-116716.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-117483.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119314.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119453.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119537.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119538.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119539.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119540.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119541.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120510.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122089.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123143.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123825.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124592.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125290.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125457.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125919.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126666.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126667.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126668.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126669.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126670.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127175.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128873.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129922.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131878.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131883.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131888.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131889.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131891.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131892.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131893.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131895.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131897.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132158.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132167.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132170.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132171.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132174.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134532.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136176.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136239.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136560.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136634.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136636.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136658.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137380.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142166.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142705.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145196.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145198.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145777.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146485.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147700.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147701.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148246.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149296.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149565.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149566.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149568.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149929.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150239.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150523.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150529.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150533.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150534.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150539.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150545.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150550.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150578.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150739.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152077.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152219.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152674.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152689.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152695.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152696.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152699.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152701.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152992.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152993.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152994.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152996.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153381.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153382.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153383.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153384.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153385.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-153824.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154106.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154142.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154223.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154418.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154731.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154816.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154818.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154819.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154825.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154826.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154831.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154844.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154847.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154857.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154859.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154890.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154975.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154998.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155011.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155016.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155055.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155113.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155134.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155139.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155143.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155174.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155360.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155369.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-74910.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-82831.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-92875.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93417.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-115433.md` — heuristic TIER 3/4
