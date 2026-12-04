# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-04 21:25:09Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-03`
- **Included count:** 28

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-102498 | Core FreeIPA identity management flaw enables unauthenticated LDAP privilege escalation to full admin, directly impacting Digital Identity infrastructure in government and enterprise environments. | FreeIPA deployments face a critical identity management risk: an unauthenticated LDAP flaw can escalate to full admin privileges, threatening government and enterprise identity infrastructure. Patch or disable anonymous binds immediately to secure your directory services. |
| 5 | 2 | CVE-2026-139934 | Critical unauthenticated privilege escalation in Azure API Management directly impacts Government and Finance sectors by compromising citizen-facing APIs, payment gateways, and secrets management. | Azure API Management's critical auth bypass (CVE-2026-139934) exposes unauthenticated attackers to admin privileges and secret theft. For DPI operators in government and finance, immediate secret rotation and log review are essential to protect citizen-facing APIs and payment gateways. |
| 5 | 2 | CVE-2026-143861 | Unauthenticated service registry in an enterprise tax platform exposes government revenue systems and corporate financial compliance infrastructure to poisoning and disruption. | A missing auth control on a Spring Cloud Eureka registry in a major enterprise tax platform could let attackers map, disrupt, or hijack government and financial compliance microservices. Patch or block /utility/** immediately. |
| 5 | 2 | CVE-2026-143977 | Direct authentication bypass in a widely used JWT library enables trivial identity impersonation and privilege escalation in public-facing digital identity and access management systems. | A trivial alg: none bypass in a popular JWT library could let attackers forge admin tokens and bypass authentication entirely. For any team managing public-facing APIs or citizen-facing digital services, patching this identity layer is critical to prevent unauthorized access and role escalation. |
| 5 | 2 | CVE-2026-18168 | Finance sector: Critical unauthenticated RCE in IBM Financial Transaction Manager threatens core banking infrastructure with zero workarounds. | Critical unauthenticated RCE in IBM Financial Transaction Manager (CVE-2026-18168) threatens core financial infrastructure. With no workarounds available, Finance sector operators must prioritize patching to safeguard transaction integrity. |
| 5 | 2 | CVE-2026-77290 | TIER 2 SSRF in Janssen IAM's Dynamic Client Registration endpoint directly compromises identity provisioning and OIDC token flows, posing high risk to public-facing Digital Identity gateways. | A new TIER 2 SSRF in the Janssen IAM platform (CVE-2026-77290) allows unauthenticated attackers to bypass identity registration controls and probe internal cloud metadata. Organizations relying on open-source IdPs for citizen or enterprise authentication should verify DCR settings and patch immediately. |
| 4 | 2 | CVE-2026-108183 | Unauthenticated RCE in IBM i job scheduler threatens core banking, government, and healthcare backend workloads reliant on this foundational enterprise OS. | Critical unauthenticated RCE in IBM i’s job scheduler poses a severe lateral movement risk for finance, government, and healthcare backends. Organizations running legacy IBM i systems should prioritize patching and internal network segmentation immediately. |
| 4 | 2 | CVE-2026-130612 | TIER 2 flaw in Apache Camel Core, a cross-sector integration framework explicitly noted for use in government, finance, and healthcare ESBs, enabling unauthenticated secret exfiltration and potential RCE. | Organizations relying on Apache Camel for backend integrations should patch CVE-2026-130612 immediately. This TIER 2 vulnerability allows unauthenticated attackers to extract environment/vault secrets and instantiate arbitrary classes, directly impacting regulated service buses and microservice architectures. |
| 4 | 2 | CVE-2026-137836 | Foundational enterprise email platform underpinning Government, Finance, and Healthcare communications; stored XSS enables account takeover and data exfiltration. | Zimbra Collaboration Suite faces a critical stored XSS flaw that could compromise authenticated sessions across public and private sector email deployments. With a ready-to-use PoC and high impact, organizations relying on ZCS for regulated communications should prioritize gateway filtering and patching. |
| 4 | 2 | CVE-2026-137839 | General infrastructure email platform explicitly tied to Government and Finance critical communications; enables session hijacking and full mailbox access. | A stored XSS flaw in Zimbra Collaboration Suite threatens session integrity across government and finance email deployments. With a ready-to-use PoC and no official patch yet, admins should disable the HTML print renderer or enforce strict CSPs to protect critical communications. |
| 4 | 2 | CVE-2026-137843 | Bypasses authorization controls in enterprise email to grant persistent account access, directly impacting Digital Identity and session management in regulated sectors. | A TIER 2 flaw in Zimbra Collaboration Suite bypasses delegation controls to grant persistent loginAs rights, underscoring how legacy API handlers can undermine identity boundaries in public-facing email infrastructure. |
| 4 | 2 | CVE-2026-137844 | Strong Digital Identity relevance due to cross-account credential generation and 2FA bypass in widely deployed enterprise email platforms used by government and regulated sectors. | Zimbra's cross-account authorization flaw lets attackers bypass 2FA and steal persistent mailbox credentials, posing a severe risk to government and enterprise digital identity infrastructure. Organizations should audit public shares and disable unused app-password features immediately. |
| 4 | 2 | CVE-2026-137845 | Foundational enterprise email and collaboration infrastructure widely deployed across government, healthcare, and finance sectors; authentication bypass directly impacts sensitive organizational data and MFA workflows. | A default reverse-proxy misconfiguration in Zimbra allows attackers to bypass MFA and upgrade app passwords to full sessions. Regulated sectors should prioritize Host-header hardening and app-password policy reviews ahead of vendor patches. |
| 4 | 2 | CVE-2026-137857 | Widely deployed in government and public sector email infrastructure; unauthenticated DoS on a public-facing endpoint threatens availability of critical civic communication channels. | Public-facing email auto-discovery endpoints in government and enterprise deployments are facing a new unauthenticated DoS threat. A ready-to-use PoC targets Zimbra Collaboration Suite, highlighting the need for strict rate-limiting and WAF rules on public-facing infrastructure. |
| 4 | 2 | CVE-2026-142476 | Finance sector relevance: public-facing e-commerce platform flaw enables stored XSS and admin takeover, directly threatening payment processing and transaction data integrity. | Open-source e-commerce platforms handling public transactions face critical risks from unauthenticated file upload flaws. Patching Bagisto to v2.4.11 and restricting file customization options is essential to safeguard payment configurations and customer data. |
| 4 | 2 | CVE-2026-142693 | Directly impacts eIDAS 2.0/EUDI Wallet infrastructure, enabling unauthenticated SSRF that can leak cloud credentials and compromise digital identity wallet APIs. | A TIER 2 SSRF in the walt.id Wallet API highlights how unauthenticated endpoints in digital identity stacks can become gateways for cloud credential theft. For DPI builders, enforcing IMDSv2 and strict ingress controls on wallet APIs is non-negotiable. |
| 4 | 2 | CVE-2026-144253 | Critical messaging middleware (RabbitMQ) with RCE vulnerability impacts finance payment queues and government citizen service data exchange, requiring patching or plugin hardening. | RabbitMQ's federation plugin RCE (CVE-2026-144253) highlights a critical risk for finance and government systems relying on message queues. While authentication barriers exist, internal lateral movement or exposed management UIs could compromise payment processing and citizen data pipelines—patch or disable federation plugins now. |
| 4 | 2 | CVE-2026-144441 | Unauthenticated prototype pollution in MedusaJS e-commerce framework causes public-facing DoS, directly impacting payment processing and transaction infrastructure. | A single crafted request can crash public-facing e-commerce storefronts built on MedusaJS, disrupting payments and customer transactions. As digital retail infrastructure grows, unauthenticated DoS flaws in commerce frameworks highlight the need for strict input validation and WAF protections. |
| 4 | 1 | CVE-2026-87887 | Actively exploited unauthenticated flaw in default cPanel/Plesk backup plugins, compromising multi-tenant hosting infrastructure that underpins government, healthcare, and finance web services. | A TIER 1, actively exploited vulnerability in Acronis Backup plugins for cPanel and Plesk allows unauthenticated attackers to steal credentials and inject malicious backup commands. Hosting providers supporting regulated public services must patch immediately to protect multi-tenant environments. |
| 3 | 2 | CVE-2026-125618 | General infrastructure edge gateway explicitly tied to healthcare, finance, and government deployments for large-file exchanges; unauthenticated RCE risks regulated data pipelines. | Unauthenticated RCE in IBM Aspera HTTP Gateway (CVE-2026-125618) exposes edge-facing file transfer systems widely used by healthcare, finance, and government. Patch to 2.3.6 immediately to secure regulated data exchanges. |
| 3 | 2 | CVE-2026-137834 | TIER 2 stored XSS in enterprise email/collaboration platform enabling session hijack; foundational communication infrastructure widely deployed across regulated and public-sector environments. | Zimbra's Classic Web Client contains a critical stored XSS flaw (CVE-2026-137834) that allows unauthenticated attackers to hijack authenticated sessions via malicious calendar invites. Organizations using Zimbra for enterprise or public communications should migrate to the Modern client or disable auto-add immediately. |
| 3 | 2 | CVE-2026-137835 | TIER 2 stored XSS in Zimbra Collaboration Suite impacts foundational enterprise email infrastructure widely deployed across regulated government, finance, and healthcare environments. | Enterprise email platforms like Zimbra remain critical attack surfaces for DPI. This TIER 2 stored XSS flaw allows mailbox takeover via crafted email display names, highlighting the need to disable legacy web clients and enforce strict display-name filtering in regulated environments. |
| 3 | 2 | CVE-2026-137838 | Enterprise email/collaboration platform widely deployed across government, healthcare, and finance sectors, making account takeover via stored XSS a cross-sector operational risk. | Zimbra Collaboration Suite faces a TIER 2 stored XSS flaw enabling account takeover and data theft. As a foundational email platform across government and regulated sectors, organizations should review public folder sharing and HTML client access until patched. |
| 3 | 2 | CVE-2026-137841 | General infrastructure email/collaboration platform widely deployed in public sector, finance, and healthcare, enabling session theft and data exfiltration in regulated environments. | Zimbra's stored XSS flaw turns shared contacts into session-stealing traps, posing a lateral movement risk for regulated sectors relying on enterprise email. Organizations in finance, healthcare, and government should prioritize disabling the Classic Web Client or restricting address book sharing until patched. |
| 3 | 2 | CVE-2026-137856 | General enterprise email/collaboration infrastructure widely deployed across government, healthcare, and finance sectors, with unauthenticated DoS risk to public-facing endpoints. | Unauthenticated DoS in Zimbra’s GraphQL endpoint threatens enterprise email continuity across government and regulated sectors. Apply WAF rate-limiting or disable the extension until patched. |
| 3 | 2 | CVE-2026-143860 | Unauthenticated file upload in a widely deployed open-source e-commerce framework exposes payment processing and customer financial data to direct RCE, impacting the Finance sector and general digital commerce infrastructure. | E-commerce platforms handling live payments and customer data are prime targets. This unauthenticated upload flaw in a popular open-source framework offers a direct path to RCE, reminding regulated digital storefronts to harden upload endpoints and patch promptly. |
| 3 | 2 | CVE-2026-93648 | General enterprise email/collaboration infrastructure widely deployed in public sector, healthcare, and finance; enables account takeover via crafted calendar invites. | Zimbra's stored XSS flaw (CVE-2026-93648) turns calendar invites into account takeover vectors, impacting public sector and regulated enterprises relying on the platform. Migrate to the Modern client or disable Group Calendar to mitigate. |
| 2 | 2 | CVE-2026-137840 | TIER 2 stored XSS in Zimbra Collaboration Suite, a widely deployed enterprise email platform across commercial and public sector communications. | Enterprise collaboration suites like Zimbra underpin critical communications for public and commercial sectors. This TIER 2 stored XSS in document previews underscores the ongoing risk of session hijacking in widely deployed email infrastructure. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-105479.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106473.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106474.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106476.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106478.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106480.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-106481.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107485.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107561.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108143.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108144.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108146.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108557.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109130.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109146.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110338.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-110481.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-111586.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-112194.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-112253.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115278.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115549.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115555.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115689.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118472.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118743.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118955.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119026.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119106.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119355.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119584.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120069.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120078.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120601.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121835.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121847.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-121883.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-122088.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-124158.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125688.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125689.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125924.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126635.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126923.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126924.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127065.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127067.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128867.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128876.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128877.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129902.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132828.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132829.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133005.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133300.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133442.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-13660.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137848.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137849.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138702.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138703.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141347.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141356.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142651.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142652.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142653.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143869.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143955.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144234.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144237.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144239.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144246.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144247.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144254.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144282.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144304.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144425.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144474.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144475.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144500.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-144501.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16549.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18919.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19214.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19215.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19216.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19689.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-41866.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-41867.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47796.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47797.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47799.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47804.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47805.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47806.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47808.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47810.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47811.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47817.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47820.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47824.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59325.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-60047.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-60048.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-60049.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-60052.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77308.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85027.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-86854.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-87903.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-87905.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93022.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93023.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93025.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93027.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93028.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-96433.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-118469.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-144476.md` — heuristic TIER 3/4
