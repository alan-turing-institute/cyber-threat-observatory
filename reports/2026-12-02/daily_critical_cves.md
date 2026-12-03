# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-03 22:19:16Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-02`
- **Included count:** 21

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-142005 | Critical unauthenticated RCE in Wren:AM, a foundational enterprise IdP/SSO platform, directly compromises authentication, session management, and credential recovery workflows central to digital identity infrastructure. | Unauthenticated remote code execution in Wren:AM (CVE-2026-142005) exposes a critical risk to enterprise identity providers and SSO gateways. Organizations relying on this IdP for digital identity and access management should immediately apply WAF mitigations or patch to 15.3.1 to protect authentication and credential recovery workflows. |
| 5 | 2 | CVE-2026-142217 | High-impact SAML signature wrapping flaw in pysaml2 enables authentication bypass and identity spoofing, directly threatening digital identity infrastructure and public-sector/healthcare SSO deployments. | A critical XML signature wrapping flaw in the widely used pysaml2 library could allow attackers to forge SAML tokens and bypass authentication. Organizations relying on SAML for citizen services, healthcare portals, or enterprise SSO should prioritize patching to protect their digital identity foundations. |
| 5 | 2 | CVE-2026-142239 | Critical SAML signature bypass in SimpleSAMLphp enables forged authentication/logout requests, directly impacting federated identity infrastructure across government, finance, and healthcare sectors. | A critical flaw in SimpleSAMLphp allows attackers to forge SAML requests using a publicly exposed test key, bypassing authentication on internet-facing identity providers. Organizations relying on federated SSO must patch immediately to prevent session hijacking and forced logouts across their digital services. |
| 5 | 2 | CVE-2026-142242 | Directly impacts foundational token-based authentication and OAuth/OIDC identity providers, risking widespread service disruption for public-facing digital identity infrastructure. | A TIER 2 DoS in the widely used JJWT library could crash public-facing identity providers and OAuth endpoints via simple compressed payloads. Patching is critical to protect the authentication backbone of digital public services. |
| 5 | 2 | CVE-2026-142450 | Directly impacts Keycloak and core IdAM/enterprise runtimes, enabling unauthenticated DoS against public-facing identity and regulated service endpoints. | A ready-to-use PoC can crash public-facing identity providers like Keycloak with zero authentication or active streams. With no configuration workarounds available, patching Netty-based IdAM and enterprise runtimes is critical to prevent widespread service outages. |
| 5 | 2 | CVE-2026-142551 | Digital Identity: Compromises OAuth/OIDC token validation in public-facing services, enabling trivial authentication bypass and account takeover across identity infrastructure. | A critical authentication bypass in JWTKit allows attackers to reuse OAuth/OIDC tokens across applications, threatening digital identity systems that rely on social login. Public and regulated services should patch to v5.8.0 immediately to prevent trivial account takeover. |
| 4 | 2 | CVE-2026-142296 | Directly compromises SSO authentication and session management in edge proxies, impacting Digital Identity infrastructure and federated access controls. | SSO redirect flaws in reverse proxies can leak session codes and hijack authenticated users, underscoring the need for strict validation in Digital Identity stacks. Patching edge infrastructure is critical to protect federated access flows. |
| 4 | 2 | CVE-2026-142440 | Impacts Keycloak (Digital Identity sector) and core enterprise networking stacks via unauthenticated DoS, threatening availability of public-facing IdAM and cloud infrastructure. | A new TIER 2 DoS flaw in Netty’s DNS codec threatens the availability of Keycloak and other enterprise IdAM platforms. With a detailed PoC available and no config-based mitigations, patching is critical for government and regulated sectors relying on these identity stacks. |
| 4 | 2 | CVE-2026-142441 | Bypasses IP access controls in Netty, directly impacting Keycloak identity providers and enterprise infrastructure by exposing authentication and token issuance endpoints. | A logic flaw in Netty’s IP filtering could silently drop REJECT rules, leaving Keycloak identity providers and enterprise APIs exposed to unauthorized access. Ensure your CIDR configurations are flat and enforce controls at the perimeter firewall. |
| 4 | 2 | CVE-2026-142550 | Digital Identity: Unauthenticated remote DoS in JWTKit crashes public-facing authentication services, disrupting token verification and identity access management flows. | A single oversized integer in a JWT header can crash public-facing identity services before signature verification even runs. Organizations relying on JWTKit for digital identity infrastructure must patch immediately to prevent trivial, unauthenticated denial-of-service attacks. |
| 4 | 2 | CVE-2026-69180 | Direct payment forgery in a commerce platform compromises transaction integrity and financial processing, aligning with Finance sector risk profiles. | Unauthenticated attackers can forge Stripe webhooks to mark orders as paid without actual payment in TastyIgniter. This TIER 2 flaw highlights critical risks in default payment gateway configurations for commerce and financial infrastructure. |
| 4 | 2 | CVE-2026-76811 | Government sector: SSRF in CKAN MCP Server enables unauthenticated cloud metadata exfiltration, directly impacting public-sector open-data portals and AI integrations. | Governments worldwide rely on CKAN for open-data portals, but a new unauthenticated SSRF flaw in its AI/agent bridge could let attackers pivot to internal cloud metadata. Patch to v0.4.110 or disable automatic redirects to protect public-sector data infrastructure. |
| 4 | 2 | CVE-2026-76812 | Directly impacts government open data infrastructure (CKAN portals) by enabling unauthenticated SSRF and cloud credential theft in AI agent bridges. | Government open data portals leveraging AI agents should prioritize patching this TIER 2 SSRF in the CKAN MCP Server. Unauthenticated access could lead to cloud credential theft if internal bridges are exposed, highlighting the need for strict network segmentation in public-sector data infrastructure. |
| 4 | 2 | CVE-2026-76813 | Impacts government open data portals (e.g., data.gov, dati.gov.it) by enabling unauthenticated DoS against the CKAN MCP Server, disrupting citizen access to civic datasets. | National open data portals rely on CKAN to serve civic datasets to the public. A new unauthenticated DoS flaw in its MCP server could freeze government data access—patching or restricting HTTP transport is critical for public-sector resilience. |
| 3 | 2 | CVE-2026-135275 | Foundational Node.js web framework component with broad transitive reach across enterprise and public-sector APIs, risking service availability for citizen-facing and regulated digital services. | A TIER 2 DoS in a widely used Node.js multipart parser could silently stall public-facing APIs. Patching @fastify/busboy or enabling handler timeouts is critical for maintaining availability in government and enterprise web services. |
| 3 | 2 | CVE-2026-136858 | Critical CI/CD infrastructure flaw enabling unauthenticated agent takeover and supply chain compromise, relevant to regulated software delivery pipelines. | A critical authorization bypass in JetBrains TeamCity allows unauthenticated attackers to hijack build agents and exfiltrate pipeline secrets. As CI/CD platforms underpin modern DPI software delivery, immediate patching and strict network segmentation are essential to safeguard public and regulated supply chains. |
| 3 | 2 | CVE-2026-141353 | Government sector relevance via NASA/aerospace/defense simulation deployment, posing lateral movement risks on internal research networks. | Default-enabled, unauthenticated services in government research tools can become easy lateral-movement vectors. CVE-2026-141353 in NASA's Trick environment underscores the need for strict internal network segmentation and patching in defense and aerospace pipelines. |
| 3 | 2 | CVE-2026-142209 | TIER 2 path traversal in sabre/dav PHP library underpins widely deployed enterprise collaboration platforms (Nextcloud, ownCloud) critical for secure file sharing in regulated environments. | A TIER 2 path traversal flaw in the sabre/dav PHP library could allow authenticated attackers to escape WebDAV roots and read/write arbitrary files. Organizations running Nextcloud or ownCloud for secure document management should prioritize patching to >4.7.1. |
| 3 | 2 | CVE-2026-142254 | Widely deployed by government and healthcare institutions for citizen feedback and research, making account takeover a direct risk to public-sector data integrity and operational surveys. | Public sector and healthcare organizations relying on LimeSurvey for citizen feedback should patch immediately. This TIER 2 flaw allows account takeover via expired reset keys, threatening the integrity of institutional research and public data collection. |
| 3 | 2 | CVE-2026-142443 | General infrastructure flaw in Netty affecting enterprise identity providers (Keycloak) and regulated platforms, risking availability of critical backend services. | Legacy protocol handlers can still bring down modern identity and enterprise platforms. This TIER 2 Netty DoS highlights why disabling unused codecs like SPDY is a quick win for infrastructure resilience. |
| 3 | 2 | CVE-2026-59414 | Foundational Java framework powering public-sector and regulated enterprise web services; authorization bypass impacts internet-exposed digital infrastructure. | Spring Boot's path-matching flaw (CVE-2026-59414) bypasses authorization on public-facing APIs—reminding us that foundational frameworks underpinning government and regulated services need immediate patching. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-103154.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-104375.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107163.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109416.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109418.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109419.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109420.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109421.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113367.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125666.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125670.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125682.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125684.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125692.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125693.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125737.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130319.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135284.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136612.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136952.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136955.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136957.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136959.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138697.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138709.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138710.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138711.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138712.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138713.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138714.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138715.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138717.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138718.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138720.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138721.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138722.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138723.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138726.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138727.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140045.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141093.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141591.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141595.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141596.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141598.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141599.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142033.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142034.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142035.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142036.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142037.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142038.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142039.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142040.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142041.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142057.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142062.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142064.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142068.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142136.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142151.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142187.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142190.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142191.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142192.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142194.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142211.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142216.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142225.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142226.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142228.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142230.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142246.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142250.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142253.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142278.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142279.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142295.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142307.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142322.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142333.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142456.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142494.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142499.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142501.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142502.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-142612.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18543.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18764.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59330.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59331.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59333.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59367.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59381.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59383.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59416.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59425.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59433.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59435.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59444.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-61657.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76094.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76099.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-80325.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-80326.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93356.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93359.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93360.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93361.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93362.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95800.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-138719.md` — heuristic TIER 3/4
