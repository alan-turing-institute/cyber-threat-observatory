# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-25 01:36:07Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-23`
- **Included count:** 28

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-12096 | Directly compromises enterprise IdP/SSO token validation, enabling authentication bypass and impersonation in centralized Digital Identity infrastructure. | A TIER 2 flaw in IBM Security Verify Access allows remote attackers to bypass SSO token validation, posing a direct risk to centralized Digital Identity gateways. Patching and strict federation endpoint controls are critical for protecting public and enterprise access layers. |
| 5 | 2 | CVE-2026-12140 | RCE in IBM Security Verify Access IAM gateways threatens national digital identity infrastructure, enabling credential theft and session hijacking across government, finance, and healthcare SSO services. | Critical RCE in IBM Security Verify Access (CVE-2026-12140) exposes enterprise IAM gateways to credential theft and session hijacking. Patch immediately to protect government, finance, and healthcare SSO endpoints from deserialization attacks. |
| 5 | 2 | CVE-2026-125351 | Critical unauthenticated RCE in internet-facing IAM gateways directly impacts Digital Identity infrastructure handling SSO, OAuth/OIDC, and credential verification. | Unauthenticated RCE in IBM’s identity gateways exposes a critical attack surface for digital public infrastructure. With no workarounds available, organizations relying on SSO and OAuth federation must prioritize immediate patching to protect citizen and enterprise access flows. |
| 5 | 2 | CVE-2026-13254 | Digital Identity sector: Cryptographic signature bypass in IBM IAM/SSO platforms compromises authentication trust anchors and session integrity. | IBM IAM platforms face a cryptographic validation flaw enabling SSO token forgery. Critical for Digital Identity infrastructure relying on Verify Access for secure federation. |
| 5 | 2 | CVE-2026-13255 | Digital Identity sector: cryptographic validation flaw in core IdP/SSO platforms impacting authentication trust anchors for public and enterprise services. | A TIER 2 cryptographic validation weakness in IBM Security Verify Access could undermine SSO trust anchors for public and enterprise digital identity services. While configuration-dependent, it highlights the critical need for strict crypto enforcement in internet-facing IdP deployments. |
| 5 | 2 | CVE-2026-13261 | Critical cryptographic validation flaw in IBM Security Verify Access/Identity gateways directly impacts national Digital Identity ecosystems and SSO/federation services. | A Tier 2 vulnerability in IBM's identity gateways could bypass cryptographic validation for SSO and federation endpoints. For DPI operators, this underscores the need to audit IdAM configurations and apply interim fixes to protect national digital identity infrastructure. |
| 5 | 2 | CVE-2026-13296 | Tier 2 authentication bypass in IBM Security Verify Access Federation Runtime directly impacts Digital Identity sector and national federated identity infrastructure. | IBM Security Verify Access faces a Tier 2 authentication bypass in its Federation Runtime, threatening SSO gateways and federated trust in national digital identity stacks. Patching is critical for IdAM resilience. |
| 5 | 2 | CVE-2026-158879 | Critical OAuth authentication bypass in InsForge IdP enables trivial account takeover via unverified email linking, directly impacting Digital Identity infrastructure. | A TIER 2 flaw in InsForge's OAuth flow lets attackers hijack accounts using unverified emails from providers like GitHub. For any org relying on open-source IdPs, this highlights the critical need to enforce email verification before identity linking. |
| 5 | 2 | CVE-2026-16698 | TIER 2 token validation bypass in IBM Security Verify Access/Identity Access appliances; critical Digital Identity sector impact on SSO gateways and national identity infrastructure. | Unauthenticated token validation bypass in IBM Security Verify Access could compromise SSO gateways and identity infrastructure. Critical for Digital Identity sectors relying on robust IAM federation and token security. |
| 5 | 2 | CVE-2026-16820 | Critical unauthenticated authentication bypass in IBM Security Verify Access/Verify Identity Access, core Digital Identity gateways handling SSO and federation. | Unauthenticated attackers can bypass authentication on IBM Security Verify Access and Verify Identity Access appliances, risking full account takeover on internet-facing SSO gateways. Patch immediately to protect your identity perimeter. |
| 5 | 2 | CVE-2026-16995 | Critical RCE in IBM Security Verify Access IdAM appliances impacts Digital Identity sector via SSO and access gateway compromise. | IBM Security Verify Access faces a critical RCE vulnerability (CVE-2026-16995) via Java deserialization, threatening SSO and identity gateway integrity. DPI operators should prioritize patching and WAF mitigations to protect national digital identity infrastructure. |
| 5 | 2 | CVE-2026-17205 | Critical authentication bypass in IBM Security Verify Access/Identity gateways directly compromises enterprise SSO and IdAM infrastructure, a foundational component for regulated and public digital services. | A CVSS 9.8 authentication bypass in IBM’s core IdAM gateways lets attackers skip credentials entirely and hijack SSO sessions. For any organization relying on federated identity or public-facing access portals, patching this edge-facing vulnerability is now a top priority. |
| 5 | 2 | CVE-2026-19495 | Critical unauthenticated token forgery in IBM identity gateways directly compromises SSO and federation controls, matching strict Digital Identity sector criteria. | Unauthenticated token forgery in IBM Security Verify Access could let attackers bypass SSO and impersonate users at scale. For DPI operators, this underscores the need to harden identity gateways and enforce reverse proxy routing before patching. |
| 4 | 2 | CVE-2026-130564 | Directly impacts the Digital Identity sector by exploiting OAuth/OIDC SSO account-linking flows to bypass email verification and enable remote account takeover in enterprise middleware. | Enterprise SSO configurations that enable third-party provider linking can inadvertently bypass email verification, turning OAuth/OIDC flows into account takeover vectors. Ensure provider-linking features remain disabled by default and audit IdP trust boundaries in your identity middleware. |
| 4 | 2 | CVE-2026-158188 | TIER 2 authentication bypass in Google’s MCP Toolbox OIDC middleware, directly impacting Digital Identity and internal database access controls via missing JWT issuer validation. | A TIER 2 flaw in Google’s MCP Toolbox reveals how skipping JWT issuer validation can bypass OIDC authentication in internal AI-agent middleware. For DPI and regulated environments, this underscores the critical need for strict claim validation in identity-aware database gateways. |
| 4 | 2 | CVE-2026-158821 | Unauthenticated SQLi in a self-hosted project management platform explicitly adopted by government bodies and regulated sectors for data sovereignty, risking credential harvesting and internal data exposure. | Public sector and regulated organizations relying on self-hosted project management tools for data sovereignty should verify their web2project deployments. An unauthenticated SQL injection in the default sign-up handler could expose internal credentials and project data if network segmentation is misconfigured. |
| 4 | 2 | CVE-2026-158933 | Critical API gateway flaw enabling admin takeover and session hijacking, directly threatening Digital Identity and General Infrastructure for regulated/public services. | API gateways are the backbone of modern digital public infrastructure, but a stored XSS flaw in Gravitee’s Developer Portal could let attackers hijack admin sessions and seize full organizational control. Patching and strict role management are essential to protect citizen-facing API ecosystems. |
| 4 | 2 | CVE-2026-158941 | Unauthenticated DoS/RCE in Janus WebRTC gateways threatens Healthcare (telehealth), Government (citizen portals), and Finance (secure support) real-time communication workflows. | Default-configured Janus WebRTC servers can be crashed by a single audio packet, risking telehealth and citizen service outages. Patch to v0.16.6/v1.4.6 or enforce API secrets immediately to secure your real-time infrastructure. |
| 4 | 2 | CVE-2026-159131 | Unauthenticated SSRF in the Reva cloud gateway, widely deployed across European public-sector and research infrastructure, enabling trivial internal network reconnaissance. | A trivial, unauthenticated SSRF in the OpenCloud/Reva gateway is exposing internal networks across European public-sector and research cloud deployments. Patch to v2.52.0 or restrict the /sciencemesh/* proxy route immediately to block reconnaissance pivots. |
| 4 | 2 | CVE-2026-159132 | Digital Identity sector: bypasses multi-tenant session binding and RBAC authorization, enabling cross-tenant identity spoofing and admin privilege escalation. | Multi-tenant identity gateways are only as secure as their server-side session validation. This TIER 2 flaw demonstrates how a spoofed header can break tenant isolation and escalate to admin roles, underscoring why identity binding must never be trusted from the client. |
| 4 | 2 | CVE-2026-159141 | Authentication bypass and SSO session hijacking in a widely deployed file-sharing platform, directly impacting digital identity and access management controls. | File-sharing platforms are critical for enterprise collaboration, but a case-sensitivity flaw in FileGator could let attackers bypass authentication or hijack SSO admin sessions. Patch to v8.1.3 immediately to protect your digital identity infrastructure. |
| 4 | 2 | CVE-2026-159152 | TIER 2 missing authentication in facileManager exposes SSH keys for DNS/DHCP/firewall management, posing high risk to Government and General Infrastructure networks. | Unauthenticated access to internal IT management consoles can cascade into full infrastructure compromise. CVE-2026-159152 highlights why network segmentation and key rotation are non-negotiable for government and enterprise DNS/DHCP environments. |
| 4 | 2 | CVE-2026-159155 | Authorization bypass in Netmaker zero-trust VPN gateway enables cross-network lateral movement, directly impacting Government and Finance remote access and network segmentation controls. | Zero-trust gateways are the backbone of secure remote access for government and financial services. This TIER 2 authorization bypass in Netmaker shows how a single authenticated account can pivot across tenant networks, underscoring the need for strict scope validation in critical infrastructure. |
| 4 | 2 | CVE-2026-159157 | Password reset poisoning in SonicJS enables account takeover, directly impacting Digital Identity authentication and credential recovery flows. | A flawed Origin header check in SonicJS lets attackers poison password reset links, turning routine recovery emails into account takeover vectors. Patching or enforcing trusted origins is critical for any internet-facing identity service. |
| 4 | 2 | CVE-2026-159177 | Directly bypasses OIDC/ForwardAuth edge gateways, compromising Digital Identity access controls for public-facing services. | A single semicolon in a URL path can bypass OIDC and ForwardAuth gateways in GoDoxy reverse proxies. Ensure your edge infrastructure is patched to v0.36.0+ to maintain secure digital identity boundaries. |
| 4 | 2 | CVE-2026-81752 | Affects ZITADEL IdAM platforms, causing instance-wide authentication disruption and username integrity loss across tenants, directly impacting Digital Identity infrastructure. | Open-source IdP ZITADEL faces a TIER 2 flaw allowing instance-wide login disruption via wildcard domain injection. Patch to v4.23.0 or enable domain validation to protect your identity infrastructure. |
| 3 | 2 | CVE-2026-157171 | TIER 2 remote crypto bypass in NASA CryptoLib impacts government space infrastructure and ground-station communications, aligning with the Government sector. | A TIER 2 remote integer underflow in NASA’s CryptoLib could compromise spacecraft-to-ground communications. While niche, it highlights the critical need for rigorous crypto validation in government space infrastructure. |
| 3 | 2 | CVE-2026-158822 | Healthcare sector impact via path traversal exposing PHI and triggering HIPAA compliance obligations in self-hosted medical record deployments. | Default self-registration in self-hosted health apps can bypass authentication barriers, turning a path traversal flaw into direct PHI exfiltration. A reminder that healthcare deployments must enforce strict access controls and network segmentation. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2025-13517.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108393.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-11924.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126058.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12637.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12674.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12829.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12830.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12836.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12837.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12838.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12839.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12840.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12861.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12870.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12873.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12886.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128880.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128883.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12928.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-12929.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130558.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130559.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130568.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130570.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-13123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-13274.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-133123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138757.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138759.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138761.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138762.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138763.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-14284.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-14576.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-14577.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-14578.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-14599.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-15363.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-15364.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154691.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155723.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155833.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155945.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156463.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156610.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157120.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157172.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158149.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158150.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158191.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158193.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158196.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158226.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158227.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158228.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158229.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158230.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158501.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158531.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158553.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158560.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158713.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158803.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158804.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158806.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158811.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158827.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158828.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158883.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158884.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158885.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158886.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158887.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158900.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158934.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158942.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158943.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158944.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158945.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158946.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158951.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158959.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158981.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158983.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158986.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-158987.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159003.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159017.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159031.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159088.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159120.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159121.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159133.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159139.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159154.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159156.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159162.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159169.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159173.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159176.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159182.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-159185.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-17127.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18339.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-18820.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-19497.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-46422.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-48730.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-50531.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-50533.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-50535.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-50537.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-52728.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-6054.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-61796.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76065.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-82167.md` — heuristic TIER 3/4
