# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-01 13:43:31Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-11-30`
- **Included count:** 14

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-115422 | Critical authorization bypass in 389 Directory Server/FreeIPA enables unauthenticated recovery of Kerberos realm keys, directly compromising core Digital Identity infrastructure. | A default configuration flaw in widely deployed FreeIPA environments allows attackers to silently extract Kerberos master keys via LDAP side-channels. For Digital Identity teams, this underscores the critical need to harden directory access controls and enforce network segmentation. |
| 5 | 1 | CVE-2026-120705 | TIER 1 unauthenticated XML injection/SSRF in GeoServer, actively exploited in the wild and directly impacting government geospatial data platforms, land registries, and emergency response mapping. | GeoServer's default public-facing WFS endpoint is being actively exploited for unauthenticated file reads and SSRF, creating a critical pivot for RCE. Government agencies and public-sector GIS deployments must patch immediately or restrict anonymous access to protect land registry and emergency mapping infrastructure. |
| 5 | 1 | CVE-2026-129243 | Critical authorization bypass in GeoServer enabling unauthenticated RCE, heavily impacting government and public sector geospatial data services (CISA KEV). | GeoServer's default public-facing deployment makes this TIER 1 authorization bypass a critical risk for government and public sector infrastructure. With active exploitation in the wild and a CISA KEV listing, immediate patching is essential to prevent full system compromise. |
| 5 | 2 | CVE-2026-137019 | Critical privilege escalation in a confidential computing identity runtime via FIDO2 registration, directly impacting Digital Identity infrastructure and IdP deployments. | A critical flaw in confidential computing identity runtimes allows attackers to hijack FIDO2 registration and escalate to admin privileges. For DPI architects relying on secure identity providers, this underscores the need for server-side handle validation and strict role-manifest controls. |
| 4 | 1 | CVE-2023-54424 | Unauthenticated SQLi in municipal smart parking platforms exposes citizen PII and disrupts government-managed civic infrastructure. | Smart city infrastructure isn't just about convenience—it's a critical government service. This Tier 1 SQLi in widely deployed municipal parking systems highlights how unpatched civic tech can directly compromise citizen privacy and public trust. |
| 4 | 2 | CVE-2023-54425 | Actively exploited unauthenticated RCE in Kedacom surveillance platforms widely deployed across government and public safety infrastructure. | Critical infrastructure alert: Unauthenticated RCE in Kedacom surveillance servers is being actively exploited in the wild. Government and public safety agencies must immediately apply WAF mitigations or patch to protect citizen-facing monitoring networks. |
| 4 | 2 | CVE-2026-125092 | Foundational API gateway authentication bypass impacting Finance, Government, Healthcare, and Digital Identity sectors relying on Kong for edge security and access control. | Kong Gateway's edge routing flaw lets attackers bypass authentication plugins via a simple URI fragment, exposing protected APIs across finance, government, and healthcare deployments. Patch or filter raw '#' characters at the network edge immediately. |
| 4 | 2 | CVE-2026-137022 | Directly impacts Digital Identity infrastructure by allowing unauthenticated admin role takeover via flawed FIDO2/OIDC bootstrap logic in confidential computing runtimes. | A logic flaw in a confidential computing runtime could let attackers bypass FIDO2 and OIDC controls to claim admin privileges. For DPI identity services, this underscores the critical need to harden bootstrap and role-provisioning logic in zero-trust architectures. |
| 4 | 2 | CVE-2026-137182 | Critical authentication bypass in Tinyauth, a dedicated IdAM server, directly impacting Digital Identity infrastructure and access control enforcement. | A trivial header manipulation can bypass authentication in Tinyauth deployments, highlighting the risks of trusting client-supplied inputs in public-facing IdAM stacks. Quick Nginx config fixes are available pending patches. |
| 3 | 2 | CVE-2026-125089 | Foundational API gateway flaw causing silent write failures, impacting cross-sector regulated services relying on Kong for public-facing infrastructure. | Enterprise API gateways are the backbone of regulated digital services, but a silent caching flaw in Kong Gateway could corrupt critical data without triggering alerts. Patching infrastructure-level integrity risks is essential for Finance, Healthcare, and Government deployments. |
| 3 | 2 | CVE-2026-139990 | Unauthenticated SQLi in widely deployed open-source ITSM platform GLPI, explicitly tied to public-sector and enterprise asset/service management deployments. | GLPI, a staple open-source ITSM platform for public-sector and enterprise environments, faces a critical unauthenticated SQL injection flaw. Patch to 11.0.9 immediately to prevent full database extraction and credential compromise. |
| 3 | 2 | CVE-2026-92440 | General infrastructure API gateway flaw bypassing default auth/authz controls, directly impacting edge security for public and regulated digital services. | A default configuration flaw in Kong Gateway allows unauthenticated bypass of route-scoped security plugins. Organizations running public-facing APIs should immediately enforce strict routing or patch to protect citizen and enterprise services. |
| 2 | 2 | CVE-2026-125083 | TIER 2 authentication bypass in Kong Gateway's vault-auth plugin impacts API infrastructure foundational to Digital Identity, Finance, and Government service deployments. | API gateways are the front door for digital public services. This TIER 2 flaw in Kong Gateway allows low-privilege users to bypass secret rotation and impersonate higher-privilege consumers via stale Vault credentials. Patching is critical for regulated environments relying on API-driven identity and data flows. |
| 2 | 2 | CVE-2026-93329 | TIER 2 SSRF in Google Cloud's foundational AI agent hosting layer impacts the cloud infrastructure underpinning enterprise and public-sector AI deployments. | A TIER 2 SSRF in Google Cloud’s Gemini Enterprise Agent Platform shows how default cloud AI deployments can leak private storage data. Public-sector and regulated enterprises building AI agents should verify service account permissions and redeploy patched templates immediately. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-102735.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107690.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107691.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107934.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108122.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-109159.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-116770.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119225.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-119226.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125019.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125628.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127072.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127147.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127149.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127150.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127167.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128967.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129973.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-136125.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137018.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137021.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137024.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137026.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137181.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137184.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137186.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137198.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137903.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138397.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138438.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138650.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138651.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138700.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139876.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139878.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139882.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139903.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139986.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140009.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140010.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140095.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140097.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-56476.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-56477.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-79626.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-80306.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-90638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-90958.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-93583.md` — heuristic TIER 3/4
