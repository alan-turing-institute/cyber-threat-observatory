# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-22 15:07:04Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-21`
- **Included count:** 9

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-156554 | Critical authentication bypass in an internal IdAM component allowing unauthenticated JWT forgery and MFA/OTP bypass, directly impacting Digital Identity infrastructure. | Internal identity platforms aren't immune to critical auth flaws. CVE-2026-156554 exposes how default cache configurations can bypass MFA and forge admin sessions—reminding DPI teams to harden internal IdAM boundaries and enforce loopback defaults. |
| 5 | 2 | CVE-2026-156781 | Critical authentication bypass in a widely used JWT/SSO library directly impacts Digital Identity infrastructure and public-sector access systems. | A TIER 2 flaw in Authlib's joserfc library allows attackers to forge HS256 JWT tokens using public keys, bypassing authentication in SSO and identity providers. Critical for national digital identity and public-sector systems relying on JWT validation. |
| 4 | 2 | CVE-2026-147203 | Authentication bypass in enterprise AD/LDAP integration plugin enables account takeover, directly impacting Digital Identity and IdAM systems across regulated sectors. | Enterprise WordPress sites relying on AD/LDAP for SSO face a critical identity binding flaw. Attackers with valid directory credentials can hijack admin accounts via attribute collisions—patch your IdAM plugins immediately. |
| 4 | 2 | CVE-2026-156537 | Direct authentication bypass in a widely used FastAPI middleware compromises API access control and credential validation, impacting public-facing digital identity and access management infrastructure. | A critical logic flaw in a popular FastAPI authentication library allows attackers to bypass credential checks entirely using arbitrary headers. Organizations relying on public-facing APIs for citizen or enterprise access should prioritize patching to protect their identity and access control layers. |
| 4 | 2 | CVE-2026-156851 | Foundational DNS infrastructure vulnerability that can cause cascading availability failures across government, finance, healthcare, and digital identity services relying on public name resolution. | Unauthenticated DoS in Knot DNS can permanently exhaust connection tables on internet-facing resolvers, threatening the availability of critical public and regulated services that depend on reliable name resolution. Patch or disable QUIC/XDP to protect your DNS infrastructure. |
| 4 | 2 | CVE-2026-156952 | General infrastructure DoS in Semantic MediaWiki, widely deployed on government portals and public-sector knowledge bases, risking complete site outages via unauthenticated queries. | Public-facing government portals and knowledge bases running Semantic MediaWiki face a high-impact, unauthenticated DoS risk. A ready-to-use PoC can exhaust PHP workers and take down critical public documentation sites—patch to 7.5.0 or enforce strict request size limits now. |
| 3 | 2 | CVE-2026-155750 | General infrastructure wiki platform explicitly noted for government and enterprise deployment, posing authenticated session hijacking risks to internal knowledge management systems. | Stored XSS in XWiki's Live Data macro lets low-privilege editors bypass HTML sanitization and run arbitrary JavaScript. As a TIER 2 flaw in a platform widely adopted by government and enterprise wikis, it underscores the critical need to patch internal collaboration tools and enforce strict edit permissions. |
| 3 | 2 | CVE-2026-156852 | TIER 2 DoS in Knot DNS (DoT) impacts foundational internet infrastructure, directly affecting government and public service domain resolution stability. | DNS stability underpins every digital public service. This TIER 2 DoS flaw in Knot DNS’s DNS-over-TLS implementation highlights why foundational infrastructure hardening remains critical for government and regulated sectors. |
| 2 | 2 | CVE-2026-156555 | Foundational VPN management infrastructure for public and private sector remote access, with critical authentication bypass impacting network segmentation and secure access controls. | A race condition in WGDashboard allows unauthenticated attackers to hijack admin sessions and take over WireGuard VPN configurations. While API keys are disabled by default, public-facing or misconfigured dashboards in regulated environments face immediate risk—patch to v4.3.5 or disable the feature. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-111799.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125713.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126043.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127022.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128843.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-128844.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-129145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-131799.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135064.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137900.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140259.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140307.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141174.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141176.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-146849.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149407.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152231.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152665.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-154392.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155241.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155264.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155270.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155386.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155402.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155758.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155957.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156252.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156521.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156534.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156548.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156562.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156563.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156571.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156577.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156644.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156674.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156782.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156783.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156848.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156923.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-1955.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-2353.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67441.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75066.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75067.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75068.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75069.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75073.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-75585.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-76064.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77435.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77437.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-77861.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85269.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85465.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-94552.md` — heuristic TIER 3/4
- `TIER_4_CVE-2026-156846.md` — heuristic TIER 3/4
