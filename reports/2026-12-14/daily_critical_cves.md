# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-19 04:36:46Z
- **Reports folder:** `/root/cyberobs-backfill-20261210/reports/2026-12-14`
- **Included count:** 9

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 4 | 2 | CVE-2026-150223 | Finance sector: unauthenticated account takeover in a widely deployed invoicing platform enables financial fraud and sensitive business data exposure. | A Host header poisoning flaw in Invoice Ninja allows unauthenticated account takeover, risking financial fraud and data breaches for businesses relying on the platform. Patch to v5.14.2+ immediately. |
| 4 | 2 | CVE-2026-150811 | Hard-coded JWT secret in a public-facing API framework starter enables authentication bypass and identity assumption, directly impacting Digital Identity infrastructure. | A default JWT secret in a popular Golang API starter could let attackers forge admin tokens and bypass authentication. Developers deploying this framework must rotate secrets immediately to protect digital identity services. |
| 4 | 2 | CVE-2026-151147 | ReDoS in a zero-trust identity-aware access gateway causes multi-tenant DoS, impacting Digital Identity and General Infrastructure availability. | Zero-trust gateways are the new perimeter, but a single malicious regex can stall the entire event loop. CVE-2026-151147 highlights how identity-aware proxies must harden pre-auth processing to protect multi-tenant DPI availability. |
| 4 | 2 | CVE-2026-151534 | TIER 2 DoS in widely used PHP JWT libraries disrupts token-based authentication and OIDC/OAuth flows critical to Digital Identity infrastructure. | A missing PHP extension turns standard JWT verification into a CPU-exhausting DoS vector, threatening the availability of public-facing identity and API gateways. Ensure GMP is installed or upgrade to jwt-framework >= 4.2.9 to protect your authentication endpoints. |
| 3 | 2 | CVE-2026-107105 | General infrastructure endpoint security management platform explicitly tied to government, finance, and healthcare deployments. | A critical authorization bypass in Trellix HX Console enables unauthenticated file uploads to security update directories, risking endpoint protection integrity across government, finance, and healthcare networks. Ensure immediate patching and strict internal network segmentation. |
| 3 | 2 | CVE-2026-112930 | Foundational RTOS flaw impacting IoT edge devices and smart infrastructure telemetry/shells, posing systemic DoS risk to public and industrial digital services. | A single malformed WebSocket frame can permanently lock down Zephyr-based IoT edge devices, disrupting smart infrastructure telemetry and remote management. Patching this TIER 2 flaw is critical for maintaining availability in public and industrial IoT deployments. |
| 3 | 2 | CVE-2026-147453 | Foundational Jakarta EE web framework underpinning public-facing enterprise portals; critical RCE risk via EL injection. | Critical EL injection in Eclipse Mojarra (Jakarta Faces) enables remote code execution in public-facing enterprise portals. Organizations relying on Java EE/Jakarta EE stacks for citizen or customer services should prioritize patching. |
| 3 | 2 | CVE-2026-151154 | General Infrastructure/Telecom: TIER 2 unauthenticated RCE in internet-exposed PBX systems supporting regulated enterprise communications. | Unauthenticated remote code execution in widely deployed PBX systems (CVE-2026-151154) highlights the persistent risk to internet-facing communications infrastructure. Organizations in regulated sectors should verify inbound fax configurations and apply patches immediately. |
| 2 | 2 | CVE-2026-123729 | General-purpose analytics framework explicitly noted for use across government, healthcare, and finance; unauthenticated file read risks exposure of credentials and configs in regulated deployments. | CVE-2026-123729 introduces an unauthenticated path traversal in Posit Shiny's fileInput widget, enabling remote file reads. While a general data science tool, its adoption in government and regulated sectors makes timely patching essential to protect sensitive configurations and credentials. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-103318.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107173.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-112580.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-112929.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113959.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113962.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113973.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113990.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113992.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-115487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125939.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125940.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125941.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125943.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125944.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125945.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125946.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125947.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-130607.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132323.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132324.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132436.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132471.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132473.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132512.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132519.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132551.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132552.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135412.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135912.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138572.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-145195.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147688.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-148997.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150126.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150218.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150220.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150225.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150226.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150227.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150796.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-150804.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151151.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151152.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151153.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151155.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151174.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151175.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151176.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151178.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151179.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151181.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151184.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151186.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151197.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151414.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151499.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151531.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151563.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151626.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151645.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151681.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151682.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151693.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151767.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151769.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151785.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151788.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151790.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151885.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151894.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151900.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151907.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151909.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151910.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151911.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151915.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151916.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151918.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151919.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151968.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151969.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151970.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151971.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151972.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151973.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151974.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-22057.md` — heuristic TIER 3/4
