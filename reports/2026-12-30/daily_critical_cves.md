# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2027-01-01 06:02:41Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-30`
- **Included count:** 9

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-162418 | Unauthenticated authorization bypass in a healthcare LIMS API exposing protected health information (PHI) and diagnostic results. | Healthcare APIs handling patient data must enforce strict server-side authorization; this TIER 2 flaw in CrelioHealth LIMS allows unauthenticated access to PHI, highlighting critical risks in internet-facing clinical systems. |
| 5 | 2 | CVE-2026-162435 | Digital Identity: Critical authentication bypass in Pangolin SSO gateway allows unauthenticated access via path normalization flaw. | Identity gateways secure the front door for digital services; a path normalization flaw in Pangolin (CVE-2026-162435) lets attackers bypass SSO auth rules and reach protected backends without credentials. |
| 4 | 2 | CVE-2026-160280 | Directly impacts session integrity and authorization in web frameworks used for identity providers and public-facing portals, enabling privilege escalation via unbound encrypted cookies. | A cryptographic flaw in the Mojolicious web framework allows authenticated users to swap encrypted cookie values, potentially escalating privileges in identity and session management systems. DPI operators and developers should patch to v9.56 or migrate authorization data to signed cookies to protect public-facing portals. |
| 4 | 2 | CVE-2026-162084 | Unauthenticated SSRF and arbitrary file write in JeecgBoot, a low-code platform widely deployed by government agencies for citizen service portals and digital transformation (Government sector). | An unauthenticated SSRF in a widely adopted government low-code platform could enable attackers to pivot internally and harvest cloud credentials, highlighting the need for strict network segmentation and default credential rotation in public-sector deployments. |
| 4 | 2 | CVE-2026-162085 | Unauthenticated RCE in JeecgBoot, a low-code platform widely deployed by government agencies and state-owned enterprises for internal administrative workflows. | A ready-to-exploit unauthenticated RCE in JeecgBoot underscores the hidden risks of internal low-code platforms supporting government and enterprise operations. Even without public-facing exposure, default unauthenticated endpoints can enable rapid lateral movement, highlighting why strict network segmentation and patch management remain critical for DPI resilience. |
| 3 | 2 | CVE-2026-162394 | Foundational hardware-rooted attestation framework vulnerable to unauthenticated trust-data poisoning, impacting zero-trust and critical infrastructure integrity pipelines. | Unauthenticated internal access can silently poison TPM attestation records in Keylime, breaking zero-trust verification chains. Regulated cloud and critical infrastructure deployments should restrict registrar APIs and monitor for missing TPM fields until patched. |
| 3 | 2 | CVE-2026-162621 | Finance sector relevance due to authorization bypass allowing destruction of transaction and payment records in internet-facing ecommerce deployments. | Ecommerce platforms handling financial transactions face integrity risks when RBAC controls fail. This TIER 2 flaw lets read-only admins permanently purge order and payment data, highlighting the need for strict least-privilege and audit logging in digital commerce infrastructure. |
| 2 | 2 | CVE-2026-162484 | Affects SCADA/ICS in energy and water treatment (critical infrastructure), though report notes no direct mapping to the four core DPI sectors. | Critical path traversal in COPA-DATA zenon SCADA runtime enables unauthenticated RCE. While primarily an OT/ICS risk, it underscores the need for strict network segmentation in energy and water treatment facilities. |
| 2 | 2 | CVE-2026-162589 | Foundational email/collaboration platform widely deployed across public sector and enterprise environments; XSS enables account takeover on internet-facing services. | SOGo groupware faces a Tier 2 XSS flaw enabling full account takeover via crafted emails. While requiring user interaction, its widespread use in public sector and enterprise mail systems makes patching critical for protecting sensitive communications. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-103161.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-105159.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113637.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-113638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137675.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147486.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156523.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156607.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156608.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160256.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160258.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160261.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160265.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160268.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160274.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160276.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160278.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160289.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160305.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160322.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160327.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160334.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160335.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160422.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160423.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160425.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160426.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160427.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160428.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160429.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160436.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160437.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160439.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160442.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-160444.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162133.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162303.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162310.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162317.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162324.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162346.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162355.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162356.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162357.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162359.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162360.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162361.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162368.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162369.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162399.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162417.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162427.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162428.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162431.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162433.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162437.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162443.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162444.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162445.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162485.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162486.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162487.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162492.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162530.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162531.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162532.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162539.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162562.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162568.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162573.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162629.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162638.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162645.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162649.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162659.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162671.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162728.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-162793.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16483.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-68774.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-82030.md` — heuristic TIER 3/4
