# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-20 15:35:50Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-19`
- **Included count:** 8

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-155441 | Core Digital Identity infrastructure vulnerability affecting MIT Kerberos 5's kadmind service, enabling potential RCE/DoS on internal authentication realms used by government and regulated enterprises. | A critical memory corruption flaw in MIT Kerberos 5's administration server could allow authenticated attackers to crash or compromise core identity infrastructure. For DPI and regulated sectors relying on Kerberos for SSO and access control, patching to 1.22.5 and hardening internal ACLs is essential to protect authentication realms. |
| 4 | 2 | CVE-2026-150191 | Breaks TLS certificate chain verification in wolfSSL, directly impacting digital identity, secure financial transactions, healthcare data protection, and government communications. | A certificate verification flaw in wolfSSL could undermine the foundational trust model for TLS across regulated sectors. While requiring a specific build configuration, it highlights the critical need to audit crypto library deployments in digital identity and financial infrastructure. |
| 4 | 2 | CVE-2026-156004 | Digital Identity: Bypasses OIDC/SSO authentication by trusting unverified email claims, enabling full account takeover and undermining identity verification standards. | OIDC isn't just a login button—it's a trust boundary. CVE-2026-156004 shows how skipping email_verified and sub checks in SSO flows can hand attackers admin keys. A stark reminder for any team integrating identity providers: validate claims, not just emails. |
| 4 | 2 | CVE-2026-156180 | Directly impacts JWT/JWE token validation in Digital Identity systems, enabling authentication bypass and trusted-party impersonation in regulated access flows. | A TIER 2 flaw in a widely used PHP JWT library allows cryptographic token forgery and authentication bypass. Digital identity teams relying on ECDH-SS key agreement should patch or isolate keysets to protect public-facing and regulated access endpoints. |
| 3 | 2 | CVE-2026-156102 | General-purpose data science framework explicitly tied to government research, healthcare analytics, and financial modeling deployments, where server API takeover poses significant data and compute risks. | Researchers and analysts in regulated sectors should patch JupyterLab immediately: a crafted Vega chart can bypass trust checks and grant attackers full server API access, risking sensitive datasets and compute resources. |
| 3 | 2 | CVE-2026-91974 | TIER 2 unauthenticated RCE in Xen Orchestra virtualization management appliance, a foundational infrastructure layer that hosts regulated and public digital services. | Internal management plane vulnerabilities like CVE-2026-91974 in Xen Orchestra can bypass network segmentation and compromise entire virtualization stacks. For DPI operators, securing hypervisor controllers and enforcing strict admin subnet access is critical to prevent lateral movement across public service infrastructure. |
| 2 | 2 | CVE-2026-156035 | General infrastructure RDP proxy widely deployed in public-sector and enterprise remote access; DoS directly impacts availability of critical gateway services. | CVE-2026-156035 exposes a race condition in FreeRDP proxy that can crash RDP gateways and terminate all active sessions. Public-sector and enterprise remote access teams should patch to 3.34.0+ or disable rdpdr interception to maintain service availability. |
| 2 | 2 | CVE-2026-156099 | TIER 2 dependency confusion in JupyterLab/Notebook poses RCE risks to data science and research infrastructure widely deployed across government, healthcare, and finance environments. | Data science teams in regulated sectors should patch JupyterLab/Notebook immediately. A TIER 2 dependency confusion flaw could let attackers execute code on research servers via a simple UI click, risking sensitive datasets and internal credentials. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-102575.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-103759.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-105462.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-116024.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125928.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125929.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125930.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125931.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125962.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151203.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156008.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156009.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156010.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156012.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156016.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156017.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156018.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156022.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156024.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156025.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156026.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156028.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156030.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156034.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156038.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156092.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156093.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156094.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156098.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156100.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156101.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156103.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156104.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156105.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156107.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156116.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156117.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156125.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156127.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156131.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156132.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156135.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156138.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156143.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156144.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156147.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156148.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156171.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156175.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156179.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-21207.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85461.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85462.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85463.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-85472.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-91975.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-91976.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-95681.md` — heuristic TIER 3/4
