# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-23 16:12:32Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-22`
- **Included count:** 14

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-125632 | Directly compromises NT hashes, machine account passwords, and SMB session keys in Samba's directory and authentication services, posing a critical risk to Digital Identity and enterprise infrastructure. | A zero-authentication memory leak in Samba’s RPC service can silently drain NT hashes and domain controller credentials from internal networks. With a ready-to-use PoC and default configurations enabling the attack, identity and infrastructure teams must prioritize patching or restrict anonymous access immediately. |
| 5 | 2 | CVE-2026-157933 | Critical account takeover in Hanko IdAM platform via OAuth/OIDC email verification bypass, directly impacting digital identity and SSO federation integrity. | Unpatched Hanko identity providers face critical account takeover risks via an OAuth/OIDC email verification bypass. Organizations relying on SSO federation should prioritize patching to v3.1.0 to protect digital identity infrastructure. |
| 4 | 2 | CVE-2026-140457 | Critical missing authentication in enterprise storage replication software underpins backup integrity for government, healthcare, and financial data centers. | Internal-only doesn't mean immune: a critical missing-auth flaw in Hitachi Replication Manager could let attackers hijack or destroy backup workflows, directly threatening recovery capabilities for regulated sectors like government and healthcare. |
| 4 | 2 | CVE-2026-143888 | Affects enterprise remote access gateways, directly impacting Digital Identity and General Infrastructure by exposing credentials and configurations in regulated environments. | Internal remote access appliances like Dell SCG are critical to regulated operations, but missing authentication controls can turn them into post-compromise credential goldmines. Enforce strict segmentation and Zero Trust to protect your digital identity infrastructure. |
| 4 | 2 | CVE-2026-151215 | Finance sector relevance: SQLi in Sylius e-commerce framework impacts payment processing, transaction data integrity, and customer financial records. | E-commerce platforms handling public transactions must audit their database drivers: a TIER 2 SQLi in SyliusGridBundle exposes payment and order data when non-default configurations are used. Patching and driver migration are critical for maintaining financial infrastructure resilience. |
| 4 | 2 | CVE-2026-157032 | Critical authentication bypass in internet-facing e-signature platform enables trivial account takeover and session token theft, directly impacting Digital Identity infrastructure. | CVE-2026-157032 exposes a critical authentication bypass in OpenSign, allowing attackers to brute-force 4-digit OTPs and steal session tokens in seconds. Organizations relying on digital signatures must patch immediately to safeguard their identity and access management workflows. |
| 4 | 2 | CVE-2026-157213 | Authentication bypass in a widely used JWT verification library directly impacts Digital Identity infrastructure, OAuth/OIDC implementations, and session management gateways. | A critical auth bypass in @fastify/jwt allows forged JWTs to slip through when using callback-based key resolution. Developers building identity-aware APIs and OAuth gateways should patch immediately or switch to promise-based verification. |
| 4 | 2 | CVE-2026-157298 | Weak PRNG in password recovery tokens enables account takeover on internet-facing email servers, directly threatening Digital Identity assurance and MFA delivery in public infrastructure. | Predictable password recovery tokens in Axigen Mail Server expose internet-facing email gateways to account takeover, undermining identity assurance and MFA delivery for critical public services. Patch immediately to protect digital identity anchors. |
| 4 | 2 | CVE-2026-157917 | Strong healthcare relevance due to widespread deployment in hospital PACS and telemedicine platforms for streaming DICOM medical images. | An unauthenticated remote crash vulnerability in OpenJPIP servers threatens critical hospital PACS and telemedicine imaging streams. Healthcare IT teams should patch or disable the auxiliary TCP transport feature to safeguard patient data availability. |
| 3 | 2 | CVE-2026-157031 | General infrastructure backend admin tool for Redis, widely deployed in finance, healthcare, and government systems for session caching and data management. | A critical auth bypass in redis-commander silently disables security when SSO is enabled without fallback credentials, exposing backend data stores across regulated sectors. Patch or enforce network segmentation to protect internal infrastructure. |
| 3 | 2 | CVE-2026-157034 | Core enterprise email infrastructure with internet-facing RCE risk, explicitly foundational to government, finance, and healthcare communications. | Authenticated path traversal in MailEnable WebMail enables RCE on enterprise email servers, posing a direct risk to government and regulated sector communications. Patch to v10.63 immediately and enforce MFA to raise the credential barrier. |
| 2 | 2 | CVE-2026-140455 | General infrastructure: unauthenticated RCE in enterprise storage replication software underpins data resilience for regulated and public-sector environments. | Critical unauthenticated RCE in Hitachi Replication Manager (CVE-2026-140455) threatens enterprise storage resilience. While internal-facing, TIER 2 severity demands immediate segmentation and patching to protect regulated data replication workflows. |
| 2 | 2 | CVE-2026-157268 | General infrastructure: SSO authentication flaw in network configuration management tool enables admin takeover, impacting regulated environments relying on centralized device management. | Network management platforms are critical to digital infrastructure. This TIER 2 vulnerability in rConfig's SSO handlers allows attackers to hijack admin accounts via email matching, risking full control over managed network devices. Ensure patches are applied or enforce strict IdP verification. |
| 2 | 2 | CVE-2026-157311 | Tier 2 hypervisor escape in Proxmox VE; general infrastructure explicitly tied to hosting critical government, healthcare, and finance services, making host compromise a systemic DPI risk. | Hypervisor security is foundational to digital public infrastructure. CVE-2026-157311 demonstrates how a low-privilege console escape in Proxmox VE can grant root access to the host, threatening any regulated service running on it. Strict access controls and timely patching are critical for internal DPI stacks. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2018-25446.md` — heuristic TIER 3/4
- `TIER_3_CVE-2019-25789.md` — heuristic TIER 3/4
- `TIER_3_CVE-2020-37292.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-107939.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-11599.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-120664.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-126710.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-134857.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140449.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140450.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140451.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140454.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140456.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143889.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143896.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-143897.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147195.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147198.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147205.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-147783.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-149109.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152292.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155128.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156546.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156967.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157026.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157267.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157269.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157276.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157297.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157299.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157307.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157308.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157309.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157310.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157312.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157865.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157866.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157867.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157869.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157870.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157872.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157875.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157876.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157878.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157879.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157881.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157894.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157916.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157918.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-157934.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-1956.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-1957.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-3122.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-3123.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-47460.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-65146.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67463.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-67468.md` — heuristic TIER 3/4
