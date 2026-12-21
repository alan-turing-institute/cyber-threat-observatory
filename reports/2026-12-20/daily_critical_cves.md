# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-21 04:52:13Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-20`
- **Included count:** 3

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-144471 | Critical path traversal in dcm4che DICOM storage service enables unauthenticated arbitrary file writes, directly threatening hospital PACS systems and clinical data integrity. | Hospitals relying on dcm4che for medical imaging archives face a critical, unauthenticated path traversal flaw that allows attackers to overwrite system files or corrupt patient records. Patching and strict network segmentation are essential to protect clinical infrastructure. |
| 5 | 2 | CVE-2026-155979 | Digital Identity sector: unauthenticated code injection in an internet-exposed OAuth authentication gateway threatens enterprise identity and access management flows. | A public PoC now exists for an unauthenticated code injection flaw in the hzero-oauth enterprise authentication gateway. For DPI and regulated sectors relying on OAuth/SSO, this underscores the critical need to harden internet-facing identity endpoints before patches arrive. |
| 3 | 2 | CVE-2026-151683 | High-severity authorization bypass in Eclipse Ditto IoT digital twin middleware, a general infrastructure component underpinning regulated sector deployments. | A ready-to-use PoC exploits a policy caching flaw in Eclipse Ditto, allowing authenticated users to hijack IoT device control. Organizations deploying digital twin frameworks for smart infrastructure or regulated IoT should prioritize patching to prevent lateral movement and data exfiltration. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-149145.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-151685.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152212.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-152786.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155500.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-155502.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156183.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-156308.md` — heuristic TIER 3/4
