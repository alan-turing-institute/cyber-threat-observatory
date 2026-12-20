# Daily identity and access threats

- **Report date:** 2026-12-18
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-133146

**PIR:** 1.b · **CVSS:** 9.5

An improper validation vulnerability exists in default, unhardened self-hosted deployments of PingAM (including standalone PingAM with PingIDM and ForgeOps deployments) when self-service registration journeys are exposed in the top-level realm. Under these conditions, an attacker can register a username that collides with a reserved identity to gain temporary, unintended elevated access.

