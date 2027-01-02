# Daily identity and access threats

- **Report date:** 2026-12-31
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-162896

**PIR:** 1.b · **CVSS:** 9.3

OAuth2 Proxy 7.5.1 before 7.15.5 contains an authentication bypass vulnerability that allows unauthenticated attackers to reach protected resources by exploiting inconsistent skip-auth path interpretation in isAllowedPath() and GetRequestPath(). Attackers can send paths with encoded dot segments, leading double slashes, or servlet matrix parameters that match --skip-auth-route or --skip-auth-regex exemptions while downstream components resolve them to protected resources.

## CVE-2026-162918

**PIR:** 1.b · **CVSS:** 9.2

OpenSID before 2607.0.1 exposes the PlaywrightController test-support endpoints (/playwright/artisan, /playwright/query, /playwright/select and /playwright/user) without any authentication or authorization check. The controller only verifies that ENVIRONMENT is "development" or "testing" (or that demo mode is enabled), so any remote unauthenticated attacker who can reach an instance running in such a configuration - which includes the project's Docker deployment, where CI_ENV is set to developme

## CVE-2026-163532

**PIR:** 1.b · **CVSS:** 8.7

MONAI Label 0.5.2 before 0.7.0 contains a missing authentication vulnerability in api_download_dataset() that allows unauthenticated attackers to download datasets via GET /datastore/dataset. Attackers who can reach a server with authentication enabled can request this route to retrieve a ZIP archive of the dataset's images, labels and metadata.

