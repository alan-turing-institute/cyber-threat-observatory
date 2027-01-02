# Daily identity and access threats

- **Report date:** 2027-01-01
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-163740

**PIR:** 1.b · **CVSS:** 9.8

Dolibarr ERP CRM 8.0.0 through 24.0.4 contains an authentication bypass vulnerability in check_user_password_ldap() that allows unauthenticated attackers to log in by submitting an empty password. Attackers who know a login name, including an administrator's, can exploit directories treating empty-password binds as unauthenticated success via WebDAV, SOAP, or OpenID-enabled logins to open that user's session.

## CVE-2026-162896

**PIR:** 1.b · **CVSS:** 9.3

OAuth2 Proxy 7.5.1 before 7.15.5 contains an authentication bypass vulnerability that allows unauthenticated attackers to reach protected resources by exploiting inconsistent skip-auth path interpretation in isAllowedPath() and GetRequestPath(). Attackers can send paths with encoded dot segments, leading double slashes, or servlet matrix parameters that match --skip-auth-route or --skip-auth-regex exemptions while downstream components resolve them to protected resources.

## CVE-2026-162875

**PIR:** 1.b · **CVSS:** 8.7

OpenSign 2.3.2 through 3.3.3 contains a missing authentication vulnerability in the signPdf Parse cloud function that allows unauthenticated attackers to sign documents as any signer. Attackers knowing a document id can submit arbitrary PDF bytes in pdfFile to overwrite completed documents, forge audit trail entries, and obtain server-signed PKCS#7 signatures.

