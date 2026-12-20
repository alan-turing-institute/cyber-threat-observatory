# Daily identity and access threats

- **Report date:** 2026-12-19
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-155597

**PIR:** 1.b · **CVSS:** 9.6

ZITADEL from 4.15.2 before 4.20.8 contains a privilege escalation vulnerability that allows organization administrators to impersonate users in other organizations by creating service users with a chosen existing user ID. Attackers can supply a victim's userId via the Management API or User API v2, then issue personal access tokens, keys, or IdP links to gain the victim's roles, including IAM_OWNER.

## CVE-2026-91976

**PIR:** 1.b · **CVSS:** 9.2

Xen Orchestra xo-server-auth-ldap before 0.10.14 contains an authentication bypass vulnerability that allows remote attackers to sign in as any LDAP user by passing a null password to session.signIn. The null value skips empty-password checks and becomes an LDAP unauthenticated simple bind, letting attackers who know a login name gain that account's access, including XO administrator privileges.

