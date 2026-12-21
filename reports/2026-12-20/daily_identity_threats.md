# Daily identity and access threats

- **Report date:** 2026-12-20
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-91976

**PIR:** 1.b · **CVSS:** 9.2

Xen Orchestra xo-server-auth-ldap before 0.10.14 contains an authentication bypass vulnerability that allows remote attackers to sign in as any LDAP user by passing a null password to session.signIn. The null value skips empty-password checks and becomes an LDAP unauthenticated simple bind, letting attackers who know a login name gain that account's access, including XO administrator privileges.

## CVE-2026-156018

**PIR:** 1.b · **CVSS:** 8.8

rConfig Core 8.0.0 before 8.3.6 and Pro 8.0.0 before 8.5.1 contain a password reset poisoning vulnerability because ForgotPasswordController builds reset links from the Host header with TrustHosts disabled. Unauthenticated attackers can request resets with an attacker-controlled Host header, capture the token when victims click the link, and take over accounts including administrators.

## CVE-2026-156293

**PIR:** 1.b · **CVSS:** 6.3

LLDAP before 0.6.4 contains an improper authentication vulnerability in LdapHandler::do_bind that retains prior authorization when a later bind on the same connection fails. Attackers whose failed login is processed by applications reusing a privileged LDAP connection can have subsequent LDAP operations run with administrator rights.

