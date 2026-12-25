# Daily identity and access threats

- **Report date:** 2026-12-23
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-17205

**PIR:** 1.b · **CVSS:** 9.8

IBM Security Verify Access 10.0 through 10.0.9.4 Interim Fix 001 and IBM Verify Identity Access 11.0 through 11.0.3.2 Interim Fix 001 Appliance could allow a remote attacker to bypass authentication due to improper authentication and certificate validation.

## CVE-2026-159120

**PIR:** 1.b · **CVSS:** 9.4

A flaw in password reset handling in the Ops Manager login service can expose a valid password reset credential to an unauthenticated party. This affects user accounts that have no local password stored, which can happen after an instance moves from external authentication (LDAP, SAML or OIDC) to local authentication. An unauthenticated party could then set a new password on such an account and gain access with all of that user's privileges.

## CVE-2026-157933

**PIR:** 1.b · **CVSS:** 9.3

Hanko before 3.1.0 contains an improper authentication vulnerability in LinkAccount() that skips the email verification check for Flow API OAuth/OIDC logins. Unauthenticated attackers can sign in at a configured provider with an unverified victim email to link the identity and receive a login token for the victim's account.

## CVE-2026-158879

**PIR:** 1.b · **CVSS:** 9.3

InsForge through 2.3.5 contains an authentication bypass vulnerability in findOrCreateThirdPartyUser() that links OAuth identities to existing accounts by unverified provider email. Unauthenticated attackers can register a victim's email on Discord or GitHub without verification, sign in, and obtain a persistent session for the victim's account.

