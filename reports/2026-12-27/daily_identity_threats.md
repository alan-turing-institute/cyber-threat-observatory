# Daily identity and access threats

- **Report date:** 2026-12-27
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-160087

**PIR:** 1.b · **CVSS:** 9.4

authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in OAuth2 federated JWT handling that matches users only by username. Attackers who get a federated OIDC source to issue a JWT with a chosen username can obtain tokens as that existing user and convert the account into a service account.

## CVE-2026-160086

**PIR:** 1.b · **CVSS:** 9.3

authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in the proxy outpost's nginx forward-auth handler that lets requests skip session checks. Unauthenticated attackers can send crafted paths beginning with /outpost.goauthentik.io containing encoded traversal sequences, which nginx resolves to protected upstream resources, gaining anonymous read and write access to protected applications.

## CVE-2026-159221

**PIR:** 1.b · **CVSS:** 8.4

DBMail before 3.5.7 is vulnerable to an unauthenticated IMAP client sending an empty CRAM-MD5 response to log into any active account stored with cleartext passwords. Only configurations allowing AUTH=CRAM-MD5 with auth=sql using cleartext passwords are vulnerable. (CRAM-MD5 has been deprecated for over a decade and cleartext passwords should never be used in production environments.)

## CVE-2026-160576

**PIR:** 1.b · **CVSS:** 7.1

Posta before v0.24.0 contains an insufficiently protected credentials vulnerability in SMTPHandler.Update() that allows workspace editors to change a saved SMTP server's host without re-entering its password. Authenticated editors can point the server at a host they control, triggering TestConnection() to send the stored SMTP username and password through SMTP AUTH.

