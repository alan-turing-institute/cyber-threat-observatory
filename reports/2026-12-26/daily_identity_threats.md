# Daily identity and access threats

- **Report date:** 2026-12-26
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-160087

**PIR:** 1.b · **CVSS:** 9.4

authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in OAuth2 federated JWT handling that matches users only by username. Attackers who get a federated OIDC source to issue a JWT with a chosen username can obtain tokens as that existing user and convert the account into a service account.

## CVE-2026-160086

**PIR:** 1.b · **CVSS:** 9.3

authentik before 2026.5.9 and 2026.8.0 before 2026.8.7 contains an authentication bypass vulnerability in the proxy outpost's nginx forward-auth handler that lets requests skip session checks. Unauthenticated attackers can send crafted paths beginning with /outpost.goauthentik.io containing encoded traversal sequences, which nginx resolves to protected upstream resources, gaining anonymous read and write access to protected applications.

## CVE-2026-132811

**PIR:** 1.b · **CVSS:** 6.8

In strongSwan before 6.2.0, a vulnerability in libcharon related to the handling of IKE_AUTH responses without an AUTH payload in EAP scenarios can result in leaking the client's password.

