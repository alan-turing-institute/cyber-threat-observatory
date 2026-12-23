# Daily identity and access threats

- **Report date:** 2026-12-22
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-156569

**PIR:** 1.b · **CVSS:** 9.8

Webmin through 2.680 contains an authentication bypass vulnerability in miniserv's full PAM conversation login that allows unauthenticated attackers to forge successful logins via whitespace field injection. Attackers can insert spaces and extra fields into the Host header or username so a failed PAM login is parsed as success, gaining root sessions and executing OS commands.

## CVE-2026-157933

**PIR:** 1.b · **CVSS:** 9.3

Hanko before 3.1.0 contains an improper authentication vulnerability in LinkAccount() that skips the email verification check for Flow API OAuth/OIDC logins. Unauthenticated attackers can sign in at a configured provider with an unverified victim email to link the identity and receive a login token for the victim's account.

## CVE-2026-156537

**PIR:** 1.b · **CVSS:** 9.3

Guard Core before 3.13.0 contains an authentication bypass vulnerability in the require_auth and api_key_auth decorators because validate_auth_header accepts any Bearer or Basic prefixed value without validating credentials. Unauthenticated remote attackers can send arbitrary Bearer, Basic, or API-key header values to access protected endpoints in FastAPI Guard and other adapter applications.

## CVE-2026-135115

**PIR:** 1.b · **CVSS:** 8.8

An **authentication bypass** issue has been found in the gensec_ncalrpc_update_internal function in auth/gensec/ncalrpc.c of the local RPC authentication in the **Samba** package. Samba grants NT AUTHORITY\SYSTEM when the caller’s Unix socket path is /root/ncalrpc_as_system. It records that path for a peer whose user id is the server’s own, and it leaves every other peer’s bind path unchanged. A low-privileged local attacker or user who can create a private mount namespace binds a socket at that

