# Daily identity and access threats

- **Report date:** 2026-12-14
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-127227

**PIR:** 1.b · **CVSS:** 9.6

A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

## CVE-2026-152871

**PIR:** 1.b · **CVSS:** 9.1

python3-saml through 1.16.0 contains a metadata signature wrapping vulnerability in OneLogin_Saml2_Utils.validate_metadata_sign() that fails to verify the signature Reference URI targets the trusted root element. Attackers who can supply or alter SAML metadata can nest a genuinely signed descriptor inside a forged root EntityDescriptor with attacker-chosen entityID, SSO endpoint and certificate to impersonate the identity provider and log in as any user.

## CVE-2026-151197

**PIR:** 1.b · **CVSS:** 8.7

Electronic Document and Records Management System developed by 2100 Technology has an Improper Authentication vulnerability. Unauthenticated remote attackers can bypass the authentication mechanism to access official document attachments.

