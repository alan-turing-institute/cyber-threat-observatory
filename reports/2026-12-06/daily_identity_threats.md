# Daily identity and access threats

- **Report date:** 2026-12-06
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-136071

**PIR:** 1.b · **CVSS:** 9.8

Incorrect Privilege Assignment vulnerability in Tim's Solutions Tim’s Nextcloud SSO OAuth2 tims-nextcloud-sso-oauth2 allows Privilege Escalation.This issue affects Tim’s Nextcloud SSO OAuth2: from n/a before 2.1.0.

## CVE-2026-145814

**PIR:** 1.b · **CVSS:** 9.2

MeterSphere 3.6.4-lts through 3.6.10-lts contains an authentication bypass vulnerability in ApiKeyHandler.getUser that allows unauthenticated attackers to log in using only a valid accessKey. Attackers can send a signature header lacking the '|' separator to skip secretKey, accessKey match, and timestamp checks, gaining the key owner's privileges, including administrator control.

## CVE-2026-145755

**PIR:** 1.b · **CVSS:** 9.1

The OpenSAML C++ library before 3.3.2, as used by the Shibboleth Service Provider (e.g., before 3.6.1 on Windows), combines message processing and security features in a way that lets an unauthenticated remote attacker submit forged SAML assertions to the SAML 2 Enhanced Client/Proxy (ECP) endpoint, which is enabled by default. The forged messages can appear to come from any trusted Identity Provider and contain any attacker-chosen data, letting the attacker create a session and bypass access co

