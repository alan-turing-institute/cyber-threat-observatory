# Daily identity and access threats

- **Report date:** 2026-12-05
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-136071

**PIR:** 1.b · **CVSS:** 9.8

Incorrect Privilege Assignment vulnerability in Tim's Solutions Tim’s Nextcloud SSO OAuth2 tims-nextcloud-sso-oauth2 allows Privilege Escalation.This issue affects Tim’s Nextcloud SSO OAuth2: from n/a before 2.1.0.

## CVE-2026-145022

**PIR:** 1.b · **CVSS:** 8.6

ZITADEL from 4.0.0 before 4.20.5 contains an MFA bypass vulnerability in Login V2 that allows attackers knowing a user's password to enroll new authenticators without verifying the enrolled second factor. Attackers can open setup pages like the passkey set page directly to register their own passkey, bypassing TOTP, OTP, or U2F and retaining access after password changes.

## CVE-2026-77456

**PIR:** 1.b · **CVSS:** 8.1

OpenID4VP is an open-source credential parsing library for SD-JWT VC and mDOC/mDL formats. Prior to version 0.9.0, verifyPresentation / verifyAuthorizationResponse return valid: true for presentations that carry no holder proof-of-possession and are not bound to the verifier's nonce. Because the issuer-signed material in a presentation (the SD-JWT issuer JWT + disclosures, or the mDOC issuerSigned structure) is disclosed to every verifier and is not secret, an attacker who observes one presentat

## CVE-2026-81143

**PIR:** 1.b · **CVSS:** 7.1

Dell Secure Connect Gateway - Virtual Edition, versions prior to 5.36.00.16, contains a Missing Authentication for Critical Function vulnerability. A low privileged local attacker could potentially exploit this vulnerability, leading to Remote execution.

