# Daily identity and access threats

- **Report date:** 2026-12-15
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-131524

**PIR:** 3.k · **CVSS:** 10.0

A vulnerability in the VPN web server of Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Cisco Secure Firewall Threat Defense (FTD) Software could allow an unauthenticated, remote attacker to execute arbitrary code on an affected device.

This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, r

## CVE-2026-151754

**PIR:** 1.b · **CVSS:** 9.8

Improper neutralization of special elements used in an OS command in a mail log-related web endpoint in Barracuda Email Security Gateway builds before 9.4.0.033 allows unauthenticated remote attackers to execute operating-system commands with the privileges of the web service via causing crafted mail metadata to appear in a log processed by this endpoint. Exploitation requires the crafted log entry to be accepted and processed.

## CVE-2026-127227

**PIR:** 1.b · **CVSS:** 9.6

A flaw was found in Keycloak. When completing an identity provider broker login flow, Keycloak records that the flow was finished in the authentication session without tracking which user completed it. A remote attacker with a valid brokered account can manipulate the active user in the session to bypass authentication, allowing them to log in as any local user—including realm administrators—without requiring the victim's password or multi-factor authentication (MFA).

## CVE-2026-133833

**PIR:** 1.b · **CVSS:** 9.1

In Progress ShareFile Storage Zones Controller v6.0.0 through v6.0.3, insufficient verification of the authenticity of WOPI access tokens allows a remote unauthenticated attacker to forge tokens that the WOPI service accepts, permitting unauthorized reading and modification of resources.

## CVE-2026-152871

**PIR:** 1.b · **CVSS:** 9.1

python3-saml through 1.16.0 contains a metadata signature wrapping vulnerability in OneLogin_Saml2_Utils.validate_metadata_sign() that fails to verify the signature Reference URI targets the trusted root element. Attackers who can supply or alter SAML metadata can nest a genuinely signed descriptor inside a forged root EntityDescriptor with attacker-chosen entityID, SSO endpoint and certificate to impersonate the identity provider and log in as any user.

