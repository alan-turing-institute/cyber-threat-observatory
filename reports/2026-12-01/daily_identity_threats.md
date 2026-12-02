# Daily identity and access threats

- **Report date:** 2026-12-01
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-137285

**PIR:** 1.b · **CVSS:** 10.0

Hard-coded credentials in HPE Networking Central On-Premises (COP) could allow an unauthenticated attacker with network access to log in to the appliance over SSH. Successful exploitation could allow an attacker to gain full administrative control of the affected appliance.

## CVE-2026-137286

**PIR:** 1.b · **CVSS:** 10.0

A vulnerability exists due to the use of hard-coded credentials in HPE Networking Central On-Premises (COP). Successful exploitation could allow an unauthenticated remote attacker to obtain and/or modify sensitive information from the affected system.

## CVE-2026-137287

**PIR:** 1.b · **CVSS:** 9.9

A privilege escalation vulnerability exists in the API layer of HPE Networking Central On-Premises (COP). Successful exploitation could allow a low-privileged authenticated remote attacker to gain administrative access to the affected system.

## CVE-2026-137288

**PIR:** 1.b · **CVSS:** 9.9

Command injection vulnerabilities exist in the affected components of HPE Networking Central On-Premises (COP). Successful exploitation could allow a low-privilege authenticated attacker with network access to gain unauthorized access to an internal service, allowing them to view and modify the information it handles, and to disrupt the affected service.

## CVE-2026-137018

**PIR:** 1.b · **CVSS:** 9.8

Enclave OS Mini is a Rust-based runtime for confidential applications inside Intel SGX enclaves. Prior to base version 0.25.0 and vault version 0.33.0, Enclave OS Mini's verify_oidc_token function in builds without the wasm feature decoded a JWT payload without verifying its signature. Issuer, audience, and expiration checks therefore evaluated attacker-controlled claims, allowing a remote unauthenticated caller to forge OIDC sub and roles claims and authorize vault operations, including listing

## CVE-2026-108044

**PIR:** 1.b · **CVSS:** 9.8

An unauthenticated remote attacker can use the routing service of the VPN client, which runs with elevated privileges, to modify the Windows routing table. The route validation is ineffective, which allows redirection of network traffic.

## CVE-2026-140412

**PIR:** 1.b · **CVSS:** 9.1

ZITADEL 4.0.0 before 4.20.3 completes OIDC and SAML authorization requests without requiring a login client holding session.link to verify the session, allowing completion with unauthenticated sessions. Unauthenticated attackers knowing a victim's login name can obtain tokens via Login V2, and authenticated users can spoof x-zitadel-login-client on CreateCallback and CreateResponse, enabling account takeover.

