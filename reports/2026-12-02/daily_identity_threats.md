# Daily identity and access threats

- **Report date:** 2026-12-02
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-137285

**PIR:** 1.b · **CVSS:** 10.0

Hard-coded credentials in HPE Networking Central On-Premises (COP) could allow an unauthenticated attacker with network access to log in to the appliance over SSH. Successful exploitation could allow an attacker to gain full administrative control of the affected appliance.

## CVE-2026-137286

**PIR:** 1.b · **CVSS:** 10.0

A vulnerability exists due to the use of hard-coded credentials in HPE Networking Central On-Premises (COP). Successful exploitation could allow an unauthenticated remote attacker to obtain and/or modify sensitive information from the affected system.

## CVE-2026-108044

**PIR:** 1.b · **CVSS:** 9.8

An unauthenticated remote attacker can use the routing service of the VPN client, which runs with elevated privileges, to modify the Windows routing table. The route validation is ineffective, which allows redirection of network traffic.

## CVE-2026-137289

**PIR:** 1.b · **CVSS:** 9.8

Insecure deserialization vulnerabilities in an API endpoint of HPE Networking Central On-Premises (COP) allow an unauthenticated attacker to circumvent existing authentication controls. Successful exploitation of these vulnerabilities could allow an attacker to gain unauthorized access to sensitive information and resources on the affected system and adjacent hosts.

## CVE-2026-80326

**PIR:** 1.b · **CVSS:** 9.3

Improper Preservation of Permissions vulnerability in PingIDM allows a lower privileged user to bypass field-level access controls through managed object copying. This could allow a user to obtain elevated privileges or gain unauthorized control over the application.

## CVE-2026-80325

**PIR:** 1.b · **CVSS:** 9.3

Incorrect Permission Assignment for Critical Resource vulnerability in PingIDM allows an authenticated user to use policy object validation to execute arbitrary scripts on the IDM server. This could allow a user to gain unauthorized control over the application. New installations of versions 8.1.2, 8.0.3, and 7.5.4 are unaffected by default, but upgrading to one of these versions requires a configuration update.

## CVE-2026-142319

**PIR:** 1.b · **CVSS:** 9.2

Palmr through 3.3.2-beta contains a missing authentication vulnerability in the adminPreValidation hook that allows unauthenticated attackers to manage auth providers when one user exists. Attackers can create an OIDC provider with attacker-controlled endpoints returning the administrator's email to obtain an admin session and access stored files and settings.

## CVE-2026-140412

**PIR:** 1.b · **CVSS:** 9.1

ZITADEL 4.0.0 before 4.20.3 completes OIDC and SAML authorization requests without requiring a login client holding session.link to verify the session, allowing completion with unauthenticated sessions. Unauthenticated attackers knowing a victim's login name can obtain tokens via Login V2, and authenticated users can spoof x-zitadel-login-client on CreateCallback and CreateResponse, enabling account takeover.

