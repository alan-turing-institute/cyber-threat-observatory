# Daily identity and access threats

- **Report date:** 2026-12-16
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-131524

**PIR:** 3.k · **CVSS:** 10.0

A vulnerability in the VPN web server of Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Cisco Secure Firewall Threat Defense (FTD) Software could allow an unauthenticated, remote attacker to execute arbitrary code on an affected device.

This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, r

## CVE-2026-151754

**PIR:** 1.b · **CVSS:** 9.2

Improper neutralization of special elements used in an OS command in a mail log-related web endpoint in Barracuda Email Security Gateway builds before 9.4.0.033 allows unauthenticated remote attackers to execute operating-system commands with the privileges of the web service via causing crafted mail metadata to appear in a log processed by this endpoint. Exploitation requires the crafted log entry to be accepted and processed.

## CVE-2026-145678

**PIR:** 1.b · **CVSS:** 9.1

In PgBouncer 1.6.0 through 1.26.1, when auth_query returns a NULL password for a user, the string "md5" is stored as that user's password and accepted as valid. With the default auth_query, this applies to roles whose password has expired; with any auth_query, to roles without a password. An unauthenticated remote attacker who knows the name of such a role can log in as that role. This defeats the fix for CVE-2025-2291.

## CVE-2026-154365

**PIR:** 1.b · **CVSS:** 8.8

Many Notes before 0.19.0 contains an improper authentication vulnerability in OAuthController::store() that links OAuth identities to existing accounts by matching only email addresses. Attackers controlling an identity provider account with an unverified email matching a victim's can log in through OpenID Connect, Keycloak or Authentik to take over the victim's account and vaults.

## CVE-2026-152677

**PIR:** 1.b · **CVSS:** 8.6

A vulnerability has been identified in Mendix Forgot Password (All versions >= V6.4.0 < V6.6.0). The Forgot Password Module lets users reset their password and then signs them in automatically. For this it creates a short-lived sign-in token and stores it in the app's database. In affected versions, the module's access rules allow anyone who is not logged in to read that stored token. A token is valid for about 5 seconds. An attacker who keeps requesting these tokens can obtain one while a user 

