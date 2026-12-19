# Daily identity and access threats

- **Report date:** 2026-12-17
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-131524

**PIR:** 3.k · **CVSS:** 10.0

A vulnerability in the VPN web server of Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Cisco Secure Firewall Threat Defense (FTD) Software could allow an unauthenticated, remote attacker to execute arbitrary code on an affected device.

This vulnerability is due to improper handling of an internal buffer. An attacker could exploit this vulnerability by sending crafted HTTP requests to an affected device. A successful exploit could allow the attacker to trigger a crash, r

## CVE-2026-133146

**PIR:** 1.b · **CVSS:** 9.5

An improper validation vulnerability exists in default, unhardened self-hosted deployments of PingAM (including standalone PingAM with PingIDM and ForgeOps deployments) when self-service registration journeys are exposed in the top-level realm. Under these conditions, an attacker can register a username that collides with a reserved identity to gain temporary, unintended elevated access.

## CVE-2026-153857

**PIR:** 1.b · **CVSS:** 9.1

In Eclipse Vert.x versions [4.0.0, 4.5.37] or [5.0.0,5.2.4], `LdapAuthentication.authenticate` in `vertx-auth-ldap` does not reject an empty password. The provider authenticates a user by binding to the LDAP server with the submitted username and password, and returns a `User` as soon as the bind succeeds. An empty password is passed to the server as is, in a simple bind, which is the default when `authenticationMechanism` is not set.



A simple bind with a name and an empty password is an unau

## CVE-2026-145678

**PIR:** 1.b · **CVSS:** 9.1

In PgBouncer 1.6.0 through 1.26.1, when auth_query returns a NULL password for a user, the string "md5" is stored as that user's password and accepted as valid. With the default auth_query, this applies to roles whose password has expired; with any auth_query, to roles without a password. An unauthenticated remote attacker who knows the name of such a role can log in as that role. This defeats the fix for CVE-2025-2291.

## CVE-2026-154731

**PIR:** 1.b · **CVSS:** 8.8

WolfStack before 25.50.8 contains an improper authentication vulnerability in the oidc_callback handler that creates sessions from raw preferred_username, email, or sub claims without provider namespacing. Attackers with an identity provider account named after a local user such as admin can obtain that user's session and reset its password without the current password to take over the account.

## CVE-2026-154823

**PIR:** 1.b · **CVSS:** 8.8

Wexflow before 10.5 contains a weak password recovery vulnerability in the ResetPassword() handler for POST /api/v1/reset-password that allows any authenticated user to reset other accounts' passwords. Attackers can reset the SuperAdministrator password via the u parameter, then brute-force the predictable four-digit suffix without lockout to edit workflows that run host commands.

## CVE-2026-131893

**PIR:** 1.b · **CVSS:** 8.8

When certificate authentication is enabled, Tenable Security Center versions prior to 6.10.0 verify certain internal tokens against the connecting client's own certificate. An authenticated, remote user could use this to bypass authentication checks and act as another user.

## CVE-2026-154365

**PIR:** 1.b · **CVSS:** 8.8

Many Notes before 0.19.0 contains an improper authentication vulnerability in OAuthController::store() that links OAuth identities to existing accounts by matching only email addresses. Attackers controlling an identity provider account with an unverified email matching a victim's can log in through OpenID Connect, Keycloak or Authentik to take over the victim's account and vaults.

## CVE-2026-152677

**PIR:** 1.b · **CVSS:** 8.6

A vulnerability has been identified in Mendix Forgot Password (All versions >= V6.4.0 < V6.6.0). The Forgot Password Module lets users reset their password and then signs them in automatically. For this it creates a short-lived sign-in token and stores it in the app's database. In affected versions, the module's access rules allow anyone who is not logged in to read that stored token. A token is valid for about 5 seconds. An attacker who keeps requesting these tokens can obtain one while a user 

