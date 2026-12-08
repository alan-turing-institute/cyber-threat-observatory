# Daily identity and access threats

- **Report date:** 2026-12-07
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-96784

**PIR:** 1.b · **CVSS:** 10.0

MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the passkey registration interface, which is enabled by default, does not verify that the requester is logged in or is the owner of the target account. The registration start request accepts userId, username, and displayName from the request and generates a registration challenge from those values, and the re

## CVE-2026-96781

**PIR:** 1.b · **CVSS:** 9.4

MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the OpenAPI password change endpoint POST /maxkey-open/api/idm/Users/changePassword only verifies that the caller presents valid OpenAPI credentials and does not check whether those credentials are authorized to manage the target user. The endpoint accepts username and password parameters, looks up the user b

## CVE-2026-145755

**PIR:** 1.b · **CVSS:** 9.1

The OpenSAML C++ library before 3.3.2, as used by the Shibboleth Service Provider (e.g., before 3.6.1 on Windows), combines message processing and security features in a way that lets an unauthenticated remote attacker submit forged SAML assertions to the SAML 2 Enhanced Client/Proxy (ECP) endpoint, which is enabled by default. The forged messages can appear to come from any trusted Identity Provider and contain any attacker-chosen data, letting the attacker create a session and bypass access co

## CVE-2026-146633

**PIR:** 1.b · **CVSS:** 8.6

supertokens-golang before 0.26.1 contains an authentication bypass vulnerability in oauth2_GetUserInfo that verifies OIDC id_token signatures without validating the audience claim. Attackers can submit a victim's IdP-signed id_token issued to their own OAuth client to the POST /auth/signinup endpoint to obtain a session as the victim.

## CVE-2026-62970

**PIR:** 1.b · **CVSS:** 8.6

Nextcloud MCP Server is a production-ready MCP server that connects AI assistants to a Nextcloud instance. Prior to 0.126.4, the management endpoints PATCH /api/v1/users/{user_id}/scopes and GET /api/v1/users/{user_id}/access use _extract_basic_auth to compare the Basic authentication username to the requested user ID without validating the password. The update_user_scopes and get_user_access handlers then proceed without credential validation. An unauthenticated caller who knows a victim's user

## CVE-2026-146579

**PIR:** 1.b · **CVSS:** 7.6

Feathers @feathersjs/authentication-oauth from 5.0.40 before 5.0.53 contains an open redirect vulnerability in OAuthStrategy.getRedirect when oauth.redirect is a relative path. Attackers can lure victims into OAuth login with a crafted redirect parameter producing a protocol-relative URL, leaking the access token for account takeover.

## CVE-2026-145886

**PIR:** 1.b · **CVSS:** 7.3

A vulnerability has been found in chrisvel tududi up to 1.5.0. The impacted element is the function provisionUser of the file backend/modules/oidc/provisioningService.js of the component OIDC SSO Provisioning. Such manipulation leads to improper authentication. The attack may be performed from remote. Upgrading to version 1.6.0-rc.1 is sufficient to resolve this issue. The name of the patch is c435317bbe2d70890f0f5c45d4a889edfadba459. The affected component should be upgraded.

## CVE-2026-62373

**PIR:** 1.b · **CVSS:** 6.6

OpenDJ is an LDAPv3 compliant directory service. Prior to 5.1.2, the JMX connection handler unmarshals invoke() MBean operation arguments without the connector-wide jmx.remote.rmi.server.serial.filter.pattern or JVM-wide jdk.serialFilter after authentication. A directory user with the JMX_READ privilege can supply arbitrary object graphs when the handler is enabled, which may cause resource exhaustion or remote code execution if a suitable gadget is present on the server classpath. The handler i

