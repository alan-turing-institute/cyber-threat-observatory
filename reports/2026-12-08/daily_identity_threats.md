# Daily identity and access threats

- **Report date:** 2026-12-08
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-129245

**PIR:** 1.b · **CVSS:** 9.2

GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, GeoServer's remember-me cookie signature used the key from the rememberMeService section of security/config.xml, and the release data directory supplied the predictable value geoserver. GeoServerTokenBasedRememberMeServices signed the user name, expiration time, and stored administrator password digest rather than requiring the password, so an unauthenticated attac

## CVE-2026-129242

**PIR:** 3.k · **CVSS:** 8.6

GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, JDBCUserGroupService and JDBCRoleService read user and role property values with ResultSet.getObject(). An administrator could configure a service backed by an uploaded HSQLDB database whose OTHER property values contained serialized Java objects, causing the HSQLDB driver to deserialize them through an unrestricted ObjectInputStream when users or roles were loaded

## CVE-2026-120707

**PIR:** 3.k · **CVSS:** 8.2

GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, GeoFence addressRange source-IP rules used the first address in the client-supplied X-Forwarded-For header whenever that header was present instead of relying on the servlet connection's remote address. On an installation with the GeoFence extension and source-IP rules, a directly connected unauthenticated client or a client behind a proxy that did not sanitize the

## CVE-2026-96784

**PIR:** 1.b · **CVSS:** 10.0

MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the passkey registration interface, which is enabled by default, does not verify that the requester is logged in or is the owner of the target account. The registration start request accepts userId, username, and displayName from the request and generates a registration challenge from those values, and the re

## CVE-2026-142511

**PIR:** 1.b · **CVSS:** 9.9

A missing authentication vulnerability in WatchGuard System Manager's Management Server agent interface allows a remote, unauthenticated attacker to retrieve sensitive configuration data and modify server configuration or credential store entries through an exposed management endpoint.

## CVE-2026-141275

**PIR:** 1.b · **CVSS:** 9.8

Missing authentication in Ivanti Virtual Traffic Manager before version 22.9R7 allows a remote unauthenticated attacker to bypass administrator authentication, resulting in full administrative access to the application.

## CVE-2026-96781

**PIR:** 1.b · **CVSS:** 9.4

MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the OpenAPI password change endpoint POST /maxkey-open/api/idm/Users/changePassword only verifies that the caller presents valid OpenAPI credentials and does not check whether those credentials are authorized to manage the target user. The endpoint accepts username and password parameters, looks up the user b

## CVE-2026-129112

**PIR:** 1.b · **CVSS:** 9.4

An injection vulnerability in the WatchGuard System Manager (WSM) Management Server allows a remote authenticated attacker with network access to the management server to create an account with the Super Administrator role by sending specially crafted requests.

## CVE-2026-110796

**PIR:** 1.b · **CVSS:** 9.3

ZITADEL is an open source identity management platform. From 3.0.0 until 3.4.14 and 4.16.2, ZITADEL Login V1 and Login V2 accept authenticator enrollment on an identify-only session after a login name is submitted but before a password or other primary factor is verified. The affected passkey and other authenticator enrollment paths, including legacy Login V1 passwordless setup, can attach an attacker-controlled authenticator to a victim account, allowing an unauthenticated attacker who knows th

## CVE-2026-129093

**PIR:** 1.b · **CVSS:** 9.3

An improper authentication vulnerability in the WatchGuard System Manager (WSM) Management Server and other WSM servers allows a remote, unauthenticated attacker with network access to the server to modify logging and service settings, read stored Log Server encryption keys, and obtain CA-signed certificates with their private keys by sending specially crafted requests.

