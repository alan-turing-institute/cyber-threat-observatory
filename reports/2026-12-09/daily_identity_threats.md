# Daily identity and access threats

- **Report date:** 2026-12-09
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-145717

**PIR:** 3.k · **CVSS:** 9.8

When BIG-IP APM is provisioned and a Virtual Desktop Infrastructure (VDI) profile is configured, undisclosed requests may lead to remote code execution (RCE). 

Impact:
An unauthenticated remote attacker can make the Traffic Management Microkernel (TMM) run attacker-supplied code. There is no control plane exposure; this is a data plane issue only.




Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

## CVE-2026-129245

**PIR:** 1.b · **CVSS:** 9.2

GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, GeoServer's remember-me cookie signature used the key from the rememberMeService section of security/config.xml, and the release data directory supplied the predictable value geoserver. GeoServerTokenBasedRememberMeServices signed the user name, expiration time, and stored administrator password digest rather than requiring the password, so an unauthenticated attac

## CVE-2026-129242

**PIR:** 3.k · **CVSS:** 8.6

GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, JDBCUserGroupService and JDBCRoleService read user and role property values with ResultSet.getObject(). An administrator could configure a service backed by an uploaded HSQLDB database whose OTHER property values contained serialized Java objects, causing the HSQLDB driver to deserialize them through an unrestricted ObjectInputStream when users or roles were loaded

## CVE-2026-0342

**PIR:** 1.b · **CVSS:** 8.3

An improper validation vulnerability in the SAML authentication feature of Palo Alto Networks PAN-OS® software allows an unauthenticated user to cause a denial of service (DoS) by sending a specially crafted SAML response or to make unauthorized requests from the firewall to internal services. Repeated attempts to trigger this issue cause the firewall to reboot and enter maintenance mode.



This issue is applicable to PAN-OS software on PA-Series and VM-Series firewalls and on Panorama (virtual

## CVE-2026-120707

**PIR:** 3.k · **CVSS:** 8.2

GeoServer is an open source server that allows users to share and edit geospatial data. Prior to versions 2.27.7, 2.28.6, and 3.0.2, GeoFence addressRange source-IP rules used the first address in the client-supplied X-Forwarded-For header whenever that header was present instead of relying on the servlet connection's remote address. On an installation with the GeoFence extension and source-IP rules, a directly connected unauthenticated client or a client behind a proxy that did not sanitize the

## CVE-2026-131530

**PIR:** 3.k · **CVSS:** 6.5

A vulnerability in the Anti-Spam engine of Cisco AsyncOS Software for Cisco Secure Email Gateway could allow an unauthenticated, remote attacker to inject arbitrary code and execute arbitrary commands with root privileges on the underlying operating system.

This vulnerability is due to insufficient protections in the email headers parsing logic. An attacker could exploit this vulnerability by sending a crafted email message that contains arbitrary code hidden in certain SMTP headers through a

## CVE-2026-96785

**PIR:** 1.b · **CVSS:** 10.0

MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the mobile number login flow does not verify the SMS verification code when two-factor authentication is disabled with LOGIN_MFA_ENABLED=false. The SMS code check for mobile login is placed behind the global two-factor authentication switch, so when the switch is off, a /sign/login/signin request with authTyp

## CVE-2026-142511

**PIR:** 1.b · **CVSS:** 9.9

A missing authentication vulnerability in WatchGuard System Manager's Management Server agent interface allows a remote, unauthenticated attacker to retrieve sensitive configuration data and modify server configuration or credential store entries through an exposed management endpoint.

## CVE-2026-149483

**PIR:** 1.b · **CVSS:** 9.8

Reposilite from 3.0.0 before 3.6.7 contains an authentication bypass vulnerability in LdapAuthenticator.authenticate that allows unauthenticated attackers to log in by supplying an empty password. Attackers who know an LDAP username can send HTTP Basic credentials with an empty password, triggering an unauthenticated JNDI simple bind to gain that user's read and deploy access to private repositories.

## CVE-2026-149771

**PIR:** 1.b · **CVSS:** 9.8

An authentication bypass vulnerability exists in the bundled Hawtio management console of OpenNMS Meridian and Horizon. The vulnerability affects only installations that have the Hawtio console (the opennms-webapp-hawtio package) installed. The default opennms/horizon open-source container image installs and exposes the Hawtio console. Meridian and other package-based installations include the console only through the optional opennms-webapp-hawtio package, which is not installed by default.





## CVE-2026-86329

**PIR:** 1.b · **CVSS:** 9.8

A flaw was found in the account_api.create_account endpoint of NooBaa, the Multi-Cloud Object Gateway used in OpenShift Data Foundation. The management API fails to require authentication or verify existing administrative state before allowing the creation of new accounts. An unauthenticated remote attacker can exploit this to create a new account with administrative privileges, obtaining a valid JSON Web Token (JWT) that grants full control over the NooBaa management interface and its data.

## CVE-2026-141275

**PIR:** 1.b · **CVSS:** 9.8

Missing authentication in Ivanti Virtual Traffic Manager before version 22.9R7 allows a remote unauthenticated attacker to bypass administrator authentication, resulting in full administrative access to the application.

## CVE-2026-118158

**PIR:** 1.b · **CVSS:** 9.8

Use after free in Microsoft Exchange Server allows an unauthorized attacker to execute code over a network.

