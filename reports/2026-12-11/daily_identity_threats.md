# Daily identity and access threats

- **Report date:** 2026-12-11
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-141110

**PIR:** 1.b · **CVSS:** 9.4

Vulnerability in Citrix NetScaler SVM.

This issue affects NetScaler SVM: before 14.1-73.64 and before 13.1-64.43.

## CVE-2026-96785

**PIR:** 1.b · **CVSS:** 10.0

MaxKey is a single sign-on and identity and access management (IAM) product that supports standard protocols such as OAuth 2.x, OpenID Connect, SAML 2.0, CAS, JWT, and SCIM. Prior to 4.2.0, the mobile number login flow does not verify the SMS verification code when two-factor authentication is disabled with LOGIN_MFA_ENABLED=false. The SMS code check for mobile login is placed behind the global two-factor authentication switch, so when the switch is off, a /sign/login/signin request with authTyp

## CVE-2026-62261

**PIR:** 1.b · **CVSS:** 9.9

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, server-side Groovy script compilation permits compile-time transformations such as @groovy.transform.ASTTest and @Grab to execute arbitrary code before the runtime-only org.kohsuke.groovy.sandbox controls apply. CompilerConfiguration lacks a SecureASTCustomizer and does not reject these transformations. An authenticated user with script validation or creation rights in any realm, including a delegated realm admini

## CVE-2026-149483

**PIR:** 1.b · **CVSS:** 9.8

Reposilite from 3.0.0 before 3.6.7 contains an authentication bypass vulnerability in LdapAuthenticator.authenticate that allows unauthenticated attackers to log in by supplying an empty password. Attackers who know an LDAP username can send HTTP Basic credentials with an empty password, triggering an unauthenticated JNDI simple bind to gain that user's read and deploy access to private repositories.

## CVE-2026-77279

**PIR:** 1.b · **CVSS:** 9.4

OpenDJ is an LDAPv3 compliant directory service. Prior to 5.1.2, the DSMLv2 SOAP gateway, opendj-dsml-servlet, dereferences attacker-supplied xsd:anyURI values server-side without a scheme allowlist, egress filtering or a size cap, and is reachable without authentication by default. A remote unauthenticated attacker can submit a DSML add or modify request containing a URI that causes server-side requests to internal services and cloud metadata endpoints. The same dereferencing operation permits 

