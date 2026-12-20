# Daily identity and access threats

- **Report date:** 2026-12-12
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-62261

**PIR:** 1.b · **CVSS:** 9.9

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, server-side Groovy script compilation permits compile-time transformations such as @groovy.transform.ASTTest and @Grab to execute arbitrary code before the runtime-only org.kohsuke.groovy.sandbox controls apply. CompilerConfiguration lacks a SecureASTCustomizer and does not reject these transformations. An authenticated user with script validation or creation rights in any realm, including a delegated realm admini

## CVE-2026-77279

**PIR:** 1.b · **CVSS:** 9.4

OpenDJ is an LDAPv3 compliant directory service. Prior to 5.1.2, the DSMLv2 SOAP gateway, opendj-dsml-servlet, dereferences attacker-supplied xsd:anyURI values server-side without a scheme allowlist, egress filtering or a size cap, and is reachable without authentication by default. A remote unauthenticated attacker can submit a DSML add or modify request containing a URI that causes server-side requests to internal services and cloud metadata endpoints. The same dereferencing operation permits 

## CVE-2026-150341

**PIR:** 1.b · **CVSS:** 9.2

Incus before 7.7.0 contains an authentication bypass vulnerability that allows remote attackers to access the API by presenting any JWT signed by the configured OIDC issuer when oidc.audience is unset. Attackers can replay tokens issued to other applications, userless tokens, or ID tokens, or claim unverified email addresses, to gain full control of the Incus server or impersonate users.

## CVE-2026-121840

**PIR:** 1.b · **CVSS:** 9.1

A flaw was found in the Quarkus HTTP security component, which is used to manage access controls for web applications. The issue occurs when the system incorrectly merges different security policies for the same web path, causing it to ignore required authentication rules in favor of public access rules. An unauthenticated attacker could exploit this to bypass security protections and access restricted parts of the application.

## CVE-2026-121844

**PIR:** 1.b · **CVSS:** 9.1

A flaw was found in the Quarkus HTTP security component, which is used to protect web applications and services. The issue occurs because the security layer and the web router handle special characters in web addresses differently. An attacker can use specially crafted addresses with encoded slashes and matrix parameters to trick the security system into allowing access to protected parts of the application without authentication.

## CVE-2026-63488

**PIR:** 1.b · **CVSS:** 8.6

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, certificate authentication passes client-certificate Subject DN attribute values, including CN and UID, to AMCertStore.setSearchFilter, which concatenates the values into LDAP search filters without RFC 4515 escaping. An attacker able to present a client certificate containing LDAP filter metacharacters can alter the filter before authentication completes, notably in portal-gateway certificate authentication. The 

