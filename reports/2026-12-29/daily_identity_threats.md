# Daily identity and access threats

- **Report date:** 2026-12-29
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-160651

**PIR:** 1.b · **CVSS:** 10.0

sshpiper before 1.6.4 contains an authentication bypass vulnerability in the kubernetes and yaml plugins, whose TestPassword() functions return true without configured htpasswd or authorized_keys. Unauthenticated remote attackers connecting with a matching username can log in with any password and reach upstream hosts or pods using stored keys, secrets or pods/exec access.

## CVE-2026-160675

**PIR:** 1.b · **CVSS:** 9.8

Magic before 24.5.19 contains an unverified password change vulnerability in the magic.auth.change-password slot that allows attackers to reset passwords without the old password or role verification. Attackers can register as root through a self-registration flow issuing server-signed tokens, then call PUT /magic/system/auth/change-password to take over the real root account.

## CVE-2026-160694

**PIR:** 1.b · **CVSS:** 9.1

ITfoxtec.Identity.Saml2 before 4.23.1 verifies the signature of an HTTP-Redirect binding message over a query string rebuilt by its own regex-based parser, but reads the SAML message itself from the web framework's parsed query collection. A remote attacker who holds any HTTP-Redirect SAMLResponse signed by a trusted identity provider, for example a signed LogoutResponse, can place a forged, unsigned SAMLResponse in front of it with a percent-encoded parameter name or a second '?' in the query s

## CVE-2026-63468

**PIR:** 1.b · **CVSS:** 9.1

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, the /xacml/policies import endpoint allows a realm administrator to select Java classes through the DataType attribute of AttributeValue elements in an imported XACML policy. XACMLPrivilegeUtils.createDefaultObject() invokes Class.forName(className).newInstance() before checking the entitlement type, so static initializers and no-argument constructors execute before a later instanceof check can reject the class. T

