# Daily identity and access threats

- **Report date:** 2026-12-30
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-63468

**PIR:** 1.b · **CVSS:** 9.1

Open Access Management (OpenAM) is an access management solution. Prior to 16.1.2, the /xacml/policies import endpoint allows a realm administrator to select Java classes through the DataType attribute of AttributeValue elements in an imported XACML policy. XACMLPrivilegeUtils.createDefaultObject() invokes Class.forName(className).newInstance() before checking the entitlement type, so static initializers and no-argument constructors execute before a later instanceof check can reject the class. T

## CVE-2026-162394

**PIR:** 1.b · **CVSS:** 8.2

A flaw was found in the keylime registrar. A re-registration request for an existing agent that omits the TPM identity fields is accepted, allowing the stored contact address and TLS certificate of that agent to be replaced before the TPM-based challenge-response is completed, while the original TPM keys and the active state of the entry remain unchanged. An unauthenticated network attacker who can reach the registrar's agent registration port and knows an agent's UUID can use this to redirect s

## CVE-2026-161472

**PIR:** 1.b · **CVSS:** 8.1

A flaw was found in the UserPolicyProvider component of Keycloak. The issue occurs because the system uses a substring matching method instead of an exact match when evaluating user policies. This allows a client manager to gain the authorization rights of a target user by using a portion of that user name or ID. As a result, an attacker could access sensitive information or perform actions intended only for the target user.

## CVE-2026-161494

**PIR:** 1.b · **CVSS:** 7.7

The XWiki OpenID Connect extension provides various tools to use the OAuth2 and OpenID Connect protocols in XWiki. It is not bundled with XWiki Standard by default and must be installed manually; only instances where token authentication is enabled are affected.



An access token is not properly bound to the user it was created for. A user with an account who can create a token can use this to be authenticated as superadmin, and then execute arbitrary code on the server.



The vulnerability ha

## CVE-2026-161882

**PIR:** 1.b · **CVSS:** 7.5

MailFlow before 4.8.1 contains an improper authentication vulnerability that allows invited users to hijack SSO identities by registering accounts with unconfirmed usernames in backend/src/routes/auth.js. Attackers can register using a pending SSO user's email as username, so the first SSO sign-in in backend/src/routes/oidc.js links their account and may grant administrator rights.

