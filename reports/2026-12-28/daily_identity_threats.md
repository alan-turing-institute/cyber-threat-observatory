# Daily identity and access threats

- **Report date:** 2026-12-28
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-160651

**PIR:** 1.b · **CVSS:** 10.0

sshpiper before 1.6.4 contains an authentication bypass vulnerability in the kubernetes and yaml plugins, whose TestPassword() functions return true without configured htpasswd or authorized_keys. Unauthenticated remote attackers connecting with a matching username can log in with any password and reach upstream hosts or pods using stored keys, secrets or pods/exec access.

## CVE-2026-160675

**PIR:** 1.b · **CVSS:** 9.8

Magic before 24.5.19 contains an unverified password change vulnerability in the magic.auth.change-password slot that allows attackers to reset passwords without the old password or role verification. Attackers can register as root through a self-registration flow issuing server-signed tokens, then call PUT /magic/system/auth/change-password to take over the real root account.

## CVE-2026-160691

**PIR:** 1.b · **CVSS:** 9.5

Geode Server (geode-sdk/server) 0.39.2 before 0.61.2 treats a GitHub app installation token scoped to a single repository, including a GitHub Actions GITHUB_TOKEN, as proof of the repository owner's identity when the POST /v1/login/github/token endpoint cannot determine a user from the submitted token. A remote attacker who can run a GitHub Actions workflow in any repository owned by the victim (for example, as a collaborator or as a contributor whose pull requests trigger workflows), or who obt

## CVE-2026-160694

**PIR:** 1.b · **CVSS:** 9.1

ITfoxtec.Identity.Saml2 before 4.23.1 verifies the signature of an HTTP-Redirect binding message over a query string rebuilt by its own regex-based parser, but reads the SAML message itself from the web framework's parsed query collection. A remote attacker who holds any HTTP-Redirect SAMLResponse signed by a trusted identity provider, for example a signed LogoutResponse, can place a forged, unsigned SAMLResponse in front of it with a percent-encoded parameter name or a second '?' in the query s

## CVE-2026-160836

**PIR:** 1.b · **CVSS:** 8.8

pgwire 0.37.0 through 0.44.0 contains an improper authentication vulnerability in SimpleOidcValidator::validate() that matches database users against mutable preferred_username or unverified email claims instead of sub. Attackers with an identity provider account can set their preferred_username or email to another database user's name to log in as that user, including superuser roles.

## CVE-2026-160661

**PIR:** 1.b · **CVSS:** 8.5

TREK 5.0.0 before 5.2.0 contains an authentication bypass vulnerability because the email_self_asserted backfill migration skips admin-created accounts, letting the OIDC login guard link SSO identities by email. Authenticated members who changed their email to a colleague's before upgrading can capture the colleague's next SSO login, read their data, and potentially gain admin privileges.

## CVE-2026-160674

**PIR:** 1.b · **CVSS:** 8.4

The Magic Cloud OAuth module before 1.0.1 contains a cross-site scripting and open redirect vulnerability in authorize.get.hl that serves the consent page without validating redirect_uri when client_id is absent. Attackers can send a link with a javascript: redirect_uri so a victim clicking Deny runs script in the Magic server origin or is redirected to attacker sites.

## CVE-2026-159221

**PIR:** 1.b · **CVSS:** 8.4

DBMail before 3.5.7 is vulnerable to an unauthenticated IMAP client sending an empty CRAM-MD5 response to log into any active account stored with cleartext passwords. Only configurations allowing AUTH=CRAM-MD5 with auth=sql using cleartext passwords are vulnerable. (CRAM-MD5 has been deprecated for over a decade and cleartext passwords should never be used in production environments.)

## CVE-2026-160667

**PIR:** 1.b · **CVSS:** 8.3

Magic before 24.5.19 contains an insufficiently protected credentials vulnerability in the mail plugin helpers that allows sandboxed users to leak configured mail credentials via empty server override fields. Users permitted mail.smtp.send or mail.pop3.fetch can supply a [server] override with an attacker-controlled host and empty username and password nodes, causing authentication to the attacker's server with configured SMTP or POP3 credentials.

## CVE-2026-160835

**PIR:** 1.b · **CVSS:** 7.7

pgwire 0.37.0 through 0.44.0 contains an improper authentication vulnerability in SimpleOidcValidator::validate() that accepts any RS256 token from the configured issuer without audience validation. Attackers can replay a victim's access token issued for another OAuth client of the same identity provider to log in as the victim's database user.

