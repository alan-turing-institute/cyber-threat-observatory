# Daily identity and access threats

- **Report date:** 2026-12-25
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-159417

**PIR:** 1.b · **CVSS:** 9.3

Convex Auth before 0.0.99 contains an improper authentication vulnerability in createVerificationCodeImpl() that lets unauthenticated attackers take over accounts by supplying an email parameter to phone providers. Attackers can submit a victim's email alongside their own phone number to sign in as the victim, or mark arbitrary phone numbers as verified on their own account.

## CVE-2026-149298

**PIR:** 1.b · **CVSS:** 8.2

An access-control vulnerability in Foxit Admin Console’s cloud Phee message bus allows unauthenticated remote attackers to obtain a valid messaging token and access notification topics across tenants. Successful exploitation may expose customer notifications and allow forged notifications or upgrade events to be published.

## CVE-2026-159710

**PIR:** 1.b · **CVSS:** 6.9

An authorization bypass in the getNotes WebSocket command handler (meshuser.js) in MeshCentral before 1.3.3 allows a remote authenticated user who has the "Manage Users" permission and is restricted to specific user groups to read the notes of users outside those groups, including full administrators, by sending a getNotes request with the target user's ID. The setNotes handler enforced this group restriction, but getNotes did not. Notes may contain sensitive information such as credentials.

## CVE-2026-132811

**PIR:** 1.b · **CVSS:** 6.8

In strongSwan before 6.2.0, a vulnerability in libcharon related to the handling of IKE_AUTH responses without an AUTH payload in EAP scenarios can result in leaking the client's password.

