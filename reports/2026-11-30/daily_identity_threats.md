# Daily identity and access threats

- **Report date:** 2026-11-30
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-137018

**PIR:** 1.b · **CVSS:** 9.8

Enclave OS Mini is a Rust-based runtime for confidential applications inside Intel SGX enclaves. Prior to base version 0.25.0 and vault version 0.33.0, Enclave OS Mini's verify_oidc_token function in builds without the wasm feature decoded a JWT payload without verifying its signature. Issuer, audience, and expiration checks therefore evaluated attacker-controlled claims, allowing a remote unauthenticated caller to forge OIDC sub and roles claims and authorize vault operations, including listing

## CVE-2026-132784

**PIR:** 1.b · **CVSS:** 7.6

Improper Certificate Validation (CWE-295) and Improper Authentication (CWE-287) in server TLS session resumption (ServerSessionContext and NativeSsl) in Google Conscrypt versions prior to 2.10.0 (Maven packages org.conscrypt:conscrypt-openjdk-uber, org.conscrypt:conscrypt-openjdk, and org.conscrypt:conscrypt-android) allow a remote client to bypass per-connection client certificate trust verification or mTLS client-authentication requirements via TLS 1.2 session resumption (session IDs or sessio

## CVE-2026-138376

**PIR:** 1.b · **CVSS:** 7.4

AsyncSSH 1.13.1 before 2.24.2 contains an improper authentication vulnerability in SSHConnection._match_known_hosts that accumulates trusted client host keys across host-based authentication attempts on one connection. With trust_client_host enabled, attackers holding one known client host's private key can retry naming another known host and log in as users authorized only from that host.

