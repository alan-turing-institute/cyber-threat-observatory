# Daily identity and access threats

- **Report date:** 2026-12-04
- **Source:** DuckDB cve_enriched (identity software / auth CWEs / wild-exploited)

## CVE-2026-18160

**PIR:** 1.b · **CVSS:** 9.6

IBM Financial Transaction Manager (FTM) 4.0.6.0 through 4.0.6.0 iFix6, 4.0.7.0, 4.0.8.0, 4.0.9.0, 4.0.10.0, and 4.0.11.0 through 4.0.11.1 could allow a remote attacker to execute arbitrary code due to missing authentication for critical functions.

## CVE-2026-144233

**PIR:** 1.b · **CVSS:** 9.1

RabbitMQ rabbitmq-server 4.2.9 before 4.2.13, 4.3.3 before 4.3.8, and 4.4.0 before 4.4.1 lacks caller authentication on the management plugin's /js/oidc-oauth/token-endpoint proxy, which relays requests to the OAuth2 provider with the broker's client secret. Unauthenticated attackers can POST client_credentials or password grants with chosen scopes to mint JWTs accepted by the management API and AMQP 0-9-1 listener.

