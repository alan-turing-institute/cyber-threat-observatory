# DPI / LinkedIn daily shortlist

- **Generated (UTC):** 2026-12-02 15:13:43Z
- **Reports folder:** `/root/cyber-threat-observatory/reports/2026-12-01`
- **Included count:** 21

Sorted by **dpi_rank** (desc), then **CVE ID**.

| dpi_rank | Tier | CVE | Why DPI | LinkedIn hook |
|----------|------|-----|---------|----------------|
| 5 | 2 | CVE-2026-123054 | Critical RCE in Italy's national pharmacy management suite threatens Healthcare and Government service continuity and public health data integrity. | A supply-chain flaw in Italy's national pharmacy management system could allow attackers to silently push malicious updates to thousands of pharmacies. Patching UFI Farm components is critical to safeguarding public health data and service continuity. |
| 5 | 2 | CVE-2026-125168 | Directly compromises OAuth2/Keycloak SSO integrations (Digital Identity) in widely deployed government CMS portals, enabling unauthorized admin escalation. | A misconfigured OAuth2 extension in TYPO3 is automatically granting full admin rights to any Keycloak-authenticated user. For government and enterprise portals relying on SSO, this flaw turns standard logins into full backend takeovers—patching and auditing IdP mappings is critical. |
| 5 | 2 | CVE-2026-128050 | Critical RCE in core healthcare interoperability platforms (Mirth Connect, BridgeLink) handling HL7/FHIR patient data, flagged by CISA for healthcare critical infrastructure. | Healthcare IT leaders must patch Mirth Connect and BridgeLink immediately: a critical RCE via default credentials threatens HL7/FHIR data flows and hospital network integrity. CISA has issued a medical advisory for this Tier 2 vulnerability. |
| 5 | 2 | CVE-2026-129771 | Critical authentication and MFA bypass in the German Government Site Builder (GSB Core) extension, directly compromising public-facing federal and state web portals. | Government digital infrastructure faces a critical threat as a flaw in the German Government Site Builder allows attackers to bypass MFA and hijack admin sessions. Public sector agencies using TYPO3 multisite architectures must patch immediately to protect citizen-facing services. |
| 5 | 2 | CVE-2026-140407 | Core IdAM/OIDC platform flaw enabling account takeover and token theft, directly impacting Digital Identity infrastructure. | ZITADEL's Login V1 UI vulnerability allows authenticated attackers to steal OIDC tokens and bypass MFA, underscoring the urgency to retire legacy auth flows in public-facing identity providers. Patch to v4.20.3+ or migrate to Login V2 to protect your digital identity stack. |
| 5 | 2 | CVE-2026-140409 | Critical missing authentication flaw in ZITADEL IdAM platform enables unauthenticated account takeover, directly impacting digital identity infrastructure and SSO deployments. | A TIER 2 vulnerability in ZITADEL's Login V2 UI exposes privileged internal functions without authentication, risking account takeover for pending users. Organizations relying on this open-source IdAM for digital identity and SSO should patch immediately to version 4.20.3+. |
| 5 | 2 | CVE-2026-140412 | Critical authentication bypass in a core IdAM platform that compromises OIDC/SAML token issuance and MFA enforcement, directly impacting digital identity infrastructure. | A critical authentication bypass in ZITADEL (CVE-2026-140412) allows attackers to issue valid OIDC/SAML tokens and bypass MFA, posing a direct threat to public and enterprise identity providers. Organizations relying on ZITADEL for digital identity services should prioritize patching to v4.20.3 to protect citizen and user account integrity. |
| 5 | 2 | CVE-2026-140413 | Core IdAM platform flaw bypasses MFA and conditional access policies, directly impacting Digital Identity infrastructure and session management. | A Tier 2 flaw in ZITADEL allows attackers with known credentials to bypass MFA and conditional access controls. For DPI and enterprise IdAM deployments, this underscores the critical need to patch authentication gateways and enforce strict session policies. |
| 5 | 2 | CVE-2026-141382 | Foundational email infrastructure underpinning critical authentication workflows (MFA, password resets) across government, healthcare, finance, and identity management sectors. | Unauthenticated RCE in Exim mail servers threatens the backbone of digital public infrastructure, directly impacting MFA delivery and password reset workflows across government, healthcare, and finance. Patching to 4.100.3 is critical to protect these foundational authentication pipelines. |
| 5 | 2 | CVE-2026-95792 | Directly compromises enterprise MFA and session validation in HPE IceWall, a core Digital Identity infrastructure component used for federated and remote access. | A TIER 2 flaw in HPE IceWall MFA allows attackers to bypass multi-factor authentication via traffic replay, highlighting the critical need for strict TLS enforcement and timely patching in enterprise identity gateways. |
| 4 | 2 | CVE-2026-125167 | Directly impacts federated authentication (OAuth2/IdP) workflows, enabling backend account takeover in enterprise CMS deployments critical to Digital Identity infrastructure. | Federated identity isn't just a convenience—it's a critical attack surface. This TIER 2 flaw in TYPO3's OAuth2 extension shows how misaligned IdP attributes can bypass authentication entirely, granting attackers admin access. Patching and enforcing verified IdP attributes are essential for protecting public-facing digital services. |
| 4 | 2 | CVE-2026-125169 | Directly impacts Digital Identity workflows via OAuth2 authentication bypass in TYPO3, allowing unauthorized backend access through administratively disabled identity providers. | Public-facing CMS platforms relying on OAuth2 for digital identity must ensure disabled identity providers are fully decommissioned at the backend level, not just hidden in the UI. This TIER 2 flaw highlights the risks of incomplete access control in enterprise IdAM integrations. |
| 4 | 2 | CVE-2026-138237 | Government sector relevance due to widespread TYPO3 deployment in European public sector and municipal portals, risking unauthorized disclosure of restricted public data. | European governments and municipalities relying on TYPO3 for public portals face a new data exposure risk. A TIER 2 flaw in a popular headless CMS extension bypasses frontend group restrictions, highlighting the need for strict API configuration audits in digital public infrastructure. |
| 4 | 2 | CVE-2026-138245 | Widely deployed across government and municipal web portals, posing credential exposure risks to public-facing digital services. | TYPO3 powers numerous government and municipal portals. This TIER 2 path traversal flaw in a popular import extension could expose database credentials and encryption keys on public-facing sites, making patching critical for public sector CMS deployments. |
| 4 | 2 | CVE-2026-140330 | Core IdAM/SSO authentication bypass in Red Hat OpenShift’s oauth-proxy, directly impacting enterprise and government cloud identity enforcement. | A TIER 2 authentication bypass in Red Hat OpenShift’s oauth-proxy shows how misconfigured SSO exemptions can undermine enterprise and government identity boundaries. Tightening regex whitelists and applying patches are essential to secure cloud-native IdAM deployments. |
| 4 | 2 | CVE-2026-141330 | Impacts Digital Identity and Government sectors by enabling session fixation and persistent credential theft in Nextcloud deployments widely used for public-sector identity and collaboration. | Nextcloud deployments in government and regulated sectors face a session fixation risk that can yield persistent app passwords. Patching oPodSync and enforcing MFA are critical to protect public-sector identity and collaboration workflows. |
| 3 | 2 | CVE-2026-104017 | TIER 2 DoS in foundational Jackson Protobuf parser; critical general infrastructure for public-facing APIs and microservices underpinning regulated DPI backends. | A 6-byte payload can crash public-facing Java APIs via heap exhaustion. As a foundational serialization library, this TIER 2 vulnerability demands immediate patching across enterprise and DPI backend stacks. |
| 3 | 2 | CVE-2026-138240 | General web infrastructure (TYPO3 CMS extension) widely deployed in government and healthcare sectors, posing data integrity risks to public-facing digital services. | Public sector and healthcare portals running TYPO3 should verify TCA API extension exposure. This TIER 2 authorization bypass allows attackers to hijack and delete critical content and user records if REST endpoints are misconfigured. |
| 3 | 2 | CVE-2026-138244 | General infrastructure CMS (TYPO3) widely deployed in government and healthcare sectors, posing RCE risk to public-facing web portals. | Public-facing CMS platforms like TYPO3 are staples in government and healthcare digital services. This TIER 2 RCE in a popular import extension highlights the need to audit third-party add-ons and restrict untrusted data feeds in regulated environments. |
| 2 | 2 | CVE-2026-137299 | Unauthenticated API injection in foundational enterprise network management infrastructure (HPE Aruba COP) that supports broader DPI ecosystems, risking credential and topology exposure. | Foundational network management platforms like HPE Aruba Central On-Premises are critical to DPI ecosystems. This unauthenticated API flaw highlights the need for strict network segmentation and API hardening in internal enterprise environments. |
| 2 | 2 | CVE-2026-140255 | Healthcare sector relevance via pharmacy POS system managing medicine inventory and customer records, flagged as TIER 2 for trivial auth bypass. | A TIER 2 SQLi in a pharmacy POS system demonstrates how trivial authentication bypasses can expose sensitive healthcare data. Even niche or educational health-tech tools require secure coding practices to protect patient and inventory records. |

## Skipped without LLM (TIER 3/4 heuristic)

- `TIER_3_CVE-2026-103657.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-104616.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-105843.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108043.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-108044.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118062.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118499.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118856.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-118964.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123053.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-123055.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-125166.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127155.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-127159.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-132799.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-135130.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137287.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137288.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137290.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137291.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137292.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137293.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137294.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137296.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137298.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137301.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137302.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137303.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-137304.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138236.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138243.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138248.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-138249.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139820.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-139907.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140050.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140083.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140086.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140094.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140235.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140236.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140252.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140256.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140365.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140383.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140384.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140389.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140395.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140396.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140403.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-140448.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141252.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141281.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141307.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141324.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141327.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141334.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141342.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141471.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-141540.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16010.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16011.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-16012.md` — heuristic TIER 3/4
- `TIER_3_CVE-2026-59110.md` — heuristic TIER 3/4
