# Awesome CRA [![Awesome](https://awesome.re/badge.svg)](https://awesome.re)

> A curated list of resources for the **EU Cyber Resilience Act** (Regulation (EU) 2024/2847), written from a **product-security and offensive-security** angle - not just compliance paperwork.

The CRA sets mandatory cybersecurity requirements for **products with digital elements** (hardware, software, and the cloud backends they depend on) placed on the EU market. This list maps the regulation to concrete engineering: firmware signing, SBOMs, coordinated disclosure, and the tooling that produces real evidence of (non-)compliance.

**Scope of this list:** things an engineer, security researcher, or product team can actually use. Legal-only commentary is kept to the essential primary sources.

## Contents

- [Key Dates](#key-dates)
- [Primary Sources](#primary-sources)
- [Official Guidance](#official-guidance)
- [Standards](#standards)
- [Scope and Classification](#scope-and-classification)
- [Annex I Mapped to Engineering](#annex-i-mapped-to-engineering)
- [Conformity Assessment Routes](#conformity-assessment-routes)
- [Technical Documentation (Annex VII)](#technical-documentation-annex-vii)
- [SBOM Tooling](#sbom-tooling)
- [Vulnerability Data and Known-CVE Checking](#vulnerability-data-and-known-cve-checking)
- [Coordinated Vulnerability Disclosure](#coordinated-vulnerability-disclosure)
- [Firmware Update Security](#firmware-update-security)
- [Reporting Obligations](#reporting-obligations)
- [Open Source and the CRA](#open-source-and-the-cra)
- [Related Regulations](#related-regulations)
- [Related Lists](#related-lists)
- [Tools in this Repo](#tools-in-this-repo)
- [Contributing](#contributing)

## Key Dates

| Date | Milestone |
|---|---|
| 10 Dec 2024 | Regulation entered into force |
| 11 Jun 2026 | Chapter IV (notification of conformity assessment bodies) applies |
| 27 Jul 2026 | Commission published practical implementation guidance |
| 11 Sep 2026 | Reporting obligations (Article 14) apply; ENISA Single Reporting Platform goes live |
| 17 Nov 2026 | Commission guidance on applying the CRA published in the Official Journal (C/2026/6013) |
| 11 Dec 2027 | Full application - all essential requirements, CE marking, conformity assessment; open-source steward reporting (Art 24(3)) applies |

## Primary Sources

- [Regulation (EU) 2024/2847 - full text (EUR-Lex)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj) - the authoritative legal text.
- [Cyber Resilience Act - European Commission policy page](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) - official overview, FAQ, and updates.

## Official Guidance

- [Commission guidance on applying the CRA (OJ C/2026/6013)](https://eur-lex.europa.eu/eli/C/2026/6013) - official application guidance, published in the Official Journal 17 November 2026.
- [Commission practical implementation guidance](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) - published 27 July 2026 to help manufacturers, developers, and businesses meet their CRA obligations.
- [CRA Summary](https://digital-strategy.ec.europa.eu/en/policies/cra-summary) - official plain-language summary of scope and obligations.
- [European Commission - CRA FAQ](https://digital-strategy.ec.europa.eu/en/faqs/cyber-resilience-act-faqs) - clarifications on scope, actors, and obligations.
- [ENISA](https://www.enisa.europa.eu/) - EU agency operating the single reporting platform and issuing technical guidance.

## Standards

The Commission issued **Standardisation Request M/606**, accepted by CEN, CENELEC, and ETSI, covering **41 harmonised standards** (15 horizontal, 26 vertical for important and critical products) with staggered deadlines from 2026 into 2027. Applying a harmonised standard (once cited in the Official Journal) gives a presumption of conformity with the mapped Annex I requirements.

**Status (as of late 2026):** EN 40000-1-1 (vocabulary) and EN 40000-1-2 (principles and risk management) were ratified by CEN-CENELEC on 2 November 2026 and are available from national standards bodies. Neither is expected to be cited in the Official Journal (EN 40000-1-2 has no Annex ZA), so they are reference documents, not a presumption of conformity. EN 40000-1-3 (vulnerability handling, Annex I Part II) remains a draft (prEN) with a shifted deadline. No CRA harmonised standard is yet cited in the Official Journal, so none yet gives a presumption of conformity; conformity must still be demonstrated against Annex I directly. Verify the current Official Journal citations before relying on any specific standard.

- [CEN-CENELEC JTC 13](https://www.cencenelec.eu/areas-of-work/cen-cenelec-topics/cybersecurity-and-data-protection/) - the technical committee developing the horizontal **EN 40000 series** (WG9) mapped to CRA Annex I.
- [Standardisation Request accepted (CEN-CENELEC news)](https://www.cencenelec.eu/news-events/news/2025/newsletter/ots-62-cra/) - announcement that CEN, CENELEC, and ETSI accepted M/606.
- [ETSI EN 303 645](https://www.etsi.org/technologies/consumer-iot-security) - consumer IoT baseline security; widely used reference that aligns with several Annex I requirements.

## Scope and Classification

The conformity route depends on the product's risk tier:

- **Default** - most consumer IoT and software. Self-assessment (Module A).
- **Important, Class I** (Annex III) - identity/access management incl. access-control readers, browsers, password managers, anti-malware, VPNs, network management, SIEM, boot managers, PKI software, network interfaces, operating systems, routers/modems/switches, MCUs/MPUs/ASICs/FPGAs with security functions, smart home assistants, smart home security products (locks, cameras, baby monitors, alarms), connected toys with social interaction or location tracking, health and child wearables. Module A only if harmonised standards, common specifications, or an EU certification scheme (at least "substantial") are applied in full.
- **Important, Class II** (Annex III) - hypervisors and container runtimes, firewalls, IDS/IPS, tamper-resistant microprocessors and microcontrollers. Third-party assessment (or an EU certification scheme).
- **Critical** (Annex IV) - hardware devices with security boxes (HSMs), smart meter gateways, smartcards and secure elements. EU certification where the Commission mandates it by delegated act; otherwise the Class II routes.

Classification follows the product's core functionality, not the components it integrates. The technical descriptions are in Implementing Regulation (EU) 2025/2392. FOSS in Class I/II with public technical documentation may use Module A (Art 32(5)).

## Annex I Mapped to Engineering

The essential requirements, translated into things you can test and produce evidence for.

**Part I - Product security properties**

| Ref | Requirement | Concrete failure mode a researcher can demonstrate |
|---|---|---|
| (2)(a) | No known exploitable vulnerabilities at ship time | Bundled library with an unpatched public CVE |
| (2)(b) | Secure by default configuration | Default/hardcoded credentials, open debug services |
| (2)(c) | Vulnerabilities fixable by security updates | No update path, updates not separable from feature releases |
| (2)(d) | Protection from unauthorised access | Unauthenticated admin API, auth bypass |
| (2)(e) | Confidentiality (encryption in transit/at rest) | Cleartext protocol, plaintext secrets on flash |
| (2)(f) | Integrity of data, commands, programs, config | Unsigned firmware, mutable config, no anti-rollback |
| (2)(j) | Limit attack surfaces, incl. external interfaces | Exposed UART/JTAG, unnecessary open ports, debug endpoints |
| (2)(k) | Exploitation mitigation | Missing ASLR/stack canaries/NX in shipped binaries |
| (2)(l) | Security logging and monitoring | No record of auth or config changes |
| (2)(m) | Secure data deletion | Factory reset leaves credentials or keys on flash |

**Part II - Vulnerability handling**

| Requirement | What it means in practice |
|---|---|
| (1) Component inventory (SBOM) | Machine-readable SBOM, at least top-level dependencies |
| (4) Public disclosure of fixed vulns | Security advisories once a patch ships |
| (5) CVD policy | Published coordinated disclosure policy |
| (6) Reporting contact | Reachable address for vulnerability reports |
| (7) Secure update distribution | Signed updates, integrity verification |
| (8) Updates without delay, free of charge | Security fixes not paywalled |

## Conformity Assessment Routes

Which route a manufacturer may use depends on the product tier (see [Scope and Classification](#scope-and-classification)). The modules come from the New Legislative Framework (Decision 768/2008/EC).

| Module | Name | When usable |
|---|---|---|
| **A** | Internal control (self-assessment) | Default products; Class I **if** harmonised standards, common specifications, or a certification scheme are fully applied |
| **B + C** | EU-type examination + conformity to type | Class I otherwise, and Class II; notified body |
| **H** | Full quality assurance | Alternative third-party route for Class I/II |
| European cybersecurity certification | Under the Cybersecurity Act (e.g. EUCC), at least "substantial" | Optional for Class I/II; required for critical products where mandated by delegated act |

Self-assessment is only available where explicitly permitted; higher tiers require a **notified body**.

## Technical Documentation (Annex VII)

The manufacturer must compile and keep a technical file. At minimum it contains:

- General product description and intended purpose.
- Design, development, and production information.
- **Cybersecurity risk assessment** the product is designed against.
- The list of harmonised standards or other specifications applied.
- **SBOM** and information on the vulnerability handling process.
- Test reports demonstrating conformity with Annex I.
- The EU Declaration of Conformity.

Retention: for at least **10 years** after the product is placed on the market, or the support period, whichever is longer.

## SBOM Tooling

- [Syft](https://github.com/anchore/syft) - generate SBOMs (CycloneDX, SPDX) from images, filesystems, and firmware roots.
- [CycloneDX](https://cyclonedx.org/) - SBOM standard with a strong security/VEX focus.
- [SPDX](https://spdx.dev/) - ISO-standard SBOM format.
- [Dependency-Track](https://dependencytrack.org/) - continuous SBOM analysis platform.
- [BSI TR-03183-2](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr03183/TR-03183_node.html) - German technical guideline defining concrete SBOM content requirements, widely used as the practical baseline for CRA SBOMs.
- [cra-sbom-cli](https://github.com/cra-compliance-lab/cra-sbom-cli) - validates SBOM format/metadata completeness against CRA expectations and generates PDF reports. Complements [cra-sbom-gate](#tools-in-this-repo): quality validation vs. known-vulnerability gating.
- [cravigil-sbom-action](https://github.com/zybric/cravigil-sbom-action) - MIT-licensed, zero-dependency Node 20 GitHub Action that checks CycloneDX/SPDX SBOMs and lockfiles against CISA KEV, ENISA EUVD, OSV.dev, and BSI TR-03183-2 completeness rules, with optional SARIF 2.1.0 output.

## Vulnerability Data and Known-CVE Checking

- [OSV.dev](https://osv.dev/) - open, precise vulnerability database with a free batch API. Backbone of [cra-sbom-gate](#tools-in-this-repo).
- [OSV-Scanner](https://github.com/google/osv-scanner) - scan SBOMs and lockfiles against OSV.
- [Grype](https://github.com/anchore/grype) - vulnerability scanner for SBOMs and container images.
- [Trivy](https://github.com/aquasecurity/trivy) - broad scanner covering OS packages, dependencies, and IaC.
- [NIST NVD](https://nvd.nist.gov/) - the US National Vulnerability Database, CVE enrichment source.

## Coordinated Vulnerability Disclosure

- [securitytxt.org](https://securitytxt.org/) - RFC 9116 `security.txt`, a common way to publish the vulnerability contact required by Art 13(17) and Annex I Part II (6).
- [disclose.io](https://disclose.io/) - open-source CVD policy templates and safe-harbor language.
- [FIRST CVD guidelines](https://www.first.org/global/sigs/vulnerability-coordination/multiparty/) - multi-party coordination reference.

## Firmware Update Security

- [TUF - The Update Framework](https://theupdateframework.io/) - secure software update system design.
- [SUIT (RFC 9019)](https://datatracker.ietf.org/doc/rfc9019/) - IETF architecture for IoT firmware updates.
- [MCUboot](https://www.mcuboot.com/) - secure bootloader with signature verification and rollback protection for embedded devices.

## Reporting Obligations

Article 14 requires manufacturers to notify the relevant national CSIRT and ENISA (via a single platform) when they become aware of:

- **Actively exploited vulnerability**: early warning within **24 hours**, notification within **72 hours**, final report within **14 days after a corrective or mitigating measure is available**.
- **Severe incident**: early warning within **24 hours**, notification within **72 hours**, final report within **1 month** of the notification.

The clock is the manufacturer's and starts on awareness - which a researcher's report can create.

Reports go to the **ENISA Single Reporting Platform (SRP)**, live since **11 September 2026** at `portal.cra-srp.enisa.europa.eu`. One submission is routed to the coordinating national CSIRT, passed to CSIRTs in other affected Member States, and made available to ENISA at the same time. The 24-hour early warning only needs an indication of active exploitation and the affected Member States; technical detail follows in the 72-hour notification. Voluntary reporting (Article 15) is planned for a later phase.

**Voluntary reporting (relevant to researchers):** any person - not only manufacturers - may voluntarily notify a vulnerability, cyber threat, incident, or near miss. Voluntary reporting adds no new obligations to the notifier.

- [ENISA - SRP launched](https://www.enisa.europa.eu/news/the-cra-single-reporting-platform-is-launched) - launch announcement, 11 September 2026.
- [ENISA Single Reporting Platform (SRP)](https://www.enisa.europa.eu/topics/product-security/single-reporting-platform-srp) - official platform page.
- [Commission - CRA reporting](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting) - reporting timeline and the delegated act on CSIRTs withholding notifications (Delegated Regulation (EU) 2026/881).
- [cyberresilienceact.eu - reporting](https://www.cyberresilienceact.eu/reporting.html) - independent explainer of the Article 14 reporting flow and timelines.

## Open Source and the CRA

- Non-commercial open source developed outside a commercial activity is **out of scope**.
- The CRA introduces the **open-source software steward** (Article 24) - a lighter-touch regime, with no administrative fines, for foundations that systematically support FOSS used in commercial products.
- Contributing a patch or hosting a repo does not make you a manufacturer; monetizing or commercializing does. Commercial vendors remain fully responsible for the open-source components they ship.

- [OpenSSF - Cyber Resilience Act resources](https://openssf.org/category/policy/cra/) - where the open-source community works through the steward role and CRA tooling in practice.

## Related Regulations

- [NIS2 Directive (2022/2555)](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) - covers operators of essential/important services; complements CRA which covers the products.
- [RED Delegated Regulation 2022/30](https://eur-lex.europa.eu/eli/reg_del/2022/30/oj) - cybersecurity requirements for radio equipment; overlaps CRA for wireless devices.
- [Cybersecurity Act (2019/881)](https://eur-lex.europa.eu/eli/reg/2019/881/oj) - provides the certification schemes CRA relies on for critical products.

## Related Lists

Other curated CRA collections. This list differs by taking a **product-security and offensive-security** angle (Annex I mapped to failure modes, evidence-producing tooling) rather than a compliance-officer angle.

- [cra-compliance-lab/awesome-cra-compliance](https://github.com/cra-compliance-lab/awesome-cra-compliance) - the most comprehensive compliance-side reference: regulation, harmonised standards, EUCC, SBOM tooling, webinar decks, cluster projects. Start here for compliance.
- [zealience/Cyber-Resilience-Act](https://github.com/zealience/Cyber-Resilience-Act) - CRA reading list and Article 14 explainers with templates.

## Tools in this Repo

The maintained versions live in [iotsrg/cra-tools](https://github.com/iotsrg/cra-tools) (`cra` CLI and Claude Code skills). The copies below are the original standalone scripts.

- [**cra-check**](tools/cra-check) - tests an extracted firmware root filesystem against **CRA Annex I** requirements, driven by a machine-readable catalog ([annex1.json](tools/cra-check/catalog/annex1.json)) that maps each requirement to an automated check, an offensive test procedure, and pass/fail evidence. Includes a stdlib `checksec` (NX/PIE/canary/RELRO), secrets, default-account, and insecure-service checks. Offline, deterministic, CI-gateable. This is the project's core artifact.
- [**cra-sbom-gate**](tools/cra-sbom-gate) - a **known-vulnerability gate**, not a format validator. Takes a CycloneDX or SPDX SBOM, cross-checks every component against the OSV database, and flags known-vulnerable components as a violation of **Annex I Part I (2)(a)** ("no known exploitable vulnerabilities at the time of placing on the market"). Deterministic, reproducible, evidence-producing. Pairs with format validators like [cra-sbom-cli](https://github.com/cra-compliance-lab/cra-sbom-cli), which check SBOM completeness rather than component vulnerabilities.

## Contributing

Contributions welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Every entry must be a real, reachable resource that a practitioner can use - no filler, no dead links.

## License

[![CC0](https://licensebuttons.net/p/zero/1.0/88x31.png)](LICENSE)

To the extent possible under law, the author has waived all copyright and related rights to this work.
