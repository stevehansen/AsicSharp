# AsicSharp - STRIDE Threat Model

**Version:** 1.9
**Created:** 2026-02-28
**Next Review:** 2029-02-28

## System Overview

### Description

AsicSharp is a .NET library and CLI tool for creating and verifying ASiC-S (Simple) and ASiC-E (Extended) Associated Signature Containers with RFC 3161 timestamps. It proves that data existed at a specific point in time using trusted Timestamp Authorities (TSAs). Compliant with ETSI EN 319 162-1 (ASiC-S), ETSI EN 319 162-2 (ASiC-E), and EU eIDAS.

### Components

| Component | Description | Technology |
|-----------|-------------|------------|
| **AsicSharp** (library) | Core library for ASiC-S/ASiC-E creation/verification | .NET (netstandard2.1, net8.0, net10.0) |
| **AsicSharp.Cli** (`asicts`) | CLI tool wrapping the library | .NET 8.0, System.CommandLine |
| **TsaClient** | HTTP client for RFC 3161 timestamp requests | HttpClient, System.Security.Cryptography.Pkcs |
| **AsicService** | Orchestrator for container creation/verification/renewal; container type detection (`GetContainerType`) | ZipArchive, XDocument (ASiCManifest), CMS/CAdES signatures |

### Users / Actors

| Actor | Description |
|-------|-------------|
| **Developer** | Integrates the library into .NET applications via NuGet |
| **CLI User** | Uses the `asicts` command-line tool directly |
| **Timestamp Authority** | External RFC 3161 TSA server providing cryptographic timestamps |

### Data Flow

```
                         ┌──────────────────┐
                         │   CLI User /     │
                         │   Developer App  │
                         └────────┬─────────┘
                                  │
                    File paths, data bytes, config
                                  │
                         ┌────────▼─────────┐
                         │   AsicService     │
                         │                   │
                         │  - Hash data      │
                         │  - Build manifest │ (ASiC-E: ASiCManifest XML)
                         │  - Build ZIP      │
                         │  - Verify tokens  │
                         │  - Parse manifest │ (ASiC-E: XDocument)
                         │  - CMS signing    │
                         └───┬──────────┬────┘
                             │          │
                     ┌───────▼──┐  ┌────▼───────────────┐
                     │ TsaClient│  │  File System        │
                     │          │  │                     │
                     │ HTTP POST│  │ Read input files    │
                     │ to TSA   │  │ Write .asics/.asice │
                     └───┬──────┘  │ Extract data        │
                         │         └─────────────────────┘
              ┌──────────▼───────────┐
              │  Timestamp Authority │
              │  (External Server)   │
              │                      │
              │  e.g. DigiCert,      │
              │  Sectigo, GlobalSign │
              └──────────────────────┘
```

### Trust Boundaries

| Boundary | From | To | Data Crossing |
|----------|------|----|---------------|
| **TB-1** | User/Application | Library | File paths, data, configuration |
| **TB-2** | Library | File System | File reads/writes, ZIP operations |
| **TB-3** | Library | TSA Server | Data hash (outbound), timestamp token (inbound) |

### Data Classification

| Data Type | Classification | Notes |
|-----------|---------------|-------|
| User files (data to timestamp) | Varies (up to confidential) | Stored in ZIP container; only hash sent to TSA |
| Data hash (SHA-256/384/512) | Low sensitivity | One-way; does not reveal original data |
| RFC 3161 timestamp token | Integrity-critical | Cryptographically signed proof of time |
| Signing certificate (optional) | Sensitive | Private key material; caller-managed |
| TSA certificate | Public | Embedded in token response |
| ASiC-S container (.asics) | Same as input data | ZIP containing data + timestamp + optional signature |
| ASiC-E container (.asice) | Same as input data | ZIP containing multiple data files + ASiCManifest + timestamp + optional signature |
| ASiCManifest XML | Integrity-critical | Lists file digests; timestamp covers this manifest |

---

## STRIDE Analysis

> **Control citations:** Each threat cites the [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) chapter that addresses it. As a library embedded in caller applications, the baseline is **ASVS Level 1**. Threats outside application-code scope (TSA operations, caller-managed keys) cite the responsible party or infrastructure instead.

### S — Spoofing

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|------------|--------|-------|---------|------------|
| S-1 | Rogue TSA server | Attacker configures a malicious TSA URL to issue fake timestamps | 1 (Very Low) | 3 (High) | 3 | V11 Cryptography | TSA URL is caller-configured, not user-input. Library validates the cryptographic signature on TSA responses. Forged tokens fail verification. |
| S-2 | TSA certificate compromise | A TSA's signing key is compromised, allowing forged timestamps | 1 (Very Low) | 4 (Critical) | 4 | Infra — TSA/CA operational security | Relies on TSA operational security and CA revocation. Outside library scope. |
| S-3 | Revoked signing certificate accepted | CMS signature verification does not enforce revocation checking | 2 (Low) | 2 (Medium) | 4 | V11 Cryptography | .NET's `SignedCms.CheckSignature(false)` performs chain validation. Revocation checking depends on platform configuration. CMS signing is optional. |

**Countermeasures in place:**
- TSA responses are cryptographically validated using `Rfc3161TimestampToken.VerifySignatureForHash`
- Certificate chain validation via .NET PKI APIs
- Library does not accept TSA URLs from untrusted input (developer-configured)

### T — Tampering

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|------------|--------|-------|---------|------------|
| T-1 | ZIP path traversal on extract | Malicious ASiC-S container contains ZIP entry with `../` in filename; CLI `extract` writes to arbitrary path | 1 (Very Low) | 4 (Critical) | 4 | V5 File Handling | **Mitigated.** Extraction keeps only the last path segment of an entry name, splitting on both `/` and `\` on every OS, and refuses `.`, `..` and empty names; `ExtractAll` refuses two entries that flatten to one name, and the CLI checks every output path stays under the target folder. Fixed in [#1](https://github.com/stevehansen/AsicSharp/issues/1), hardened in [#49](https://github.com/stevehansen/AsicSharp/issues/49). |
| T-2 | Data tampering in container | Attacker modifies data inside an ASiC-S container | 2 (Low) | 3 (High) | 6 | V11 Cryptography | Verification detects hash mismatch. Timestamp token binds to original data hash. |
| T-3 | Timestamp replay | Attacker replays a previously captured timestamp token | 1 (Very Low) | 2 (Medium) | 2 | V11 Cryptography | **Mitigated.** `TsaClient` generates a random 8-byte nonce when `UseNonce` is true (default). `ProcessResponse` validates the nonce in the TSA response. Tokens are also bound to a specific data hash. |
| T-4 | TSA response interception (HTTP) | TSA URLs use HTTP; MITM could intercept and modify responses | 1 (Very Low) | 3 (High) | 3 | V12 Secure Communication / V11 Cryptography | RFC 3161 TSA responses are cryptographically signed — a modified response fails `ProcessResponse` validation regardless of transport. HTTP is standard for TSAs (security is in the signature, not the transport). |
| T-5 | XXE/XML bomb in ASiCManifest | Malicious ASiC-E container contains crafted ASiCManifest.xml with external entity references or recursive expansion | 1 (Very Low) | 3 (High) | 3 | V1 Encoding & Sanitization | **Mitigated.** `XDocument.Parse()` in .NET does not process DTDs or resolve external entities by default. XML bomb expansion is bounded by .NET's default XML reader limits. |
| T-6 | ASiCManifest digest mismatch | Attacker modifies a data file in an ASiC-E container without updating the manifest | 2 (Low) | 3 (High) | 6 | V11 Cryptography | **Mitigated.** Verification recomputes each file's digest and compares against the manifest. The timestamp binds to the manifest bytes, so manifest changes are also detected. |
| T-7 | Archive timestamp chain tampering | Attacker modifies or replaces an intermediate archive timestamp token in a renewal chain | 1 (Very Low) | 3 (High) | 3 | V11 Cryptography | **Mitigated.** Each archive timestamp covers the previous token's raw bytes. Chain verification walks all tokens in chain order and verifies each hash link. Any modification breaks the chain. Chain order is derived from the parsed timestamp sequence number, not from the entry name — a name-based sort inverts the chain (`-` 0x2D sorts before `.` 0x2E), which until 2026-07-31 made every renewed container fail verification and caused repeat renewals to fork off the original token instead of chaining. Pinned by three unit facts plus `AsicService_RenewTwice_ChainShouldVerifyAndKeepTheOriginalInstant`. |
| T-8 | Hash algorithm confusion via silent fallback | Crafted manifest or token declares an unrecognized digest algorithm OID/URI; library previously fell back silently to SHA-256, producing misleading verification results | 1 (Very Low) | 3 (High) | 3 | V11 Cryptography | **Mitigated.** Unrecognized hash algorithm OIDs and XML digest URIs now throw `ArgumentException` instead of silently defaulting to SHA-256. Fixed in [#7](https://github.com/stevehansen/AsicSharp/issues/7) / [#8](https://github.com/stevehansen/AsicSharp/issues/8). |
| T-9 | Unlisted data file injected into ASiC-E container | Attacker adds a data file to an ASiC-E container without referencing it in the ASiCManifest, so it is never hashed by the manifest-driven verification. Previously the file was also never reported, and `ExtractAll` walked ZIP entries rather than the manifest, so a verify-then-extract-all consumer surfaced bytes the proof of existence never covered. | 2 (Low) | 2 (Medium) | 4 | V11 Cryptography | **Partially mitigated.** A `Manifest completeness` verification step now compares the set of data ZIP entries against the set of manifest references, and `AsicVerifyResult.UnreferencedFileNames` reports any that are uncovered; `asicts verify` prints them under a valid verdict. `Extract` and `ExtractAll` return only manifest-referenced files for ASiC-E, closing the exploitable half — including `Extract`'s dependence on ZIP order, which whoever rebuilt the container controls. The step is deliberately informational — it always passes, because `IsValid` is the conjunction of all steps and failing it would invalidate third-party containers that legitimately carry extra entries. **Residual:** a caller that requires every byte to be covered must inspect `UnreferencedFileNames` itself. Fixed in [#25](https://github.com/stevehansen/AsicSharp/issues/25); documented in `docs/verification.md` and `docs/container.md`. |
| T-10 | Duplicate ZIP entry shadows a verified file | ZIP permits two entries under one name. Lookups (`GetEntry`, `FindDataEntry`) see only the first, so verification checked the original while `ExtractAll` / `asicts extract` returned both and the attacker's second copy overwrote the verified file on disk. Names differing only in case collide the same way on a case-insensitive file system. | 2 (Low) | 3 (High) | 6 | V5 File Handling | **Mitigated.** Any two entries whose names match case-insensitively fail the `Container structure` verification step, and `Extract` / `ExtractAll` / `ExtractToStreamAsync` throw `InvalidAsicContainerException`. Creation already rejected such names. Pinned by the `*DuplicateDataEntryName*` / `*CaseVariantDuplicateEntry*` unit facts. |

**Countermeasures in place:**
- SHA-256 hash binding between data and timestamp token
- Cryptographic signature verification on timestamp tokens
- `ValidateFileName()` prevents path separators in filenames during creation
- ZIP entry names reduced to their last segment (both separators; `.`/`..` refused) during extraction and verification
- Random nonce included in timestamp requests (replay protection)
- `Rfc3161TimestampRequest.ProcessResponse` validates response integrity and nonce
- ASiC-E digest verification: each *manifest-referenced* file's hash verified against ASiCManifest, manifest hash verified against timestamp
- ASiC-E completeness reporting: data ZIP entries absent from the ASiCManifest are reported via `AsicVerifyResult.UnreferencedFileNames` and an informational `Manifest completeness` step; `Extract` and `ExtractAll` return only manifest-referenced files (see T-9)
- Archive timestamp chain verification: each renewal token's hash verified against the previous token's bytes, in sequence-number order
- `XDocument.Parse()` used for manifest parsing (safe XML defaults, no DTD processing)
- Strict digest algorithm identifier mapping — unrecognized OIDs/URIs are rejected, never silently downgraded

### R — Repudiation

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|------------|--------|-------|---------|------------|
| R-1 | No audit trail for operations | Library does not log who created/verified containers or maintain an audit trail | 2 (Low) | 2 (Medium) | 4 | V16 Security Logging & Error Handling | Structured logging via `ILogger` at Debug/Information levels. Calling application can capture and persist logs. |
| R-2 | Timestamp authority denial | TSA denies issuing a timestamp | 1 (Very Low) | 2 (Medium) | 2 | V11 Cryptography | RFC 3161 tokens contain the TSA's cryptographic signature, providing non-repudiation. Multiple well-known TSAs available. |
| R-3 | Signature timestamp does not date the signature | The CAdES `id-aa-signatureTimeStampToken` attribute carried the token over the *data* (or manifest), not over the `SignerInfo` signature value as RFC 3161 Appendix A requires, and the CMS digest was fixed at SHA-256 whatever `HashAlgorithm` said — so nothing proved when the signature itself existed, and external CAdES validators rejected the attribute. | 1 (Very Low) | 2 (Medium) | 2 | V11 Cryptography | **Mitigated.** The signer now requests a second timestamp over the hash of `SignerInfo.GetSignature()`, and the CMS digest follows `AsicTimestampOptions.HashAlgorithm`. Pinned by `CreateAsync_WithSigningCertificate_ShouldTimestampTheSignatureValueWithConfiguredAlgorithm`. **Residual:** no `signing-certificate-v2` signed attribute, so the signature is CMS with a signature timestamp rather than a full CAdES-BES/-T. |

**Countermeasures in place:**
- RFC 3161 timestamps provide cryptographic non-repudiation of time
- Optional CMS/CAdES signatures provide signer non-repudiation
- `ILogger` integration for operation tracing

### I — Information Disclosure

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|------------|--------|-------|---------|------------|
| I-1 | Data hash in logs | SHA-256 hash of timestamped data is logged at Information level and returned in results | 2 (Low) | 1 (Low) | 2 | V14 Data Protection | Hash is a one-way function — it does not reveal original data content. Standard practice for timestamping workflows. |
| I-2 | File paths in CLI output | Full file system paths are printed to console | 2 (Low) | 1 (Low) | 2 | V14 Data Protection | CLI output is local to the user's terminal. Expected behavior for a CLI tool. |
| I-3 | Exception messages expose internals | `TimestampAuthorityException` includes HTTP status codes; `CryptographicException` messages forwarded to callers | 2 (Low) | 1 (Low) | 2 | V16 Security Logging & Error Handling | Exception details help developers diagnose issues. Library consumers control whether exceptions reach end users. |
| I-4 | Signing certificate in memory | `X509Certificate2` with private key held in memory (unprotected) | 1 (Very Low) | 3 (High) | 3 | V11 Cryptography (key management — caller) | Standard .NET pattern. Callers should use secure certificate storage (Key Vault, DPAPI, etc.). Private key lifetime is caller's responsibility. |

**Countermeasures in place:**
- Only data hash (not raw data) is logged or sent to TSA
- Structured logging allows consumers to control log levels and sinks
- Custom exception hierarchy allows granular error handling

### D — Denial of Service

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|------------|--------|-------|---------|------------|
| D-1 | TSA unavailability | TSA server is down or rate-limits requests | 2 (Low) | 2 (Medium) | 4 | V13 Configuration / caller infra (retry, failover) | Configurable timeout (default 30s). `HttpRequestException` thrown on failure. Caller can retry or use alternate TSA. |
| D-2 | ZIP bomb in container | Malicious ASiC container with highly compressed entries causes memory exhaustion during verification or `GetContainerType` | 1 (Very Low) | 3 (High) | 3 | V5 File Handling | Data entries are size-validated (`ValidateEntrySize` against `MaxFileSize`, default 10 MB) before reading during verify/extract. **Residual:** metadata entries (mimetype, ASiCManifest, `.tst`, `.p7s`) are read without a size cap — expansion is bounded only by the deflate ratio (~1032:1). `GetContainerType` wraps parsing in a catch-all and returns `None` on malformed input. |
| D-3 | Large file processing | Very large input file(s) cause memory pressure. ASiC-E amplifies this with multiple files. | 2 (Low) | 2 (Medium) | 4 | V5 File Handling | **Mitigated.** Configurable `MaxFileSize` option (default 10 MB) rejects oversized files before processing; set to `null` to disable. Genuinely streaming paths exist for ASiC-S: `CreateToStreamAsync` hashes the payload in chunks and writes the container straight to the caller's stream (measured at ~316 KB allocated for a 64 MB payload), `ExtractToStreamAsync` copies a data file out without materialising it, and `Verify(Stream)` reads the container in place — computing ASiC-E manifest digests straight from the archive, so no ASiC-E data file is ever inflated. **Residual:** the ASiC-S verify path still populates `AsicVerifyResult.DataBytes`, so that profile's data file is materialised; ASiC-E creation and renewal remain `byte[]`-only. Note the earlier `CreateAsync(Stream, ...)` overload is *not* one of these — it copies to `byte[]` internally and is retained for compatibility. |
| D-4 | Unbounded timestamp chain growth | Repeated `RenewAsync` calls grow the container by one .tst entry each time | 1 (Very Low) | 1 (Low) | 1 | V5 File Handling | Each archive timestamp is small (~2-4 KB). Renewal is an explicit caller action, not automatic. Container size growth is negligible over typical renewal cycles (years). |

**Countermeasures in place:**
- Configurable HTTP timeout (default 30 seconds)
- Configurable per-file size limit (`MaxFileSize`, default 10 MB) enforced on creation and on data entries during verify/extract (`ValidateEntrySize`)
- Genuinely streaming create/verify/extract for ASiC-S (`CreateToStreamAsync`, `Verify(Stream)`, `ExtractToStreamAsync`); all three reject a non-seekable stream rather than buffering it in full
- Multiple well-known TSA URLs available as fallbacks
- `CancellationToken` support on async operations
- `GetContainerType` fails closed (`None`) on malformed containers

### E — Elevation of Privilege

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|------------|--------|-------|---------|------------|
| E-1 | Arbitrary file write via extract | Malicious ZIP entry name with path traversal sequences causes file overwrite outside output directory | 1 (Very Low) | 4 (Critical) | 4 | V5 File Handling | **Mitigated.** Same fix as T-1, plus the CLI's output-path containment check and the flattened-name collision check. Fixed in [#1](https://github.com/stevehansen/AsicSharp/issues/1), hardened in [#49](https://github.com/stevehansen/AsicSharp/issues/49). |
| E-2 | Signing certificate misuse | Compromised signing certificate used to create fraudulent signed containers | 1 (Very Low) | 3 (High) | 3 | V11 Cryptography (key management — caller) | Certificate management is the caller's responsibility. Library does not store or manage certificates. |

**Countermeasures in place:**
- Library runs with caller's privileges (no elevation)
- No network listeners or server components
- File system access limited to caller-specified paths
- ZIP entry names reduced to a safe leaf name on extraction; CLI `extract` checks containment

---

## Risk Summary

### High Priority Threats (Score >= 8)

None — all previously high-priority threats have been mitigated.

| ID | Threat | Original Score | Current Score | Status |
|----|--------|---------------|---------------|--------|
| **T-1** | ZIP path traversal on extract | 8 | 4 | Mitigated — leaf-name sanitization ([#1](https://github.com/stevehansen/AsicSharp/issues/1), [#49](https://github.com/stevehansen/AsicSharp/issues/49)) |
| **E-1** | Arbitrary file write via extract | 8 | 4 | Mitigated — same fix as T-1 |

### Residual Risks

| Risk | Severity | Rationale |
|------|----------|-----------|
| TSA operational security | Medium | Library trusts TSA certificate chain; TSA compromise is outside scope |
| SHA-1 backward compatibility | Low | Supported for legacy TSA tokens; SHA-256 is the default and recommended |
| HTTP transport for TSA | Low | Standard practice — RFC 3161 security relies on cryptographic signatures, not transport |
| Metadata ZIP entries not size-capped | Low | `MaxFileSize` guards data entries only; mimetype/manifest/timestamp/signature entries are read unbounded (deflate expansion ≤ ~1032:1 of container size). Relevant only when verifying untrusted containers in a memory-constrained service. |
| ASiC-E completeness does not affect the verdict (T-9) | Low | Unreferenced ZIP entries are now reported (`UnreferencedFileNames`, `Manifest completeness` step) and excluded from `ExtractAll`, but `IsValid` deliberately still ignores them so that containers legitimately carrying extra entries keep verifying. A caller whose policy is "every byte must be covered" has to enforce it on `UnreferencedFileNames`. |

---

## Security Controls Summary

| Category | Implementation |
|----------|---------------|
| **Cryptography** | SHA-256/384/512 via .NET APIs; RFC 3161 timestamp tokens with nonce replay protection; CMS/CAdES detached signatures; archive timestamp chain verification for renewal; strict digest algorithm identifier mapping (unrecognized OIDs/URIs rejected) |
| **Input Validation** | `ValidateFileName()` on creation (rejects path separators, `.`/`..`, `mimetype`, exact `META-INF`); `ValidateEntrySize()` on data entries during verify/extract; leaf-name sanitization on extraction; non-ZIP input reported as `InvalidAsicContainerException`; null/empty checks on all public APIs; file existence checks |
| **XML Processing** | `XDocument.Parse()` for ASiCManifest (safe defaults: no DTD, no external entities); digest verification per `DataObjectReference` |
| **Certificate Validation** | `Rfc3161TimestampToken.VerifySignatureForHash`; `SignedCms.CheckSignature` with chain validation |
| **Error Handling** | Custom exception hierarchy (`AsicTimestampException` → specific subtypes); structured logging; `GetContainerType` fails closed on malformed input |
| **Transport** | HttpClient with configurable timeout; TSA response validation independent of transport |
| **Build Security** | `TreatWarningsAsErrors`; `AnalysisLevel latest-recommended`; nullable enabled |
| **CI/CD** | Automated unit + integration tests; OIDC trusted publishing to NuGet (no API key secrets) |

---

## Review History

| Version | Date | Reviewer | Changes |
|---------|------|----------|---------|
| 1.0 | 2026-02-28 | Initial analysis | Initial STRIDE threat model |
| 1.1 | 2026-02-28 | Post-fix update | T-1/E-1 mitigated (path traversal fix); T-3 mitigated (nonce support implemented) |
| 1.2 | 2026-02-28 | ASiC-E support | Added T-5 (XXE/XML bomb), T-6 (manifest digest mismatch), updated D-3 for multi-file; added XML processing controls |
| 1.3 | 2026-02-28 | Timestamp renewal | Added T-7 (archive timestamp chain tampering), D-4 (unbounded chain growth); updated cryptography controls for chain verification |
| 1.4 | 2026-07-09 | GetContainerType / code quality review | Added T-8 (hash algorithm confusion — mitigated via [#7](https://github.com/stevehansen/AsicSharp/issues/7)/[#8](https://github.com/stevehansen/AsicSharp/issues/8)); updated D-2 for `ValidateEntrySize` and `GetContainerType`, noted metadata entry size-cap residual; backfilled ASVS 5.0 control column for all threats |
| 1.5 | 2026-07-31 | Domain documentation pass | Corrected T-7: chain order was derived from the entry name, inverting the chain — every renewed container failed verification and repeat renewals forked off the original token; fixed and pinned by three unit facts plus a renewal integration test. Added T-9 (unlisted ASiC-E data file verifies as valid, open — [#25](https://github.com/stevehansen/AsicSharp/issues/25)) and its residual-risk row; qualified the ASiC-E digest countermeasure accordingly |
| 1.6 | 2026-08-27 | ASiC-E completeness pass | T-9 partially mitigated: added the informational `Manifest completeness` verification step and `AsicVerifyResult.UnreferencedFileNames`, and restricted both `Extract` and `ExtractAll` to manifest-referenced files for ASiC-E, closing the verify-then-extract exposure — `Extract` picked the first entry in attacker-chosen ZIP order. Impact lowered High → Medium (score 6 → 4); residual-risk row rewritten to record that `IsValid` still ignores completeness by design |
| 1.7 | 2026-08-27 | Stream overloads | Corrected D-3, whose mitigation credited a `CreateAsync(Stream, ...)` overload that copies to `byte[]` internally. Added the genuinely streaming `CreateToStreamAsync` / `Verify(Stream)` / `ExtractToStreamAsync` paths and recorded the remaining residual (ASiC-S `DataBytes`, ASiC-E create and renewal). All three refuse a non-seekable stream, so an unknown-length input is never buffered without bound |
| 1.8 | 2026-12-05 | External review (Antigravity) follow-up | Added T-10 (duplicate ZIP entry shadowing — mitigated) and R-3 (signature timestamp covered the data, not the signature — mitigated, CAdES-BES residual). Re-checked T-4: a forged TSA signature is rejected by `ProcessResponse` itself, now pinned by an offline test against an in-memory signing TSA. |
| 1.9 | 2026-12-05 | Container edge cases | Hardened T-1/E-1 ([#49](https://github.com/stevehansen/AsicSharp/issues/49)): `.`/`..` and backslash paths refused or reduced on every OS, flattened-name collisions refused by `ExtractAll`, CLI output-path containment check. Directory entries no longer count as data files ([#54](https://github.com/stevehansen/AsicSharp/issues/54)). |

---

## References

- [ETSI EN 319 162-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31916201/) — ASiC Baseline Profile (ASiC-S)
- [ETSI EN 319 162-2](https://www.etsi.org/deliver/etsi_en/319100_319199/31916202/) — ASiC Extended Profile (ASiC-E)
- [ETSI TS 102 918](https://www.etsi.org/deliver/etsi_ts/102900_102999/102918/) — ASiCManifest XML Schema
- [RFC 3161](https://datatracker.ietf.org/doc/html/rfc3161) — Internet X.509 PKI Time-Stamp Protocol
- [RFC 5652](https://datatracker.ietf.org/doc/html/rfc5652) — Cryptographic Message Syntax (CMS)
- [OWASP STRIDE](https://owasp.org/www-community/Threat_Modeling_Process) — Threat Modeling Methodology
- [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/) — Application Security Verification Standard (control citations)
- [EU eIDAS Regulation](https://digital-strategy.ec.europa.eu/en/policies/eidas-regulation) — Electronic Identification and Trust Services
