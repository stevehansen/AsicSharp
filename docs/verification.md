# Verification

Inspecting a container and reporting, check by check, whether its bytes are unaltered — and nothing more than that.

**Status:** current as of the ASiC-E completeness pass (2026-08-27) · **Governing issues:** none — foundational domain. [#5](https://github.com/stevehansen/AsicSharp/issues/5) expanded its test coverage.
**Priming skill:** [`.claude/skills/verification/SKILL.md`](../.claude/skills/verification/SKILL.md)

## What it is

The read path: open the ZIP, decide the profile, and run every integrity check as a named `VerificationStep` — mimetype, data file or manifest digests, token decode, TSA signature, hash linkage, optional CAdES signature. The verdict is the conjunction of all steps.

It is **not** a trust decision. Verification answers *"were these bytes altered?"*, never *"should I believe this TSA?"*. It is also **not** container construction (→ [`container.md`](container.md)), **not** the TSA conversation (→ [`timestamping.md`](timestamping.md)), and it *shares* the chain walk with [`renewal.md`](renewal.md), which owns the chain's shape — including the ordering rule the walk depends on.

## Core entities & relationships

```
Verify(bytes) ──▶ mimetype step ──▶ profile routing
                                    ├── ASiC-S: Verify        (data file → token₁)
                                    └── ASiC-E: VerifyExtended (per-file digests → manifest → token₁)
                                                       │
                                    both then walk token₂…tokenₙ (renewal chain)
                                                       │
                                    ──▶ AsicVerifyResult { IsValid, Steps[], Timestamp, …, TimestampChain? }
```

`VerifyTimestampToken` and `VerifyCmsSignature` are the two private primitives; `FailResult` is the early-exit shape. All in [`AsicService.cs`](../src/AsicSharp/Services/AsicService.cs); the result types are in [`Models/AsicResults.cs`](../src/AsicSharp/Models/AsicResults.cs).

## Invariants & rules

- **`Verify` reports, it does not throw.** Every failure — corrupt ZIP, missing entry, oversized entry, undecodable token, unrecognized algorithm OID — is caught and becomes a failed result. The *only* throws are `ArgumentException` for null/empty container bytes and `FileNotFoundException` from `VerifyFile`. Note this swallows `InvalidAsicContainerException` from `ValidateEntrySize`, which the extract path *does* throw.
- **`IsValid` is "every step passed", computed by `steps.All(s => s.Passed)`.** Therefore **adding a step adds a new way for containers that verify today to become invalid.** Treat any new step as a breaking change and reason about existing containers in the wild first.
- **A step may be deliberately informational — always `Passed = true` — to report a fact without moving the verdict.** `Manifest completeness` is the one such step: because `IsValid` is the conjunction of all steps, failing it would invalidate third-party ASiC-E containers that legitimately carry unreferenced ZIP entries. It reports through `AsicVerifyResult.UnreferencedFileNames` instead, and the caller decides whether an uncovered entry is disqualifying. If you add another always-passing step, say so here — a reader must not have to guess which steps can fail.
- **`Error` is the `"; "`-joined `Detail` of every failing step**, and null when valid. It is a diagnostic string, not a stable error code — don't parse it.
- **The hash algorithm used to verify comes from the token's own OID, never from options.** `OidToHashAlgorithmName` maps a closed set; anything else fails the `Timestamp token decode` step. This is what lets a SHA-512 container verify under default SHA-256 options — and `DataHash` is computed with that same algorithm, so `DataHash` and `HashAlgorithm` always describe one fact (falling back to options only when no token decoded).
- **A token must be exactly one DER value.** Bytes after the ContentInfo fail `Timestamp token decode`; a container must not carry bytes the TSA never signed.
- **The TSA signature step and the hash step are independent.** The signature is checked against the token's *own* message imprint, so modified data fails only `Data hash match` (or `Previous token hash match`) while `Timestamp signature` still passes. A failing signature step therefore always means the token itself was altered or forged.
- **A bad manifest reference fails only its own step.** An unknown `DigestMethod` URI or an oversized entry in ASiC-E becomes a failed `Data file: <uri>` step and verification continues with the next reference.
- **`DigestValue` is compared as decoded bytes**, so whitespace or line-wrapping in the base64 text (legal in `xs:base64Binary`) does not cause a mismatch.
- **No `X509Chain` is ever built for the TSA certificate.** A self-issued TSA yields `IsValid = true`. The certificate is handed to the caller so *they* can make the trust decision. Say "unaltered" or "cryptographically valid" in user-facing text — never "trusted".
- **The optional CAdES step is asymmetric to that rule:** `VerifyCmsSignature` calls `SignedCms.CheckSignature(verifySignatureOnly: false)`, which *does* perform chain validation. So one result object can carry a chain-validated signing certificate next to an entirely unvalidated TSA certificate. Never blur the two (glossary § "certificate").
- **In ASiC-E, a swapped data file fails at the manifest layer, not the token layer.** The token still verifies — its hash of the manifest is untouched. The per-file `Data file: <uri>` digest step is the check that catches it, which is exactly why the manifest bytes must stay frozen.
- **Duplicate ZIP entry names fail the very first step.** Two entries whose names match case-insensitively make `Container structure` fail and `Verify` return early — a lookup sees only the first copy while extraction writes both, so nothing after that step could be trusted to have checked the bytes a caller will get ([`STRIDE.md`](../STRIDE.md) T-10). This is a new way for a container to be invalid; no conformant container carries duplicates.
- **Profile routing: manifest presence outranks the mimetype.** A container whose mimetype says `asic-s` but which contains `META-INF/ASiCManifest.xml` is verified as ASiC-E. The mimetype step's own pass/fail is recorded independently, and `GetContainerType` routes the same way.
- **`Verify(Stream)` and `Verify(byte[])` must produce step-for-step identical results.** Both run one private `VerifyContainer(Func<ZipArchive>)`; the factory exists so a malformed container becomes a failed result from inside the same try block whichever overload was called. `Verify_StreamOverload_ShouldMatchTheByteArrayOverload` compares name, verdict and detail of every step.
- **ASiC-E manifest digests are computed straight from the archive** via `ComputeEntryHash`, so verifying an ASiC-E container never inflates a data file. Consequence: the `Data file: <uri>` step reports `entry.Length` — the ZIP's declared size — rather than the byte count actually read. Identical for any well-formed container; an entry whose central directory misstates its size fails its digest check anyway.
- **The ASiC-S path is deliberately not streaming.** It still reads the data file into `AsicVerifyResult.DataBytes`, which that profile's result contract promises. `Verify(Stream)` therefore avoids the container copy on both profiles, but avoids the data-file copy only on ASiC-E.
- **Step names and ordering are contract.** Tests assert them and the CLI's `verify -v` prints them verbatim as an audit trail. Renaming a step is a user-visible change.

## Key files

| File | Role |
|---|---|
| [`src/AsicSharp/Services/AsicService.cs`](../src/AsicSharp/Services/AsicService.cs) | `Verify`, `VerifyFile`, `VerifyExtended`, `VerifyTimestampToken`, `VerifyCmsSignature`, `FailResult`, `OidToHashAlgorithmName` |
| [`src/AsicSharp/Models/AsicResults.cs`](../src/AsicSharp/Models/AsicResults.cs) | `AsicVerifyResult`, `VerificationStep`, `TimestampChainEntry` |
| [`src/AsicSharp/Exceptions.cs`](../src/AsicSharp/Exceptions.cs) | `AsicVerificationException`, `InvalidAsicContainerException` |
| [`src/AsicSharp.Cli/Program.cs`](../src/AsicSharp.Cli/Program.cs) | `verify` — `-v` prints every step; exit code 1 when invalid |

## Gotchas

- **`DataBytes` is populated on the ASiC-S path only.** `VerifyExtended` never sets it, so it is null for a perfectly valid ASiC-E container. Use `ExtractAll` there.
- **ASiC-E completeness is reported, but does not affect `IsValid`.** Verification hashes only the manifest's `DataObjectReference` list, so a ZIP data entry the manifest never mentions is still never hashed. It *is* now named in `UnreferencedFileNames` and in the always-passing `Manifest completeness` step, and `ExtractAll` no longer returns it — but a container full of uncovered entries reports `IsValid = true`. If your policy is "every byte must be covered", enforce it on `UnreferencedFileNames` yourself. Partially mitigated — [`STRIDE.md`](../STRIDE.md) T-9, [#25](https://github.com/stevehansen/AsicSharp/issues/25).
- **`FileNames` and `UnreferencedFileNames` are disjoint, and neither is "everything in the ZIP".** The first is manifest references, the second is data ZIP entries with no reference; their union is the data entry set. `UnreferencedFileNames` is null — not empty — on the ASiC-S path, where completeness does not apply. Comparison with manifest URIs is `Ordinal`, matching `ZipArchive.GetEntry`, so a case-differing entry counts as unreferenced.
- **A container with no `.tst` at all is invalid via a single failed step**, not an exception — and `Timestamp` is then null while `IsValid` is false.
- **`FailResult` returns whatever steps were collected before the failure.** A short `Steps` list is normal on early exit; never treat its length as fixed.
- **Most unit tests never reach the token path.** They feed a non-DER placeholder (`CreateFakeTimestampToken` returns plain UTF-8), so `TryDecode` fails. Tests that need a real token use `TestTimestampAuthority`, an in-memory TSA (`CreateClient()` for a working `ITsaClient`, `IssueToken` for hand-crafted tokens).
- **`FileNames` is the resolved ZIP entry name on the ASiC-E path** (manifest URI, percent-decoded when the literal URI matches no entry) but `Path.GetFileName`-ed on the ASiC-S path. Unsanitized either way on ASiC-E — sanitize before touching the filesystem.

## Executable references

- [`tests/AsicSharp.Tests/AsicServiceTests.cs`](../tests/AsicSharp.Tests/AsicServiceTests.cs) — 64 facts total, ~25 named `Verify_*`, **the authority on the step model**: `Verify_MissingMimetypeEntry_ShouldReturnFailedMimeStep` and `_WrongMimetypeContent_*` settle that a bad mimetype is a *step*, not a throw; `Verify_ExceedingMaxFileSize_ShouldReturnInvalid` settles that the oversize exception is swallowed here; `Verify_WithEmptyBytes_ShouldThrow` settles the one genuine throw; the four `Verify_AsicE_*` facts settle tampered / missing / malformed manifest handling.
- **Completeness authority:** `Verify_AsicE_WithUnreferencedZipEntry_ShouldReportItWithoutFailing` settles that an injected entry adds no failing step (it compares the failed-step set against the untampered container, since a placeholder token fails the token steps either way); `Verify_AsicE_WhenEveryEntryIsReferenced_ShouldReportNoUnreferencedFileNames` settles empty-not-null; `Verify_AsicS_ShouldLeaveUnreferencedFileNamesNull` settles the ASiC-S null; `ExtractAll_AsicE_ShouldOmitUnreferencedZipEntries` and `Extract_AsicE_ShouldReturnAManifestReferencedFile_NotWhicheverIsFirstInTheZip` settle the extract filter on both APIs; `ExtractAll_AsicE_WithUnparseableManifest_ShouldReturnEveryDataEntry` pins the deliberate fallback together with the fact that `Verify` rejects such a container, so that coupling cannot break silently. `AsicService_AsicE_UnreferencedZipEntry_IsReportedButDoesNotInvalidate` is the only place `IsValid = true` under an injected entry is proven against a real token.
- [`tests/AsicSharp.Tests/IntegrationTests.cs`](../tests/AsicSharp.Tests/IntegrationTests.cs) — `AsicService_RoundTrip_CreateAndVerify` and `AsicService_TamperedData_ShouldFailVerification` are the **only** assertions that a real token's signature and hash linkage are actually checked. CI runs this job `continue-on-error: true`, so its failure does not break the build.
- **Real-token unit tests (in-memory TSA):** `Verify_TokenHashAlgorithmDiffersFromOptions_ShouldReportDataHashInTokenAlgorithm`, `Verify_TokenWithTrailingBytes_ShouldFailDecode`, `Verify_TokenWithUnknownHashAlgorithm_ShouldFailDecodeWithoutThrowing`, `Verify_ModifiedData_ShouldFailHashButKeepTsaSignatureValid`; manifest interop: `Verify_AsicE_LiteralUnencodedUri_ShouldStillResolve`, `Verify_AsicE_DigestValueWithWhitespace_ShouldMatch`.
- **Riskiest thinly-asserted behavior:** everything past `Rfc3161TimestampToken.TryDecode` on a genuine token — TSA signature validity, the data/manifest hash match, and chain links — rests entirely on the integration job, which CI allows to fail. That gap is what hid the chain-ordering defect (fixed 2026-07-31, see [`renewal.md`](renewal.md)) for as long as it existed. The ASiC-E per-file digest path has no real-token coverage at all.

## Links

- Glossary: [`UBIQUITOUS_LANGUAGE.md`](../UBIQUITOUS_LANGUAGE.md) § Verification — and its flagged ambiguities for *valid*, *signature*, *certificate*
- Threat model: [`STRIDE.md`](../STRIDE.md) — S-3 (revoked signing cert), T-6 (manifest digest), T-7 (chain tampering), T-9 (ASiC-E completeness, partially mitigated)
- Related domains: [`container.md`](container.md) (boundary: layout vs. verdict) · [`renewal.md`](renewal.md) (boundary: renewal owns the chain's shape, this domain owns the walk — the code is shared) · [`timestamping.md`](timestamping.md) (boundary: online acquisition vs. offline re-check)
- Priming skill: [`.claude/skills/verification/SKILL.md`](../.claude/skills/verification/SKILL.md)
