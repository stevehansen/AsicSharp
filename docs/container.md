# Container

The ASiC container itself — what a conformant ZIP looks like, how ASiC-S and ASiC-E differ, and how files get in and out of one.

**Status:** current as of the domain-priming pass (2026-07-31) · **Governing issues:** [#3](https://github.com/stevehansen/AsicSharp/issues/3) (ASiC-E support), [#7](https://github.com/stevehansen/AsicSharp/issues/7) (`GetContainerType`), [#1](https://github.com/stevehansen/AsicSharp/issues/1) (Zip Slip), [#9](https://github.com/stevehansen/AsicSharp/issues/9) (open — `FileNames` on the create result)
**Priming skill:** [`.claude/skills/container/SKILL.md`](../.claude/skills/container/SKILL.md)

## What it is

Everything about the container as a *structure*: the ETSI-mandated ZIP layout, the two profiles (ASiC-S = one data file, ASiC-E = many + a manifest), building the `ASiCManifest.xml`, reading files back out, and probing an unknown byte array for its format. It also owns the optional CAdES `signature.p7s` entry, because what that signature covers is a per-profile structural rule.

It is **not** the TSA conversation (→ [`timestamping.md`](timestamping.md)), **not** the step-by-step integrity verdict (→ [`verification.md`](verification.md)), and **not** the archive-timestamp chain (→ [`renewal.md`](renewal.md)).

## Core entities & relationships

```
Container (ZIP)
├── mimetype                      # first entry, uncompressed — declares the profile
├── <data file>…                  # one (ASiC-S) or many (ASiC-E)
└── META-INF/
    ├── ASiCManifest.xml          # ASiC-E only — one DataObjectReference per data file
    ├── timestamp.tst             # the original timestamp token
    ├── timestamp-NNN.tst         # archive timestamps, added by renewal
    ├── README.txt                # human-readable explainer
    └── signature.p7s             # optional detached CAdES signature
```

In ASiC-S the token covers the data file directly. In ASiC-E it covers **the manifest**, and the manifest carries a hash per data file — so a data file's proof of existence runs through the manifest, never straight to the token.

Entry names, MIME types and the ETSI namespace are all in [`src/AsicSharp/Services/AsicConstants.cs`](../src/AsicSharp/Services/AsicConstants.cs); don't re-spell them as literals.

## Invariants & rules

- **`mimetype` is the first ZIP entry, stored `CompressionLevel.NoCompression`, UTF-8 without BOM.** ETSI EN 319 162-1 requires it so consumers can sniff the profile at a fixed offset without inflating anything. Owned by `BuildContainer` / `BuildExtendedContainer` in [`AsicService.cs`](../src/AsicSharp/Services/AsicService.cs). **Enforced on write only** — this library's own `Verify` fetches the entry by name and never checks its position or compression, so a non-conformant container built elsewhere still passes here.
- **An ASiC-E timestamp covers the manifest, never a data file.** Change how `BuildAsicManifest` serializes (encoding, declaration, attribute order, element order) and you change the bytes that were timestamped — every previously issued container's manifest hash still has to reproduce, so treat the serialization as frozen.
- **`DigestMethod` / `DigestValue` live in the XML-DSig namespace** (`http://www.w3.org/2000/09/xmldsig#`, bound to `ds:`), as the ETSI TS 102 918 schema imports them — not in the ASiC namespace of their parent `DataObjectReference`. Containers written before this fix put them in the ASiC namespace; `VerifyExtended` reads either (`DigestElement`), so those still verify. Verification hashes the manifest bytes stored in the container, never a re-serialization, which is why changing the writer did not break old containers.
- **The digest algorithm crosses the manifest boundary as an XML URI**, mapped by `HashAlgorithmToXmlUri` / `XmlUriToHashAlgorithmName`. Both mappings are closed sets that **throw** on anything unrecognized — deliberately, so an unknown algorithm can never be silently treated as agreement.
- **A data file may not be named `mimetype`, may not be exactly `META-INF`, and may not contain a path separator.** `ValidateFileName`, create-side only. `META-INF`-*prefixed* names like `META-INFO.txt` are legal and asserted to be.
- **ASiC-E rejects duplicate file names case-insensitively** before any hashing happens — the manifest keys on name, so two entries differing only in case would produce an ambiguous reference.
- **No two ZIP entries may share a name, compared case-insensitively.** Lookups see only the first; extraction would write both, the second over the first. `FindAmbiguousEntry` fails `Verify`'s `Container structure` step and makes every extract API throw `InvalidAsicContainerException` ([`STRIDE.md`](../STRIDE.md) T-10).
- **Extraction reduces every entry name to its last path segment (`SafeExtractName`).** Zip Slip defence ([#1](https://github.com/stevehansen/AsicSharp/issues/1), [#49](https://github.com/stevehansen/AsicSharp/issues/49)): it splits on both `/` and `\` on every OS (`Path.GetFileName` ignores `\` on Linux) and refuses empty, `.` and `..` with `InvalidAsicContainerException`. `ValidateFileName` refuses `.` and `..` on create too. Applies to `Extract`, `ExtractAll` and `ExtractToStreamAsync`.
- **`ExtractAll` refuses two entries that flatten to one name** (case-insensitive, e.g. `a/report.pdf` and `b/report.pdf`) — writing both would silently overwrite the first. The CLI's `extract` additionally refuses, before writing anything, any returned name that is empty, `.`, `..` or contains a separator — so every file lands directly in the target folder, a drive or filesystem root included.
- **Directory entries (a name ending in `/` or `\`) are never data** (`IsDataEntry`, [#54](https://github.com/stevehansen/AsicSharp/issues/54)): they are skipped by extraction, ASiC-S data-file selection and ASiC-E completeness.
- **Non-ZIP input throws `InvalidAsicContainerException`** from every read API (`OpenZip` maps `InvalidDataException`, [#51](https://github.com/stevehansen/AsicSharp/issues/51)), so catching `AsicTimestampException` is enough; `Verify` still reports it as a failed result.
- **`CreateToStreamAsync` over a seekable output writes the same plain local headers as the `byte[]` path** — `CountingStream` forwards seeking, so `ZipArchive` back-patches sizes and `mimetype` carries no data descriptor ([#50](https://github.com/stevehansen/AsicSharp/issues/50)). A forward-only output forces data descriptors on every entry, `mimetype` included; pass a seekable output when ETSI's fixed `mimetype` header matters. The first-pass hash is async and honours cancellation.
- **`MaxFileSize` guards data files and data entries only.** Enforced on create (`ValidateFileSize`) and per entry on read (`ValidateEntrySize`). Metadata entries — mimetype, manifest, tokens, signature — are read unbounded; that residual risk is tracked in [`STRIDE.md`](../STRIDE.md).
- **The CAdES signature covers different bytes per profile:** the data file in ASiC-S, the **manifest** in ASiC-E. Same entry name, same code path, different subject — `CreateCmsSignatureAsync` is handed `data` in one and `manifestBytes` in the other. Its digest follows `HashAlgorithm`, and its `id-aa-signatureTimeStampToken` comes from a **second TSA call over the signature value** (RFC 3161 Appendix A), so a signing create makes two TSA requests. No `signing-certificate-v2` attribute yet, so it is CMS + signature timestamp rather than full CAdES-BES ([`STRIDE.md`](../STRIDE.md) R-3).
- **`GetContainerType` never throws.** Unreadable bytes, absent mimetype, unrecognized mimetype all return `AsicContainerType.None`. It is a probe, not a validation.
- **`META-INF/README.txt` is a const string in `AsicService`** and tests assert its content. Editing it is a deliberate, test-breaking act; keep the two variants (simple/extended) in step with what the container actually holds.

## Key files

| File | Role |
|---|---|
| [`src/AsicSharp/Services/AsicService.cs`](../src/AsicSharp/Services/AsicService.cs) | `BuildContainer`, `BuildExtendedContainer`, `BuildAsicManifest`, `FindDataEntr*`, `Extract`, `ExtractAll`, `GetContainerType`, `ValidateFileName`, `ValidateEntrySize`, the README consts |
| [`src/AsicSharp/Services/AsicConstants.cs`](../src/AsicSharp/Services/AsicConstants.cs) | Entry names, MIME types, extensions, ETSI namespace |
| [`src/AsicSharp/Models/AsicContainerType.cs`](../src/AsicSharp/Models/AsicContainerType.cs) | `None` / `Simple` / `Extended` |
| [`src/AsicSharp/Configuration/AsicTimestampOptions.cs`](../src/AsicSharp/Configuration/AsicTimestampOptions.cs) | `MaxFileSize`, `SigningCertificate`, `HashAlgorithm` |
| [`src/AsicSharp.Cli/Program.cs`](../src/AsicSharp.Cli/Program.cs) | `stamp` picks the profile purely from argument count; `extract` writes into a directory |

## Streaming paths

`CreateToStreamAsync(data, fileName, output)` and `ExtractToStreamAsync(container, output)` build and unpack an ASiC-S container without materialising either the payload or the container: the payload is hashed in chunks, then copied straight into the ZIP entry. A `CountingStream` wrapper reports `BytesWritten` so the caller learns the container's size without the output needing to seek. `AsicStreamCreateResult` is `AsicCreateResult` minus `ContainerBytes` — there are no container bytes to return, which is the point.

Both refuse a **non-seekable** stream. Create needs to read the payload twice (hash pass, then copy pass) because the TSA must see the hash before the first byte is written; read needs seek because `ZipArchive` does not fail on a forward-only stream, it silently buffers the whole thing. Refusing is the honest option — the `byte[]` overloads are the documented fallback.

ASiC-E creation and renewal stay `byte[]`-only, and the three `byte[]`/file overloads are unchanged.

## Gotchas

- **`Extract` on an ASiC-E container silently returns only the first *manifest-referenced* data file.** It takes the first entry `FindCoveredDataEntries` yields, in ZIP order. Asserted by `Extract_OnAsicEContainer_ShouldReturnFirstDataFile` — it's intended, not a bug, but it's a trap. Use `ExtractAll` for anything that might be ASiC-E. The manifest filter matters because ZIP order is chosen by whoever wrote the ZIP: before it existed, an entry placed ahead of the real one made `Extract` hand back uncovered bytes, which `Extract_AsicE_ShouldReturnAManifestReferencedFile_NotWhicheverIsFirstInTheZip` now pins.
- **Both extract APIs filter ASiC-E through the manifest, but ASiC-S through the ZIP.** `Extract` and `ExtractAll` share one helper, `FindCoveredDataEntries`, so for ASiC-E they return only files the ASiCManifest references and can no longer hand out bytes the proof of existence never covered; the unreferenced names surface on `AsicVerifyResult.UnreferencedFileNames` instead. A container whose manifest is unparseable falls back to every data entry — an unreadable manifest is `Verify`'s problem to report, and returning nothing would be worse. ASiC-S has no manifest, so nothing is filtered there. Partially mitigated — [`STRIDE.md`](../STRIDE.md) T-9, [#25](https://github.com/stevehansen/AsicSharp/issues/25); also see [`verification.md`](verification.md).
- **Nothing enforces "exactly one data file" for ASiC-S on read.** A ZIP with three data files and an `asic-s` mimetype verifies against whichever one comes first.
- **The `.asics` / `.asice` extension is a CLI default only.** No code reads it; format detection is mimetype-then-manifest. Don't infer the profile from a path.
- **A manifest present with no `mimetype` at all reports `Extended`** (asserted). Manifest presence outranks a missing or wrong mimetype — for both `GetContainerType` and `Verify`'s routing, including an `asic-s` mimetype beside a manifest (`GetContainerType_AsicSMimetypeWithManifest_ShouldAgreeWithVerify`).
- **ASiC-E data files are stored under their raw name and read back under the raw manifest URI.** `AsicVerifyResult.FileNames` is unsanitized manifest text on the ASiC-E path, while the ASiC-S path passes it through `Path.GetFileName`. Sanitize before you touch the filesystem — the CLI's `extract` goes through `ExtractAll`, which does; a caller reading `FileNames` directly gets no such help.
- **`CreateToStreamAsync` refuses a configured `SigningCertificate`** with `NotSupportedException`. A CAdES signature is a `ContentInfo` over the whole payload and has no streaming form, so honouring the option would buffer exactly the bytes this overload exists not to buffer. The `byte[]` path still signs.
- **The three container builders must not drift.** `BuildContainer`, `BuildExtendedContainer` and `CreateToStreamAsync` all write entries through `WriteMimeTypeEntry` / `WriteBytesEntry` / `WriteTextEntry`, so entry names, order and compression levels live in one place. `CreateToStreamAsync_ShouldWriteTheSameContainerAsTheBufferingOverload` compares the two ASiC-S containers entry by entry.
- **`AsicCreateResult.DataHash` means different things per profile:** the data file's hash for ASiC-S, the *manifest's* hash for ASiC-E. Same property, different subject — which is why `FileHashes` exists ([#9](https://github.com/stevehansen/AsicSharp/issues/9)): it is per-file on both profiles, so a caller recording proof per file never has to branch. `asicts stamp` labels the ASiC-E value "Manifest" rather than "Hash" for the same reason.
- **`AsicCreateResult.FileNames` and `FileHashes` are populated on both create profiles but null after a renewal**, which adds a token and touches no data file. The ASiC-E hashes are the very digests `BuildAsicManifest` wrote — it reports them through an `out` parameter rather than having the caller recompute, so the two can never drift.

## Executable references

- [`tests/AsicSharp.Tests/AsicServiceTests.cs`](../tests/AsicSharp.Tests/AsicServiceTests.cs) — 64 facts, **the authority on container structure**: mimetype ordering and compression, README presence, manifest digests matching file content (`CreateExtendedAsync_ManifestDigestsShouldMatchFileContent`), name validation, `MaxFileSize` on every entry point, all seven `GetContainerType_*` cases, and Zip Slip sanitization.
- [`tests/AsicSharp.Tests/IntegrationTests.cs`](../tests/AsicSharp.Tests/IntegrationTests.cs) — 5 facts, `Category=Integration`, real TSA. The only place a container round-trips through a genuine token.
- **Coverage limit that matters here:** unit tests substitute `ITsaClient` and feed a non-DER placeholder token (`CreateFakeTimestampToken` returns plain UTF-8), so nothing in the 64 facts decodes a token. Structure and hashing are well pinned; anything downstream of `Rfc3161TimestampToken.TryDecode` is not.

## Links

- Glossary: [`UBIQUITOUS_LANGUAGE.md`](../UBIQUITOUS_LANGUAGE.md) § Container and contents, § Signing (optional)
- Threat model: [`STRIDE.md`](../STRIDE.md) — T-1/E-1 (Zip Slip), T-5 (XXE), T-6 (manifest digest), T-9 (ASiC-E completeness, partially mitigated), unbounded metadata entries
- Related domains: [`timestamping.md`](timestamping.md) (boundary: this domain stores the token, that one obtains it) · [`verification.md`](verification.md) (boundary: this domain defines the layout, that one judges it) · [`renewal.md`](renewal.md) (boundary: renewal adds `.tst` entries without rebuilding the ZIP)
- Priming skill: [`.claude/skills/container/SKILL.md`](../.claude/skills/container/SKILL.md)
