using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using AsicSharp.Configuration;
using AsicSharp.Models;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AsicSharp.Services;

/// <summary>
/// Service for creating and verifying ASiC-S (Associated Signature Containers).
/// </summary>
public interface IAsicService
{
    /// <summary>
    /// Create an ASiC-S container with an RFC 3161 timestamp for the given data.
    /// </summary>
    /// <param name="data">The data to timestamp.</param>
    /// <param name="fileName">The filename to use inside the container.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The result containing the container bytes and metadata.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="data"/> is null or empty, <paramref name="fileName"/> is empty, contains
    /// a path separator, or collides with a reserved entry name, or the data exceeds
    /// <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> CreateAsync(
        byte[] data,
        string fileName,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Create an ASiC-S container from a stream, buffering it into memory first.
    /// </summary>
    /// <param name="data">The data to timestamp. Read to its end from the current position.</param>
    /// <param name="fileName">The filename to use inside the container.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The result containing the container bytes and metadata.</returns>
    /// <exception cref="ArgumentException">
    /// The stream is empty, or <paramref name="fileName"/> is invalid, or the data exceeds
    /// <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    /// <remarks>
    /// This overload copies the stream into a byte array, so it saves the caller a read but not
    /// the memory. Use <see cref="CreateToStreamAsync"/> when the payload is large enough that
    /// holding it — and the finished container — in memory matters.
    /// </remarks>
    Task<AsicCreateResult> CreateAsync(
        Stream data,
        string fileName,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Create an ASiC-S container from a file on disk, using the file's own name inside it.
    /// </summary>
    /// <param name="filePath">Path to the file to timestamp.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The result containing the container bytes and metadata.</returns>
    /// <exception cref="FileNotFoundException">No file exists at <paramref name="filePath"/>.</exception>
    /// <exception cref="ArgumentException">
    /// The file is empty or exceeds <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> CreateFromFileAsync(
        string filePath,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Create an ASiC-S container, writing it straight to <paramref name="output"/> so that
    /// neither the payload nor the finished container is ever held in memory in full.
    /// </summary>
    /// <param name="data">
    /// The data to timestamp. Must be seekable: the hash has to reach the TSA before the first
    /// byte can be written, so the stream is read twice.
    /// </param>
    /// <param name="fileName">The filename to use inside the container.</param>
    /// <param name="output">The writable stream to write the container to. Need not be seekable.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The timestamp metadata and how many bytes were written.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="data"/> cannot seek or is empty, <paramref name="output"/> cannot be
    /// written, or <paramref name="fileName"/> is empty or contains a path separator.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// A signing certificate is configured. A CAdES signature has no streaming form, so adding
    /// one would buffer the whole payload — exactly what this overload exists to avoid.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicStreamCreateResult> CreateToStreamAsync(
        Stream data,
        string fileName,
        Stream output,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Verify an ASiC-S container and return detailed results.
    /// </summary>
    /// <param name="containerBytes">The raw ASiC-S container bytes.</param>
    /// <returns>
    /// Verification result with details. <see cref="AsicVerifyResult.IsValid"/> is true only when
    /// every <see cref="VerificationStep"/> passed; <see cref="AsicVerifyResult.Error"/> then
    /// joins the details of the failing steps.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="containerBytes"/> is null or empty.</exception>
    /// <remarks>
    /// Never throws for a malformed or tampered container — a corrupt ZIP, a missing entry or an
    /// undecodable token all come back as a failed result. Verification reports cryptographic
    /// integrity only: no <c>X509Chain</c> is built for the TSA certificate, so deciding whether
    /// to trust the issuing authority remains the caller's.
    /// </remarks>
    AsicVerifyResult Verify(byte[] containerBytes);

    /// <summary>
    /// Verify a container read directly from a stream, without copying it into a byte array.
    /// </summary>
    /// <param name="container">
    /// The container to verify. Must be seekable — a forward-only stream would be buffered in
    /// full by the ZIP reader, defeating the purpose.
    /// </param>
    /// <returns>Verification result with details. Never throws for an invalid container.</returns>
    /// <exception cref="ArgumentException"><paramref name="container"/> cannot seek.</exception>
    /// <remarks>
    /// For ASiC-E no data file is materialised: each manifest digest is computed straight from
    /// the archive. For ASiC-S the data file is still read into
    /// <see cref="AsicVerifyResult.DataBytes"/>, which that profile's result contract promises.
    /// </remarks>
    AsicVerifyResult Verify(Stream container);

    /// <summary>
    /// Extract the container's data file straight to <paramref name="output"/>, without holding
    /// either the container or the file in memory.
    /// </summary>
    /// <param name="container">The container to read. Must be seekable.</param>
    /// <param name="output">The writable stream to write the data file to.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The sanitized name of the data file that was written.</returns>
    /// <exception cref="ArgumentException">
    /// <paramref name="container"/> cannot seek or <paramref name="output"/> cannot be written.
    /// </exception>
    /// <exception cref="InvalidAsicContainerException">
    /// The container holds no data file whose proof of existence covers it, the entry name is
    /// unusable, or the entry exceeds <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <remarks>
    /// For ASiC-E this writes the first ASiCManifest-referenced data file, mirroring
    /// <see cref="Extract"/>. Use <see cref="ExtractAll"/> when there may be several.
    /// </remarks>
    Task<string> ExtractToStreamAsync(
        Stream container,
        Stream output,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Verify a container read from a file on disk.
    /// </summary>
    /// <param name="filePath">Path to the container file.</param>
    /// <returns>Verification result with details, exactly as <see cref="Verify(byte[])"/> reports it.</returns>
    /// <exception cref="FileNotFoundException">No file exists at <paramref name="filePath"/>.</exception>
    /// <exception cref="ArgumentException">The file is empty.</exception>
    AsicVerifyResult VerifyFile(string filePath);

    /// <summary>
    /// Extract the original data from an ASiC-S container without verification.
    /// </summary>
    /// <param name="containerBytes">The raw ASiC-S container bytes.</param>
    /// <returns>The sanitized file name and the data bytes.</returns>
    /// <exception cref="InvalidAsicContainerException">
    /// The container is not a readable ZIP, holds no data file covered by a proof of existence,
    /// the entry name is unusable, or the entry exceeds
    /// <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <remarks>
    /// On an ASiC-E container this returns only the first ASiCManifest-referenced data file — use
    /// <see cref="ExtractAll"/> whenever the profile might be ASiC-E. Extraction does not verify;
    /// call <see cref="Verify(byte[])"/> if the bytes need to be proven unaltered.
    /// </remarks>
    (string FileName, byte[] Data) Extract(byte[] containerBytes);

    /// <summary>
    /// Create an ASiC-E (Extended) container with an RFC 3161 timestamp for multiple files.
    /// The timestamp covers an ASiCManifest XML that references all files.
    /// </summary>
    /// <param name="files">The files to include, each as a (FileName, Data) tuple.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>
    /// The result containing the container bytes and metadata. Note that
    /// <see cref="AsicCreateResult.DataHash"/> is the ASiCManifest's hash on this profile, not any
    /// file's — <see cref="AsicCreateResult.FileHashes"/> carries the per-file hashes.
    /// </returns>
    /// <exception cref="ArgumentNullException"><paramref name="files"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// The list is empty, a file name is empty or duplicated or contains a path separator, a
    /// file's data is empty, or a file exceeds
    /// <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> CreateExtendedAsync(
        IEnumerable<(string FileName, byte[] Data)> files,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Create an ASiC-E (Extended) container from files on disk, using each file's own name.
    /// </summary>
    /// <param name="filePaths">Paths to the files to include.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The result containing the container bytes and metadata.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="filePaths"/> is null.</exception>
    /// <exception cref="FileNotFoundException">One of the paths does not exist.</exception>
    /// <exception cref="ArgumentException">
    /// No paths were given, two paths share a file name, or a file is empty or exceeds
    /// <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> CreateExtendedFromFilesAsync(
        IEnumerable<string> filePaths,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Extract all data files from an ASiC container (works for both ASiC-S and ASiC-E).
    /// </summary>
    /// <param name="containerBytes">The raw ASiC container bytes.</param>
    /// <returns>
    /// One (FileName, Data) tuple per data file. On ASiC-E only ASiCManifest-referenced files are
    /// returned, so a ZIP entry no proof of existence covers is never handed back;
    /// <see cref="AsicVerifyResult.UnreferencedFileNames"/> reports those instead.
    /// </returns>
    /// <exception cref="InvalidAsicContainerException">
    /// The container is not a readable ZIP, holds no covered data file, an entry name is unusable,
    /// or an entry exceeds <see cref="Configuration.AsicTimestampOptions.MaxFileSize"/>.
    /// </exception>
    IReadOnlyList<(string FileName, byte[] Data)> ExtractAll(byte[] containerBytes);

    /// <summary>
    /// Renew the timestamp on an existing ASiC container by adding an archive timestamp
    /// that covers the most recent timestamp token. Per ETSI EN 319 162-1 §5.4.
    /// </summary>
    /// <param name="containerBytes">The raw ASiC container bytes.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>
    /// The result containing the updated container bytes and metadata. On a renewal
    /// <see cref="AsicCreateResult.DataHash"/> is the hash of the previous *token*, not of any
    /// data, and <see cref="AsicCreateResult.FileNames"/> and
    /// <see cref="AsicCreateResult.FileHashes"/> are null — renewal touches no data file.
    /// </returns>
    /// <exception cref="ArgumentException"><paramref name="containerBytes"/> is null or empty.</exception>
    /// <exception cref="InvalidAsicContainerException">
    /// The container is not a readable ZIP or carries no timestamp token to renew.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> RenewAsync(byte[] containerBytes, CancellationToken cancellationToken = default);

    /// <summary>
    /// Renew the timestamp on an existing ASiC container read from a stream.
    /// </summary>
    /// <param name="container">The container to renew. Read to its end from the current position.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The result containing the updated container bytes and metadata.</returns>
    /// <exception cref="ArgumentException">The stream is empty.</exception>
    /// <exception cref="InvalidAsicContainerException">
    /// The container is not a readable ZIP or carries no timestamp token to renew.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> RenewAsync(Stream container, CancellationToken cancellationToken = default);

    /// <summary>
    /// Renew the timestamp on an existing ASiC container file, rewriting it in place.
    /// </summary>
    /// <param name="filePath">Path to the container file. Overwritten with the renewed container.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The result containing the updated container bytes and metadata.</returns>
    /// <exception cref="FileNotFoundException">No file exists at <paramref name="filePath"/>.</exception>
    /// <exception cref="InvalidAsicContainerException">
    /// The file is not a readable ZIP or carries no timestamp token to renew.
    /// </exception>
    /// <exception cref="TimestampAuthorityException">Every configured TSA URL failed.</exception>
    Task<AsicCreateResult> RenewFileAsync(string filePath, CancellationToken cancellationToken = default);

    /// <summary>
    /// Determine the container type (ASiC-S, ASiC-E, or not a recognized container).
    /// This is a lightweight check that does not perform full verification.
    /// </summary>
    /// <param name="containerBytes">The raw container bytes.</param>
    /// <returns>
    /// The detected container type, or <see cref="AsicContainerType.None"/> for anything this
    /// library does not recognize.
    /// </returns>
    /// <remarks>
    /// Never throws: null, empty and malformed input all return
    /// <see cref="AsicContainerType.None"/>. Detection is by mimetype and then ASiCManifest
    /// presence — never by file extension — and manifest presence outranks a wrong mimetype.
    /// </remarks>
    AsicContainerType GetContainerType(byte[] containerBytes);
}

/// <summary>
/// Default implementation of <see cref="IAsicService"/>.
/// Creates ETSI EN 319 162 compliant ASiC-S containers.
/// </summary>
public sealed class AsicService : IAsicService
{
    private readonly ITsaClient _tsaClient;
    private readonly AsicTimestampOptions _options;
    private readonly ILogger<AsicService> _logger;

    [ActivatorUtilitiesConstructor]
    public AsicService(
        ITsaClient tsaClient,
        IOptions<AsicTimestampOptions> options,
        ILogger<AsicService>? logger = null)
    {
        _tsaClient = tsaClient ?? throw new ArgumentNullException(nameof(tsaClient));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? NullLogger<AsicService>.Instance;
    }

    /// <summary>
    /// Create an AsicService without DI, for standalone usage.
    /// </summary>
    public AsicService(ITsaClient tsaClient, AsicTimestampOptions options)
        : this(tsaClient, Options.Create(options), null) { }

    public async Task<AsicCreateResult> CreateAsync(
        byte[] data,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        if (data == null || data.Length == 0)
            throw new ArgumentException("Data cannot be null or empty.", nameof(data));
        if (string.IsNullOrWhiteSpace(fileName))
            throw new ArgumentException("File name cannot be null or empty.", nameof(fileName));

        ValidateFileName(fileName);
        ValidateFileSize(fileName, data.Length);

        _logger.LogDebug("Creating ASiC-S container for {FileName} ({Size} bytes)", fileName, data.Length);

        // Compute hash
        var hash = ComputeHash(data, _options.HashAlgorithm);
        var hashHex = ToHexString(hash);

        // Get timestamp token from TSA
        var tsResult = await _tsaClient.RequestTimestampAsync(
            hash, _options.HashAlgorithm, cancellationToken);

        // Optionally create a CMS signature if a signing cert is configured
        byte[]? signatureBytes = null;
        if (_options.SigningCertificate != null)
        {
            signatureBytes = await CreateCmsSignatureAsync(data, _options.SigningCertificate, cancellationToken);
        }

        // Build the ASiC-S container
        var containerBytes = BuildContainer(data, fileName, tsResult.TokenBytes, signatureBytes);

        _logger.LogInformation(
            "Created ASiC-S container: {FileName}, {Size} bytes, timestamp {Timestamp:O}",
            fileName, containerBytes.Length, tsResult.Timestamp);

        return new AsicCreateResult
        {
            ContainerBytes = containerBytes,
            Timestamp = tsResult.Timestamp,
            HashAlgorithm = _options.HashAlgorithm.Name!,
            DataHash = hashHex,
            TimestampAuthorityUrl = tsResult.TimestampAuthorityUrl ?? _options.TimestampAuthorityUrl,
            FileNames = [fileName],
            FileHashes = new Dictionary<string, string>(1, StringComparer.Ordinal) { [fileName] = hashHex }
        };
    }

    public async Task<AsicStreamCreateResult> CreateToStreamAsync(
        Stream data,
        string fileName,
        Stream output,
        CancellationToken cancellationToken = default)
    {
        RequireSeekable(data, nameof(data));
        RequireWritable(output, nameof(output));
        if (string.IsNullOrWhiteSpace(fileName))
            throw new ArgumentException("File name cannot be null or empty.", nameof(fileName));

        // A CAdES signature is built from a ContentInfo over the whole payload and has no
        // streaming form, so honouring the option here would silently buffer the very bytes
        // this overload exists to avoid buffering.
        if (_options.SigningCertificate != null)
            throw new NotSupportedException(
                "CreateToStreamAsync cannot add a CAdES signature, which requires the whole data in memory. " +
                "Clear AsicTimestampOptions.SigningCertificate or use the byte[] overload.");

        ValidateFileName(fileName);

        var dataStart = data.Position;
        var dataLength = data.Length - dataStart;
        if (dataLength <= 0)
            throw new ArgumentException("Data stream is empty.", nameof(data));

        ValidateFileSize(fileName, dataLength);

        _logger.LogDebug(
            "Creating ASiC-S container for {FileName} ({Size} bytes) via streams", fileName, dataLength);

        // First pass hashes the payload in chunks; the second writes it into the ZIP. That is
        // why the input must seek: the TSA needs the hash before any byte can be written.
        var hash = await AsicCrypto.ComputeHashAsync(data, _options.HashAlgorithm, cancellationToken);
        var hashHex = ToHexString(hash);

        var tsResult = await _tsaClient.RequestTimestampAsync(
            hash, _options.HashAlgorithm, cancellationToken);

        data.Seek(dataStart, SeekOrigin.Begin);

        // Over a seekable output ZipArchive back-patches each local header, so mimetype gets
        // the plain fixed header ETSI expects. A forward-only output forces data descriptors
        // (general-purpose bit 3) on every entry; nothing can avoid that without seeking.
        var counting = new CountingStream(output);
        using (var zip = new ZipArchive(counting, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteMimeTypeEntry(zip, AsicConstants.MimeType);

            var dataEntry = zip.CreateEntry(fileName, CompressionLevel.Optimal);
            using (var entryStream = dataEntry.Open())
            {
                await data.CopyToAsync(entryStream, StreamCopyBufferSize, cancellationToken);
            }

            WriteBytesEntry(zip, AsicConstants.TimestampEntryPath, tsResult.TokenBytes);
            WriteTextEntry(zip, AsicConstants.ReadmeEntryPath, ReadmeContentSimple);
        }

        _logger.LogInformation(
            "Created ASiC-S container: {FileName}, {Size} bytes written, timestamp {Timestamp:O}",
            fileName, counting.BytesWritten, tsResult.Timestamp);

        return new AsicStreamCreateResult
        {
            Timestamp = tsResult.Timestamp,
            HashAlgorithm = _options.HashAlgorithm.Name!,
            DataHash = hashHex,
            TimestampAuthorityUrl = tsResult.TimestampAuthorityUrl ?? _options.TimestampAuthorityUrl,
            BytesWritten = counting.BytesWritten,
            FileNames = [fileName],
            FileHashes = new Dictionary<string, string>(1, StringComparer.Ordinal) { [fileName] = hashHex }
        };
    }

    public async Task<string> ExtractToStreamAsync(
        Stream container,
        Stream output,
        CancellationToken cancellationToken = default)
    {
        RequireSeekable(container, nameof(container));
        RequireWritable(output, nameof(output));

        using var zip = OpenZip(container, leaveOpen: true);
        var dataEntry = FindCoveredDataEntries(zip).FirstOrDefault()
            ?? throw new InvalidAsicContainerException("No data file found in container.");

        var fileName = SafeExtractName(dataEntry);
        ValidateEntrySize(dataEntry);

        using var entryStream = dataEntry.Open();
        await entryStream.CopyToAsync(output, StreamCopyBufferSize, cancellationToken);

        return fileName;
    }

    public async Task<AsicCreateResult> CreateAsync(
        Stream data,
        string fileName,
        CancellationToken cancellationToken = default)
    {
        _ = data ?? throw new ArgumentNullException(nameof(data));

        using var ms = new MemoryStream();
        await data.CopyToAsync(ms, 81920, cancellationToken);
        return await CreateAsync(ms.ToArray(), fileName, cancellationToken);
    }

    public async Task<AsicCreateResult> CreateFromFileAsync(
        string filePath,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(filePath))
            throw new FileNotFoundException("File not found.", filePath);

#if NET8_0_OR_GREATER
        var data = await File.ReadAllBytesAsync(filePath, cancellationToken);
#else
        var data = File.ReadAllBytes(filePath);
#endif
        var fileName = Path.GetFileName(filePath);
        return await CreateAsync(data, fileName, cancellationToken);
    }

    public AsicVerifyResult Verify(byte[] containerBytes)
    {
        if (containerBytes == null || containerBytes.Length == 0)
            throw new ArgumentException("Container bytes cannot be null or empty.", nameof(containerBytes));

        return VerifyContainer(() => OpenZip(containerBytes));
    }

    public AsicVerifyResult Verify(Stream container)
    {
        RequireSeekable(container, nameof(container));

        return VerifyContainer(() => OpenZip(container, leaveOpen: true));
    }

    /// <summary>
    /// Runs every verification step over one container. The archive is opened through a
    /// factory so that a malformed container is reported as a failed result from inside the
    /// same try block, whichever overload the caller used.
    /// </summary>
    private AsicVerifyResult VerifyContainer(Func<ZipArchive> openArchive)
    {
        var steps = new List<VerificationStep>();

        try
        {
            // Step 1: Parse the ZIP
            using var zip = openArchive();

            var ambiguity = FindAmbiguousEntry(zip);
            if (ambiguity != null)
            {
                steps.Add(new VerificationStep { Name = "Container structure", Passed = false, Detail = ambiguity });
                return FailResult(ambiguity, steps);
            }

            steps.Add(new VerificationStep { Name = "Container structure", Passed = true, Detail = "Valid ZIP archive" });

            // Step 2: Validate MIME type and detect container type
            var mimeEntry = zip.GetEntry(AsicConstants.MimeTypeEntryName);
            bool isExtended = false;
            if (mimeEntry != null)
            {
                var mimeContent = ReadEntry(mimeEntry).Trim();
                isExtended = mimeContent == AsicConstants.MimeTypeExtended;
                var mimeValid = mimeContent == AsicConstants.MimeType || isExtended;
                steps.Add(new VerificationStep
                {
                    Name = "MIME type",
                    Passed = mimeValid,
                    Detail = mimeValid
                        ? (isExtended ? $"{AsicConstants.MimeTypeExtended} (ASiC-E)" : AsicConstants.MimeType)
                        : $"Unexpected: {mimeContent}"
                });
            }
            else
            {
                steps.Add(new VerificationStep
                {
                    Name = "MIME type",
                    Passed = false,
                    Detail = "Missing mimetype entry"
                });
            }

            // Also detect ASiC-E by manifest presence
            var manifestEntry = zip.GetEntry(AsicConstants.AsicManifestEntryPath);
            if (manifestEntry != null)
                isExtended = true;

            if (isExtended)
                return VerifyExtended(zip, manifestEntry, steps);

            // ASiC-S verification path

            // Step 3: Find the data file
            var dataEntry = FindDataEntry(zip);
            if (dataEntry == null)
            {
                return FailResult("No data file found in container", steps);
            }

            ValidateEntrySize(dataEntry);
            var dataBytes = ReadEntryBytes(dataEntry);
            steps.Add(new VerificationStep
            {
                Name = "Data file",
                Passed = true,
                Detail = $"{dataEntry.FullName} ({dataBytes.Length} bytes)"
            });

            // Step 4: Find and verify timestamp(s) — supports renewal chains
            var allTsEntries = GetTimestampEntriesInChainOrder(zip);

            DateTimeOffset? timestamp = null;
            X509Certificate2? tsaCert = null;
            string? hashAlgorithm = null;
            List<TimestampChainEntry>? chainEntries = null;

            if (allTsEntries.Count > 0)
            {
                bool isChain = allTsEntries.Count > 1;
                if (isChain)
                    chainEntries = new List<TimestampChainEntry>();

                byte[] previousBytes = dataBytes;

                for (int i = 0; i < allTsEntries.Count; i++)
                {
                    var tsEntry = allTsEntries[i];
                    var tsTokenBytes = ReadEntryBytes(tsEntry);
                    var order = i + 1;
                    var stepPrefix = isChain ? $"Timestamp [{order}/{allTsEntries.Count}] ({Path.GetFileName(tsEntry.FullName)}) " : "";

                    var tsVerification = VerifyTimestampToken(previousBytes, tsTokenBytes);

                    steps.Add(new VerificationStep
                    {
                        Name = $"{stepPrefix}Timestamp token decode".TrimStart(),
                        Passed = tsVerification.Decoded,
                        Detail = tsVerification.Decoded
                            ? $"Token decoded, timestamp: {tsVerification.Timestamp:O}"
                            : tsVerification.Error
                    });

                    if (tsVerification.Decoded)
                    {
                        steps.Add(new VerificationStep
                        {
                            Name = $"{stepPrefix}Timestamp signature".TrimStart(),
                            Passed = tsVerification.SignatureValid,
                            Detail = tsVerification.SignatureValid
                                ? $"Valid, signed by: {tsVerification.TsaCertificate?.Subject}"
                                : tsVerification.Error
                        });

                        var hashLabel = i == 0 ? "Data hash match" : "Previous token hash match";
                        steps.Add(new VerificationStep
                        {
                            Name = isChain ? $"{stepPrefix}{hashLabel}".TrimStart() : hashLabel,
                            Passed = tsVerification.HashMatches,
                            Detail = tsVerification.HashMatches
                                ? (i == 0 ? "Hash in timestamp matches data file" : "Hash in timestamp matches previous token")
                                : (i == 0 ? "Hash mismatch — data has been modified" : "Hash mismatch — previous token has been modified")
                        });

                        // First token provides the original timestamp (when data was proven to exist)
                        if (i == 0)
                        {
                            timestamp = tsVerification.Timestamp;
                            tsaCert = tsVerification.TsaCertificate;
                            hashAlgorithm = tsVerification.HashAlgorithm;
                        }

                        chainEntries?.Add(new TimestampChainEntry
                        {
                            EntryName = tsEntry.FullName,
                            Timestamp = tsVerification.Timestamp!.Value,
                            TsaCertificate = tsVerification.TsaCertificate,
                            HashAlgorithm = tsVerification.HashAlgorithm,
                            IsValid = tsVerification.SignatureValid && tsVerification.HashMatches,
                            Order = order
                        });
                    }
                    else
                    {
                        chainEntries?.Add(new TimestampChainEntry
                        {
                            EntryName = tsEntry.FullName,
                            Timestamp = default,
                            IsValid = false,
                            Order = order
                        });
                    }

                    // Next token in chain is verified against this token's bytes
                    previousBytes = tsTokenBytes;
                }
            }
            else
            {
                steps.Add(new VerificationStep
                {
                    Name = "Timestamp token",
                    Passed = false,
                    Detail = "No timestamp token found in META-INF/"
                });
            }

            // Step 5: Check for optional CMS/CAdES signature
            X509Certificate2? signingCert = null;
            var sigEntry = zip.GetEntry(AsicConstants.SignatureEntryPath)
                ?? zip.Entries.FirstOrDefault(e =>
                    e.FullName.StartsWith(AsicConstants.MetaInfDir + "/", StringComparison.OrdinalIgnoreCase) &&
                    e.FullName.EndsWith(".p7s", StringComparison.OrdinalIgnoreCase));

            if (sigEntry != null)
            {
                var sigBytes = ReadEntryBytes(sigEntry);
                var sigResult = VerifyCmsSignature(dataBytes, sigBytes);
                steps.Add(new VerificationStep
                {
                    Name = "CMS/CAdES signature",
                    Passed = sigResult.Valid,
                    Detail = sigResult.Valid
                        ? $"Valid, signed by: {sigResult.Certificate?.Subject}"
                        : sigResult.Error
                });
                signingCert = sigResult.Certificate;
            }

            // Compute data hash for the result
            var hash = ComputeHash(dataBytes, _options.HashAlgorithm);
            var hashHex = ToHexString(hash);

            bool allPassed = steps.All(s => s.Passed);

            return new AsicVerifyResult
            {
                IsValid = allPassed,
                Timestamp = timestamp,
                FileName = LeafName(dataEntry.FullName),
                DataBytes = dataBytes,
                FileNames = [LeafName(dataEntry.FullName)],
                TsaCertificate = tsaCert,
                SigningCertificate = signingCert,
                HashAlgorithm = hashAlgorithm ?? _options.HashAlgorithm.Name,
                DataHash = hashHex,
                Steps = steps,
                TimestampChain = chainEntries,
                Error = allPassed ? null : string.Join("; ", steps.Where(s => !s.Passed).Select(s => s.Detail))
            };
        }
        catch (Exception ex) when (ex is InvalidDataException || ex.InnerException is InvalidDataException)
        {
            return FailResult("Invalid ZIP archive", steps);
        }
        catch (Exception ex)
        {
            return FailResult($"Verification error: {ex.Message}", steps);
        }
    }

    public AsicVerifyResult VerifyFile(string filePath)
    {
        if (!File.Exists(filePath))
            throw new FileNotFoundException("Container file not found.", filePath);

        return Verify(File.ReadAllBytes(filePath));
    }

    public (string FileName, byte[] Data) Extract(byte[] containerBytes)
    {
        using var zip = OpenZip(containerBytes);
        var dataEntry = FindCoveredDataEntries(zip).FirstOrDefault()
            ?? throw new InvalidAsicContainerException("No data file found in container.");

        var fileName = SafeExtractName(dataEntry);
        ValidateEntrySize(dataEntry);
        return (fileName, ReadEntryBytes(dataEntry));
    }

    public async Task<AsicCreateResult> CreateExtendedAsync(
        IEnumerable<(string FileName, byte[] Data)> files,
        CancellationToken cancellationToken = default)
    {
        var fileList = files?.ToList() ?? throw new ArgumentNullException(nameof(files));

        if (fileList.Count == 0)
            throw new ArgumentException("At least one file is required.", nameof(files));

        // Validate all file names
        var fileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (fileName, data) in fileList)
        {
            if (string.IsNullOrWhiteSpace(fileName))
                throw new ArgumentException("File name cannot be null or empty.");
            if (data == null || data.Length == 0)
                throw new ArgumentException($"Data for '{fileName}' cannot be null or empty.");

            ValidateFileName(fileName);
            ValidateFileSize(fileName, data.Length);

            if (!fileNames.Add(fileName))
                throw new ArgumentException($"Duplicate file name: '{fileName}'.");
        }

        _logger.LogDebug("Creating ASiC-E container for {Count} files", fileList.Count);

        // Compute hash of each file and build manifest
        var manifestBytes = BuildAsicManifest(fileList, _options.HashAlgorithm, out var fileHashes);

        // Hash the manifest and get timestamp
        var manifestHash = ComputeHash(manifestBytes, _options.HashAlgorithm);
        var manifestHashHex = ToHexString(manifestHash);

        var tsResult = await _tsaClient.RequestTimestampAsync(
            manifestHash, _options.HashAlgorithm, cancellationToken);

        // Optionally create a CMS signature if a signing cert is configured
        byte[]? signatureBytes = null;
        if (_options.SigningCertificate != null)
        {
            signatureBytes = await CreateCmsSignatureAsync(manifestBytes, _options.SigningCertificate, cancellationToken);
        }

        // Build the ASiC-E container
        var containerBytes = BuildExtendedContainer(fileList, manifestBytes, tsResult.TokenBytes, signatureBytes);

        _logger.LogInformation(
            "Created ASiC-E container: {Count} files, {Size} bytes, timestamp {Timestamp:O}",
            fileList.Count, containerBytes.Length, tsResult.Timestamp);

        return new AsicCreateResult
        {
            ContainerBytes = containerBytes,
            Timestamp = tsResult.Timestamp,
            HashAlgorithm = _options.HashAlgorithm.Name!,
            DataHash = manifestHashHex,
            TimestampAuthorityUrl = tsResult.TimestampAuthorityUrl ?? _options.TimestampAuthorityUrl,
            FileNames = fileList.Select(f => f.FileName).ToList(),
            FileHashes = fileHashes
        };
    }

    public async Task<AsicCreateResult> CreateExtendedFromFilesAsync(
        IEnumerable<string> filePaths,
        CancellationToken cancellationToken = default)
    {
        var pathList = filePaths?.ToList() ?? throw new ArgumentNullException(nameof(filePaths));
        var files = new List<(string FileName, byte[] Data)>(pathList.Count);

        foreach (var filePath in pathList)
        {
            if (!File.Exists(filePath))
                throw new FileNotFoundException("File not found.", filePath);

#if NET8_0_OR_GREATER
            files.Add((Path.GetFileName(filePath), await File.ReadAllBytesAsync(filePath, cancellationToken)));
#else
            files.Add((Path.GetFileName(filePath), File.ReadAllBytes(filePath)));
#endif
        }

        return await CreateExtendedAsync(files, cancellationToken);
    }

    public IReadOnlyList<(string FileName, byte[] Data)> ExtractAll(byte[] containerBytes)
    {
        using var zip = OpenZip(containerBytes);
        var dataEntries = FindCoveredDataEntries(zip);

        if (dataEntries.Count == 0)
            throw new InvalidAsicContainerException("No data files found in container.");

        var result = new List<(string, byte[])>(dataEntries.Count);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in dataEntries)
        {
            var fileName = SafeExtractName(entry);

            // Entries in different folders can flatten to one name; writing both would let
            // the second silently replace the first on disk.
            if (!names.Add(fileName))
                throw new InvalidAsicContainerException(
                    $"Data entries flatten to the same file name: '{fileName}'.");

            ValidateEntrySize(entry);
            result.Add((fileName, ReadEntryBytes(entry)));
        }

        return result;
    }

    public async Task<AsicCreateResult> RenewAsync(
        byte[] containerBytes,
        CancellationToken cancellationToken = default)
    {
        if (containerBytes == null || containerBytes.Length == 0)
            throw new ArgumentException("Container bytes cannot be null or empty.", nameof(containerBytes));

        // Open ZIP and find all timestamp entries
        List<ZipArchiveEntry> tsEntries;
        byte[] latestTokenBytes;
        string latestEntryName;

        using (var zip = OpenZip(containerBytes))
        {
            tsEntries = GetTimestampEntriesInChainOrder(zip);
            if (tsEntries.Count == 0)
                throw new InvalidAsicContainerException("No timestamp token found in container — cannot renew.");

            // The archive timestamp must cover the newest token — the last link in the chain.
            var latestEntry = tsEntries[^1];
            latestEntryName = latestEntry.FullName;
            latestTokenBytes = ReadEntryBytes(latestEntry);
        }

        _logger.LogDebug("Renewing timestamp on container, latest token: {Entry}", latestEntryName);

        // Hash the latest token bytes and request a new timestamp
        var hash = ComputeHash(latestTokenBytes, _options.HashAlgorithm);
        var hashHex = ToHexString(hash);

        var tsResult = await _tsaClient.RequestTimestampAsync(
            hash, _options.HashAlgorithm, cancellationToken);

        // Determine the next entry name
        var nextEntryName = GetNextTimestampEntryName(tsEntries);

        // Add the new timestamp to the container
        var updatedContainer = AddTimestampToContainer(containerBytes, nextEntryName, tsResult.TokenBytes);

        _logger.LogInformation(
            "Renewed timestamp: added {Entry}, timestamp {Timestamp:O}",
            nextEntryName, tsResult.Timestamp);

        return new AsicCreateResult
        {
            ContainerBytes = updatedContainer,
            Timestamp = tsResult.Timestamp,
            HashAlgorithm = _options.HashAlgorithm.Name!,
            DataHash = hashHex,
            TimestampAuthorityUrl = tsResult.TimestampAuthorityUrl ?? _options.TimestampAuthorityUrl
        };
    }

    public async Task<AsicCreateResult> RenewAsync(
        Stream container,
        CancellationToken cancellationToken = default)
    {
        _ = container ?? throw new ArgumentNullException(nameof(container));

        using var ms = new MemoryStream();
        await container.CopyToAsync(ms, 81920, cancellationToken);
        return await RenewAsync(ms.ToArray(), cancellationToken);
    }

    public async Task<AsicCreateResult> RenewFileAsync(
        string filePath,
        CancellationToken cancellationToken = default)
    {
        if (!File.Exists(filePath))
            throw new FileNotFoundException("Container file not found.", filePath);

#if NET8_0_OR_GREATER
        var containerBytes = await File.ReadAllBytesAsync(filePath, cancellationToken);
#else
        var containerBytes = File.ReadAllBytes(filePath);
#endif
        var result = await RenewAsync(containerBytes, cancellationToken);

        // Write beside the original and swap, so a crash mid-write never leaves a
        // truncated container where the only copy of the proof used to be.
        var tempPath = filePath + ".renew.tmp";
        try
        {
#if NET8_0_OR_GREATER
            await File.WriteAllBytesAsync(tempPath, result.ContainerBytes, cancellationToken);
#else
            File.WriteAllBytes(tempPath, result.ContainerBytes);
#endif
            File.Replace(tempPath, filePath, destinationBackupFileName: null);
        }
        finally
        {
            if (File.Exists(tempPath))
                File.Delete(tempPath);
        }

        return result;
    }

    public AsicContainerType GetContainerType(byte[] containerBytes)
    {
        if (containerBytes == null || containerBytes.Length == 0)
            return AsicContainerType.None;

        try
        {
            using var zip = OpenZip(containerBytes);

            // Manifest presence outranks the mimetype, exactly as Verify routes it, so the
            // probe never names a different profile than the one Verify will check.
            if (zip.GetEntry(AsicConstants.AsicManifestEntryPath) != null)
                return AsicContainerType.Extended;

            var mimeEntry = zip.GetEntry(AsicConstants.MimeTypeEntryName);
            if (mimeEntry != null)
            {
                var mimeType = ReadEntry(mimeEntry).Trim();
                if (string.Equals(mimeType, AsicConstants.MimeType, StringComparison.OrdinalIgnoreCase))
                    return AsicContainerType.Simple;
                if (string.Equals(mimeType, AsicConstants.MimeTypeExtended, StringComparison.OrdinalIgnoreCase))
                    return AsicContainerType.Extended;
            }

            // Has a mimetype entry but unrecognized content, or no mimetype at all
            return AsicContainerType.None;
        }
        catch
        {
            return AsicContainerType.None;
        }
    }

    #region Private methods

    private const int StreamCopyBufferSize = 81920;

    private const string ReadmeContentSimple =
        """
        This is an ASiC-S (Associated Signature Container) compliant with ETSI EN 319 162-1.

        It contains an RFC 3161 timestamp that cryptographically proves the enclosed data
        file existed at a specific point in time. The timestamp is issued by a trusted
        Timestamp Authority (TSA) and is self-verifying — no signing certificate is required.

        Container contents:
          - mimetype           : Container MIME type identifier
          - <datafile>         : The original data file
          - META-INF/timestamp.tst : The RFC 3161 timestamp token
          - META-INF/signature.p7s : CAdES signature (if present)

        To verify this container:
          CLI:           asicts verify <file>.asics
          NuGet package: https://www.nuget.org/packages/AsicSharp

        More information: https://github.com/stevehansen/AsicSharp
        """;

    private const string ReadmeContentExtended =
        """
        This is an ASiC-E (Associated Signature Container - Extended) compliant with ETSI EN 319 162-2.

        It contains multiple data files with an ASiCManifest XML listing each file's digest.
        An RFC 3161 timestamp covers the manifest, which in turn cryptographically proves all
        enclosed files existed at a specific point in time. The timestamp is issued by a trusted
        Timestamp Authority (TSA) and is self-verifying — no signing certificate is required.

        Container contents:
          - mimetype                    : Container MIME type identifier
          - <datafiles>                 : The original data files
          - META-INF/ASiCManifest.xml   : Manifest listing all data files with digests
          - META-INF/timestamp.tst      : The RFC 3161 timestamp token (covers the manifest)
          - META-INF/signature.p7s      : CAdES signature (if present)

        To verify this container:
          CLI:           asicts verify <file>.asice
          NuGet package: https://www.nuget.org/packages/AsicSharp

        More information: https://github.com/stevehansen/AsicSharp
        """;

    /// <summary>Writes the mimetype entry, which ETSI requires first and uncompressed.</summary>
    private static void WriteMimeTypeEntry(ZipArchive zip, string mimeType)
    {
        var entry = zip.CreateEntry(AsicConstants.MimeTypeEntryName, CompressionLevel.NoCompression);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(mimeType);
    }

    private static void WriteBytesEntry(ZipArchive zip, string entryName, byte[] bytes)
    {
        var entry = zip.CreateEntry(entryName, CompressionLevel.Optimal);
        using var stream = entry.Open();
        stream.Write(bytes, 0, bytes.Length);
    }

    private static void WriteTextEntry(ZipArchive zip, string entryName, string text)
    {
        var entry = zip.CreateEntry(entryName, CompressionLevel.Optimal);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(text);
    }

    /// <summary>
    /// Reports the container's size without requiring the output to be seekable. It is
    /// exactly as seekable as the wrapped stream, positioned relative to where writing began,
    /// and <see cref="BytesWritten"/> is the furthest point written — so back-patching a
    /// header never counts twice.
    /// </summary>
    private sealed class CountingStream : Stream
    {
        private readonly Stream _inner;
        private readonly long _origin;
        private long _position;

        public CountingStream(Stream inner)
        {
            _inner = inner;
            _origin = inner.CanSeek ? inner.Position : 0;
        }

        public long BytesWritten { get; private set; }

        public override bool CanRead => false;
        public override bool CanSeek => _inner.CanSeek;
        public override bool CanWrite => true;
        public override long Length => CanSeek ? _inner.Length - _origin : throw new NotSupportedException();

        public override long Position
        {
            get => _position;
            set => Seek(value, SeekOrigin.Begin);
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            if (!CanSeek)
                throw new NotSupportedException();
            var target = origin switch
            {
                SeekOrigin.Begin => _origin + offset,
                SeekOrigin.Current => _origin + _position + offset,
                _ => _inner.Length + offset
            };
            _position = _inner.Seek(target, SeekOrigin.Begin) - _origin;
            return _position;
        }

        public override void Write(byte[] buffer, int offset, int count)
        {
            _inner.Write(buffer, offset, count);
            Advance(count);
        }

        public override async Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            await _inner.WriteAsync(buffer.AsMemory(offset, count), cancellationToken).ConfigureAwait(false);
            Advance(count);
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
            Advance(buffer.Length);
        }

        private void Advance(int count)
        {
            _position += count;
            BytesWritten = Math.Max(BytesWritten, _position);
        }

        public override void Flush() => _inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private static byte[] BuildContainer(
        byte[] data, string fileName, byte[] timestampToken, byte[]? signatureBytes)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            WriteMimeTypeEntry(zip, AsicConstants.MimeType);
            WriteBytesEntry(zip, fileName, data);
            WriteBytesEntry(zip, AsicConstants.TimestampEntryPath, timestampToken);
            WriteTextEntry(zip, AsicConstants.ReadmeEntryPath, ReadmeContentSimple);

            if (signatureBytes != null)
                WriteBytesEntry(zip, AsicConstants.SignatureEntryPath, signatureBytes);
        }

        return ms.ToArray();
    }

    /// <summary>
    /// Builds a detached CMS signature over <paramref name="data"/> with a signature
    /// timestamp (id-aa-signatureTimeStampToken). Per RFC 3161 Appendix A that token must
    /// cover the SignerInfo's signature value, not the data, so it takes a second TSA call.
    /// </summary>
    private async Task<byte[]> CreateCmsSignatureAsync(
        byte[] data, X509Certificate2 signingCert, CancellationToken cancellationToken)
    {
        var contentInfo = new ContentInfo(data);
        var signedCms = new SignedCms(contentInfo, detached: true);

        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, signingCert)
        {
            DigestAlgorithm = HashAlgorithmNameToOid(_options.HashAlgorithm),
            IncludeOption = X509IncludeOption.WholeChain
        };

        signedCms.ComputeSignature(signer);

        var signerInfo = signedCms.SignerInfos[0];
        var signatureHash = ComputeHash(signerInfo.GetSignature(), _options.HashAlgorithm);
        var signatureTimestamp = await _tsaClient.RequestTimestampAsync(
            signatureHash, _options.HashAlgorithm, cancellationToken);

        signerInfo.AddUnsignedAttribute(
            new AsnEncodedData(
                new System.Security.Cryptography.Oid(SignatureTimeStampTokenOid),
                signatureTimestamp.TokenBytes));

        return signedCms.Encode();
    }

    private const string SignatureTimeStampTokenOid = "1.2.840.113549.1.9.16.2.14";

    private static System.Security.Cryptography.Oid HashAlgorithmNameToOid(HashAlgorithmName name)
    {
        if (name == HashAlgorithmName.SHA256) return new System.Security.Cryptography.Oid("2.16.840.1.101.3.4.2.1");
        if (name == HashAlgorithmName.SHA384) return new System.Security.Cryptography.Oid("2.16.840.1.101.3.4.2.2");
        if (name == HashAlgorithmName.SHA512) return new System.Security.Cryptography.Oid("2.16.840.1.101.3.4.2.3");
        if (name == HashAlgorithmName.SHA1) return new System.Security.Cryptography.Oid("1.3.14.3.2.26");
        throw new ArgumentException($"Unsupported hash algorithm: {name.Name}", nameof(name));
    }

    private sealed record TimestampVerification(
        bool Decoded,
        bool SignatureValid,
        bool HashMatches,
        DateTimeOffset? Timestamp,
        X509Certificate2? TsaCertificate,
        string? HashAlgorithm,
        string? Error);

    private static TimestampVerification VerifyTimestampToken(byte[] data, byte[] tokenBytes)
    {
        if (!Rfc3161TimestampToken.TryDecode(tokenBytes, out var token, out _))
        {
            return new TimestampVerification(false, false, false, null, null, null, "Failed to decode timestamp token");
        }

        // Determine the hash algorithm from the token
        var hashAlgOid = token.TokenInfo.HashAlgorithmId;
        var hashAlgName = OidToHashAlgorithmName(hashAlgOid);

        // Hash the data with the same algorithm
        var hash = ComputeHash(data, hashAlgName);

        // Verify the timestamp signature
        X509Certificate2? tsaCert = null;
        bool signatureValid;
        try
        {
            signatureValid = token.VerifySignatureForHash(hash, hashAlgName, out tsaCert);
        }
        catch (Exception ex)
        {
            return new TimestampVerification(true, false, false, token.TokenInfo.Timestamp, null,
                hashAlgName.Name, $"Signature verification failed: {ex.Message}");
        }

        // Check if hash matches
        var tokenHash = token.TokenInfo.GetMessageHash().ToArray();
        var hashMatches = hash.SequenceEqual(tokenHash);

        return new TimestampVerification(
            Decoded: true,
            SignatureValid: signatureValid,
            HashMatches: hashMatches,
            Timestamp: token.TokenInfo.Timestamp,
            TsaCertificate: tsaCert,
            HashAlgorithm: hashAlgName.Name,
            Error: signatureValid && hashMatches ? null : "Verification failed");
    }

    private sealed record CmsVerification(bool Valid, X509Certificate2? Certificate, string? Error);

    private static CmsVerification VerifyCmsSignature(byte[] data, byte[] signatureBytes)
    {
        try
        {
            var contentInfo = new ContentInfo(data);
            var signedCms = new SignedCms(contentInfo, detached: true);
            signedCms.Decode(signatureBytes);
            signedCms.CheckSignature(verifySignatureOnly: false);

            var cert = signedCms.SignerInfos[0].Certificate;
            return new CmsVerification(true, cert, null);
        }
        catch (Exception ex)
        {
            return new CmsVerification(false, null, $"CMS signature invalid: {ex.Message}");
        }
    }

    private static void RequireWritable(Stream stream, string paramName)
    {
        if (stream == null)
            throw new ArgumentNullException(paramName);
        if (!stream.CanWrite)
            throw new ArgumentException("Stream must be writable.", paramName);
    }

    /// <summary>
    /// Rejects a stream that cannot seek. <see cref="ZipArchive"/> in read mode does not fail
    /// on a forward-only stream — it silently buffers the whole thing into memory, which would
    /// defeat the entire point of the stream overloads. Better to say so than to pretend.
    /// </summary>
    private static void RequireSeekable(Stream stream, string paramName)
    {
        if (stream == null)
            throw new ArgumentNullException(paramName);
        if (!stream.CanSeek)
            throw new ArgumentException(
                "Stream must be seekable. A forward-only stream would have to be buffered in full, " +
                "which defeats the purpose of this overload — copy it to a file or use the byte[] overload instead.",
                paramName);
    }

    private static ZipArchive OpenZip(byte[] bytes) => OpenZip(new MemoryStream(bytes), leaveOpen: false);

    /// <summary>
    /// Opens an archive for reading, reporting a non-ZIP input as
    /// <see cref="InvalidAsicContainerException"/> so callers need catch only the library's own hierarchy.
    /// </summary>
    private static ZipArchive OpenZip(Stream stream, bool leaveOpen)
    {
        try
        {
            return new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen);
        }
        catch (InvalidDataException ex)
        {
            throw new InvalidAsicContainerException($"Not a valid ZIP archive: {ex.Message}", ex);
        }
    }

    private static byte[] BuildExtendedContainer(
        List<(string FileName, byte[] Data)> files,
        byte[] manifestBytes, byte[] timestampToken, byte[]? signatureBytes)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            // 1. mimetype — MUST be first entry, stored uncompressed (ETSI requirement)
            var mimeEntry = zip.CreateEntry(AsicConstants.MimeTypeEntryName, CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), new UTF8Encoding(false)))
            {
                writer.Write(AsicConstants.MimeTypeExtended);
            }

            // 2. All data files
            foreach (var (fileName, data) in files)
            {
                var dataEntry = zip.CreateEntry(fileName, CompressionLevel.Optimal);
                using var stream = dataEntry.Open();
                stream.Write(data, 0, data.Length);
            }

            // 3. ASiCManifest.xml in META-INF/
            var manifestEntry = zip.CreateEntry(AsicConstants.AsicManifestEntryPath, CompressionLevel.Optimal);
            using (var stream = manifestEntry.Open())
            {
                stream.Write(manifestBytes, 0, manifestBytes.Length);
            }

            // 4. Timestamp token in META-INF/
            var tsEntry = zip.CreateEntry(AsicConstants.TimestampEntryPath, CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
            {
                stream.Write(timestampToken, 0, timestampToken.Length);
            }

            // 5. README in META-INF/
            var readmeEntry = zip.CreateEntry(AsicConstants.ReadmeEntryPath, CompressionLevel.Optimal);
            using (var writer = new StreamWriter(readmeEntry.Open(), new UTF8Encoding(false)))
            {
                writer.Write(ReadmeContentExtended);
            }

            // 6. Optional CMS signature in META-INF/
            if (signatureBytes != null)
            {
                var sigEntry = zip.CreateEntry(AsicConstants.SignatureEntryPath, CompressionLevel.Optimal);
                using var stream = sigEntry.Open();
                stream.Write(signatureBytes, 0, signatureBytes.Length);
            }
        }

        return ms.ToArray();
    }

    private static readonly XNamespace AsicNs = AsicConstants.AsicManifestNamespace;
    private static readonly XNamespace DsNs = AsicConstants.XmlDsigNamespace;

    /// <summary>
    /// Finds a digest child of a DataObjectReference. ETSI places it in the XML-DSig
    /// namespace; earlier AsicSharp versions wrote it in the ASiC namespace, so those
    /// containers are still read.
    /// </summary>
    private static XElement? DigestElement(XElement dataRef, string localName)
        => dataRef.Element(DsNs + localName) ?? dataRef.Element(AsicNs + localName);

    /// <summary>
    /// Builds the ASiCManifest and reports the hex-encoded digest it recorded for each
    /// file, so callers report the manifest's own hashes rather than recomputing them.
    /// </summary>
    private static byte[] BuildAsicManifest(
        List<(string FileName, byte[] Data)> files,
        HashAlgorithmName hashAlgorithm,
        out Dictionary<string, string> fileHashes)
    {
        var xmlUri = HashAlgorithmToXmlUri(hashAlgorithm);
        var hashes = new Dictionary<string, string>(files.Count, StringComparer.Ordinal);

        var doc = new XDocument(
            new XDeclaration("1.0", "UTF-8", null),
            new XElement(AsicNs + "ASiCManifest",
                new XAttribute(XNamespace.Xmlns + "ds", DsNs.NamespaceName),
                new XElement(AsicNs + "SigReference",
                    new XAttribute("URI", AsicConstants.TimestampEntryPath),
                    new XAttribute("MimeType", AsicConstants.TimestampMimeType)),
                files.Select(f =>
                {
                    var hash = ComputeHash(f.Data, hashAlgorithm);
                    hashes[f.FileName] = ToHexString(hash);
                    return new XElement(AsicNs + "DataObjectReference",
                        new XAttribute("URI", f.FileName),
                        new XAttribute("MimeType", GetMimeType(f.FileName)),
                        new XElement(DsNs + "DigestMethod",
                            new XAttribute("Algorithm", xmlUri)),
                        new XElement(DsNs + "DigestValue",
                            Convert.ToBase64String(hash)));
                })));

        using var ms = new MemoryStream();
        using (var writer = new StreamWriter(ms, new UTF8Encoding(false), bufferSize: 1024, leaveOpen: true))
        {
            doc.Save(writer);
        }

        fileHashes = hashes;
        return ms.ToArray();
    }

    private AsicVerifyResult VerifyExtended(
        ZipArchive zip, ZipArchiveEntry? manifestEntry, List<VerificationStep> steps)
    {
        // Step 3: Find and parse ASiCManifest
        if (manifestEntry == null)
        {
            return FailResult("ASiC-E container missing ASiCManifest.xml", steps);
        }

        var manifestBytes = ReadEntryBytes(manifestEntry);
        steps.Add(new VerificationStep
        {
            Name = "ASiCManifest",
            Passed = true,
            Detail = $"Found ({manifestBytes.Length} bytes)"
        });

        XDocument manifestDoc;
        try
        {
            manifestDoc = XDocument.Parse(Encoding.UTF8.GetString(manifestBytes));
        }
        catch (Exception ex)
        {
            return FailResult($"Invalid ASiCManifest XML: {ex.Message}", steps);
        }

        // Step 4: Verify each file's digest against the manifest
        var dataRefs = manifestDoc.Root!
            .Elements(AsicNs + "DataObjectReference")
            .ToList();

        var fileNames = new List<string>();

        foreach (var dataRef in dataRefs)
        {
            var uri = dataRef.Attribute("URI")?.Value;
            if (uri == null)
            {
                steps.Add(new VerificationStep
                {
                    Name = "Manifest entry",
                    Passed = false,
                    Detail = "DataObjectReference missing URI attribute"
                });
                continue;
            }

            fileNames.Add(uri);

            var entry = zip.GetEntry(uri);
            if (entry == null)
            {
                steps.Add(new VerificationStep
                {
                    Name = $"Data file: {uri}",
                    Passed = false,
                    Detail = $"File '{uri}' referenced in manifest but not found in container"
                });
                continue;
            }

            var digestMethodEl = DigestElement(dataRef, "DigestMethod");
            var digestValueEl = DigestElement(dataRef, "DigestValue");

            if (digestMethodEl == null || digestValueEl == null)
            {
                steps.Add(new VerificationStep
                {
                    Name = $"Data file: {uri}",
                    Passed = false,
                    Detail = "Missing DigestMethod or DigestValue in manifest"
                });
                continue;
            }

            var algUri = digestMethodEl.Attribute("Algorithm")?.Value;
            var expectedDigest = digestValueEl.Value;
            var hashAlg = XmlUriToHashAlgorithmName(algUri);

            ValidateEntrySize(entry);
            var actualHash = ComputeEntryHash(entry, hashAlg);
            var actualDigest = Convert.ToBase64String(actualHash);

            var digestMatch = actualDigest == expectedDigest;
            steps.Add(new VerificationStep
            {
                Name = $"Data file: {uri}",
                Passed = digestMatch,
                Detail = digestMatch
                    ? $"Digest verified ({entry.Length} bytes)"
                    : "Digest mismatch — file has been modified"
            });
        }

        // Step 4b: Report ZIP entries the manifest never referenced. Informational by
        // design — the referenced files' proofs are untouched, so flipping the verdict
        // here would invalidate containers that legitimately carry extra entries.
        var referencedNames = new HashSet<string>(fileNames, StringComparer.Ordinal);
        var unreferencedFileNames = FindDataEntries(zip)
            .Select(e => e.FullName)
            .Where(name => !referencedNames.Contains(name))
            .ToList();

        steps.Add(new VerificationStep
        {
            Name = "Manifest completeness",
            Passed = true,
            Detail = unreferencedFileNames.Count == 0
                ? "Every data ZIP entry is referenced by the ASiCManifest"
                : $"{unreferencedFileNames.Count} ZIP entr{(unreferencedFileNames.Count == 1 ? "y is" : "ies are")} " +
                  $"not referenced by the ASiCManifest and therefore outside the proof of existence: " +
                  string.Join(", ", unreferencedFileNames)
        });

        // Step 5: Verify timestamp(s) cover the manifest — supports renewal chains
        var allTsEntries = GetTimestampEntriesInChainOrder(zip);

        DateTimeOffset? timestamp = null;
        X509Certificate2? tsaCert = null;
        string? hashAlgorithm = null;
        List<TimestampChainEntry>? chainEntries = null;

        if (allTsEntries.Count > 0)
        {
            bool isChain = allTsEntries.Count > 1;
            if (isChain)
                chainEntries = new List<TimestampChainEntry>();

            byte[] previousBytes = manifestBytes;

            for (int i = 0; i < allTsEntries.Count; i++)
            {
                var tsEntry = allTsEntries[i];
                var tsTokenBytes = ReadEntryBytes(tsEntry);
                var order = i + 1;
                var stepPrefix = isChain ? $"Timestamp [{order}/{allTsEntries.Count}] ({Path.GetFileName(tsEntry.FullName)}) " : "";

                var tsVerification = VerifyTimestampToken(previousBytes, tsTokenBytes);

                steps.Add(new VerificationStep
                {
                    Name = $"{stepPrefix}Timestamp token decode".TrimStart(),
                    Passed = tsVerification.Decoded,
                    Detail = tsVerification.Decoded
                        ? $"Token decoded, timestamp: {tsVerification.Timestamp:O}"
                        : tsVerification.Error
                });

                if (tsVerification.Decoded)
                {
                    steps.Add(new VerificationStep
                    {
                        Name = $"{stepPrefix}Timestamp signature".TrimStart(),
                        Passed = tsVerification.SignatureValid,
                        Detail = tsVerification.SignatureValid
                            ? $"Valid, signed by: {tsVerification.TsaCertificate?.Subject}"
                            : tsVerification.Error
                    });

                    var hashLabel = i == 0 ? "Manifest hash match" : "Previous token hash match";
                    steps.Add(new VerificationStep
                    {
                        Name = isChain ? $"{stepPrefix}{hashLabel}".TrimStart() : hashLabel,
                        Passed = tsVerification.HashMatches,
                        Detail = tsVerification.HashMatches
                            ? (i == 0 ? "Hash in timestamp matches ASiCManifest.xml" : "Hash in timestamp matches previous token")
                            : (i == 0 ? "Hash mismatch — manifest has been modified" : "Hash mismatch — previous token has been modified")
                    });

                    if (i == 0)
                    {
                        timestamp = tsVerification.Timestamp;
                        tsaCert = tsVerification.TsaCertificate;
                        hashAlgorithm = tsVerification.HashAlgorithm;
                    }

                    chainEntries?.Add(new TimestampChainEntry
                    {
                        EntryName = tsEntry.FullName,
                        Timestamp = tsVerification.Timestamp!.Value,
                        TsaCertificate = tsVerification.TsaCertificate,
                        HashAlgorithm = tsVerification.HashAlgorithm,
                        IsValid = tsVerification.SignatureValid && tsVerification.HashMatches,
                        Order = order
                    });
                }
                else
                {
                    chainEntries?.Add(new TimestampChainEntry
                    {
                        EntryName = tsEntry.FullName,
                        Timestamp = default,
                        IsValid = false,
                        Order = order
                    });
                }

                previousBytes = tsTokenBytes;
            }
        }
        else
        {
            steps.Add(new VerificationStep
            {
                Name = "Timestamp token",
                Passed = false,
                Detail = "No timestamp token found in META-INF/"
            });
        }

        // Step 6: Check for optional CMS/CAdES signature (covers manifest)
        X509Certificate2? signingCert = null;
        var sigEntry = zip.GetEntry(AsicConstants.SignatureEntryPath)
            ?? zip.Entries.FirstOrDefault(e =>
                e.FullName.StartsWith(AsicConstants.MetaInfDir + "/", StringComparison.OrdinalIgnoreCase) &&
                e.FullName.EndsWith(".p7s", StringComparison.OrdinalIgnoreCase));

        if (sigEntry != null)
        {
            var sigBytes = ReadEntryBytes(sigEntry);
            var sigResult = VerifyCmsSignature(manifestBytes, sigBytes);
            steps.Add(new VerificationStep
            {
                Name = "CMS/CAdES signature",
                Passed = sigResult.Valid,
                Detail = sigResult.Valid
                    ? $"Valid, signed by: {sigResult.Certificate?.Subject}"
                    : sigResult.Error
            });
            signingCert = sigResult.Certificate;
        }

        var manifestHash = ComputeHash(manifestBytes, _options.HashAlgorithm);
        var manifestHashHex = ToHexString(manifestHash);

        bool allPassed = steps.All(s => s.Passed);

        return new AsicVerifyResult
        {
            IsValid = allPassed,
            Timestamp = timestamp,
            FileName = fileNames.FirstOrDefault(),
            FileNames = fileNames,
            UnreferencedFileNames = unreferencedFileNames,
            TsaCertificate = tsaCert,
            SigningCertificate = signingCert,
            HashAlgorithm = hashAlgorithm ?? _options.HashAlgorithm.Name,
            DataHash = manifestHashHex,
            Steps = steps,
            TimestampChain = chainEntries,
            Error = allPassed ? null : string.Join("; ", steps.Where(s => !s.Passed).Select(s => s.Detail))
        };
    }

    private static ZipArchiveEntry? FindDataEntry(ZipArchive zip) => zip.Entries.FirstOrDefault(IsDataEntry);

    /// <summary>
    /// A data entry is any file entry outside the ETSI-reserved names. Directory entries
    /// (a trailing separator) carry no bytes and are never data.
    /// </summary>
    private static bool IsDataEntry(ZipArchiveEntry e) =>
        !string.Equals(e.FullName, AsicConstants.MimeTypeEntryName, StringComparison.OrdinalIgnoreCase) &&
        !e.FullName.StartsWith(AsicConstants.MetaInfDir + "/", StringComparison.OrdinalIgnoreCase) &&
        !e.FullName.StartsWith(AsicConstants.MetaInfDir + "\\", StringComparison.OrdinalIgnoreCase) &&
        !e.FullName.EndsWith('/') && !e.FullName.EndsWith('\\');

    /// <summary>
    /// The last path segment of an entry name, splitting on both separators whatever the OS
    /// (<see cref="Path.GetFileName(string)"/> ignores <c>\</c> on Linux).
    /// </summary>
    private static string LeafName(string entryName) =>
        entryName.Substring(entryName.LastIndexOfAny(['/', '\\']) + 1);

    /// <summary>
    /// The name an entry may be extracted under: its leaf name, refused when it could
    /// address anything but a file in the target folder (Zip Slip).
    /// </summary>
    private static string SafeExtractName(ZipArchiveEntry entry)
    {
        var name = LeafName(entry.FullName);
        if (name.Length == 0 || name == "." || name == "..")
            throw new InvalidAsicContainerException($"Data entry has an invalid file name: '{entry.FullName}'.");
        return name;
    }

    /// <summary>
    /// The data ZIP entries a proof of existence actually covers: for ASiC-E only those the
    /// ASiCManifest references, for ASiC-S every data entry. Handing back an unreferenced
    /// entry would present bytes the timestamp never covered as though they had been
    /// timestamped, which is the whole hazard both extract APIs have to avoid.
    /// </summary>
    private static List<ZipArchiveEntry> FindCoveredDataEntries(ZipArchive zip)
    {
        var ambiguity = FindAmbiguousEntry(zip);
        if (ambiguity != null)
            throw new InvalidAsicContainerException(ambiguity);

        var dataEntries = FindDataEntries(zip);
        var referencedNames = ReadManifestReferencedNames(zip);

        return referencedNames == null
            ? dataEntries
            : dataEntries.Where(e => referencedNames.Contains(e.FullName)).ToList();
    }

    /// <summary>
    /// The ZIP entry names the ASiCManifest references, or <c>null</c> when the container
    /// has no readable manifest — i.e. when it is ASiC-S and completeness does not apply.
    /// </summary>
    private static HashSet<string>? ReadManifestReferencedNames(ZipArchive zip)
    {
        var manifestEntry = zip.GetEntry(AsicConstants.AsicManifestEntryPath);
        if (manifestEntry == null)
            return null;

        XDocument manifestDoc;
        try
        {
            manifestDoc = XDocument.Parse(Encoding.UTF8.GetString(ReadEntryBytes(manifestEntry)));
        }
        catch (Exception)
        {
            // An unreadable manifest is Verify's problem to report; extraction falls back
            // to every data entry rather than silently returning nothing.
            return null;
        }

        return new HashSet<string>(
            manifestDoc.Root!
                .Elements(AsicNs + "DataObjectReference")
                .Select(r => r.Attribute("URI")?.Value)
                .Where(uri => uri != null)!,
            StringComparer.Ordinal);
    }

    /// <summary>
    /// Describes why the archive cannot be read unambiguously, or returns <c>null</c>.
    /// A ZIP may carry two entries under one name; lookups see only the first, extraction
    /// writes both, so a second copy could be verified as the first and then overwrite it
    /// on disk. Names are compared case-insensitively because they collide on extraction
    /// to a case-insensitive file system, and create already rejects such pairs.
    /// </summary>
    private static string? FindAmbiguousEntry(ZipArchive zip)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in zip.Entries)
        {
            if (!seen.Add(entry.FullName))
                return $"Duplicate ZIP entry name: '{entry.FullName}'";
        }

        return null;
    }

    private static List<ZipArchiveEntry> FindDataEntries(ZipArchive zip) => zip.Entries.Where(IsDataEntry).ToList();

    private static string ReadEntry(ZipArchiveEntry entry)
    {
        using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
        return reader.ReadToEnd();
    }

    private static byte[] ReadEntryBytes(ZipArchiveEntry entry)
    {
        using var stream = entry.Open();
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    private static byte[] ComputeHash(byte[] data, HashAlgorithmName algorithmName)
        => AsicCrypto.ComputeHash(data, algorithmName);

    /// <summary>
    /// Hashes a ZIP entry straight from the archive, so verifying a large data file never
    /// inflates it into memory. Only use this where the bytes themselves are not needed.
    /// </summary>
    private static byte[] ComputeEntryHash(ZipArchiveEntry entry, HashAlgorithmName algorithmName)
    {
        using var stream = entry.Open();
        return AsicCrypto.ComputeHash(stream, algorithmName);
    }

    private static HashAlgorithmName OidToHashAlgorithmName(System.Security.Cryptography.Oid oid)
    {
        return oid.Value switch
        {
            "1.3.14.3.2.26" => HashAlgorithmName.SHA1,
            "2.16.840.1.101.3.4.2.1" => HashAlgorithmName.SHA256,
            "2.16.840.1.101.3.4.2.2" => HashAlgorithmName.SHA384,
            "2.16.840.1.101.3.4.2.3" => HashAlgorithmName.SHA512,
            _ => throw new ArgumentException($"Unrecognized hash algorithm OID: {oid.Value}", nameof(oid))
        };
    }

    private static string ToHexString(byte[] bytes)
        => AsicCrypto.ToHexString(bytes);

    private static void ValidateFileName(string fileName)
    {
        if (fileName.Contains('/') || fileName.Contains('\\'))
            throw new ArgumentException("File name cannot contain path separators.", nameof(fileName));

        if (fileName is "." or "..")
            throw new ArgumentException("File name cannot be '.' or '..'.", nameof(fileName));

        if (string.Equals(fileName, AsicConstants.MimeTypeEntryName, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("File name cannot be 'mimetype'.", nameof(fileName));

        if (fileName.Equals(AsicConstants.MetaInfDir, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("File name cannot be 'META-INF'.", nameof(fileName));
    }

    private void ValidateFileSize(string fileName, long size)
    {
        if (_options.MaxFileSize.HasValue && size > _options.MaxFileSize.Value)
            throw new ArgumentException(
                $"File '{fileName}' exceeds the maximum allowed size of {_options.MaxFileSize.Value:N0} bytes ({size:N0} bytes).",
                nameof(fileName));
    }

    private void ValidateEntrySize(ZipArchiveEntry entry)
    {
        if (_options.MaxFileSize.HasValue && entry.Length > _options.MaxFileSize.Value)
            throw new InvalidAsicContainerException(
                $"Entry '{entry.FullName}' exceeds the maximum allowed size of {_options.MaxFileSize.Value:N0} bytes ({entry.Length:N0} bytes).");
    }

    private static string HashAlgorithmToXmlUri(HashAlgorithmName name)
    {
        if (name == HashAlgorithmName.SHA256) return "http://www.w3.org/2001/04/xmlenc#sha256";
        if (name == HashAlgorithmName.SHA384) return "http://www.w3.org/2001/04/xmldsig-more#sha384";
        if (name == HashAlgorithmName.SHA512) return "http://www.w3.org/2001/04/xmlenc#sha512";
        if (name == HashAlgorithmName.SHA1) return "http://www.w3.org/2000/09/xmldsig#sha1";
        throw new ArgumentException($"Unsupported hash algorithm: {name.Name}", nameof(name));
    }

    private static HashAlgorithmName XmlUriToHashAlgorithmName(string? uri) => uri switch
    {
        "http://www.w3.org/2001/04/xmlenc#sha256" => HashAlgorithmName.SHA256,
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => HashAlgorithmName.SHA384,
        "http://www.w3.org/2001/04/xmlenc#sha512" => HashAlgorithmName.SHA512,
        "http://www.w3.org/2000/09/xmldsig#sha1" => HashAlgorithmName.SHA1,
        _ => throw new ArgumentException($"Unrecognized hash algorithm URI: {uri}", nameof(uri))
    };

    private static string GetMimeType(string fileName)
    {
        var ext = Path.GetExtension(fileName).ToLowerInvariant();
        return ext switch
        {
            ".txt" => "text/plain",
            ".pdf" => "application/pdf",
            ".xml" => "application/xml",
            ".json" => "application/json",
            ".html" or ".htm" => "text/html",
            ".csv" => "text/csv",
            ".png" => "image/png",
            ".jpg" or ".jpeg" => "image/jpeg",
            ".gif" => "image/gif",
            ".svg" => "image/svg+xml",
            ".zip" => "application/zip",
            ".doc" => "application/msword",
            ".docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ".xls" => "application/vnd.ms-excel",
            ".xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            _ => "application/octet-stream"
        };
    }

    private static AsicVerifyResult FailResult(string error, List<VerificationStep> steps)
    {
        return new AsicVerifyResult
        {
            IsValid = false,
            Error = error,
            Steps = steps
        };
    }

    /// <summary>
    /// Find all .tst files in META-INF/.
    /// </summary>
    private static List<ZipArchiveEntry> GetTimestampEntries(ZipArchive zip)
    {
        return zip.Entries
            .Where(e =>
                e.FullName.StartsWith(AsicConstants.MetaInfDir + "/", StringComparison.OrdinalIgnoreCase) &&
                e.FullName.EndsWith(AsicConstants.TimestampExtension, StringComparison.OrdinalIgnoreCase))
            .ToList();
    }

    /// <summary>
    /// Timestamp entries in renewal-chain order: the original timestamp first, then each archive
    /// timestamp by ascending sequence number.
    /// </summary>
    /// <remarks>
    /// Ordering by entry name would invert the chain — '-' (0x2D) sorts before '.' (0x2E), so
    /// "timestamp-002.tst" would precede "timestamp.tst". Entries carrying no recognizable
    /// sequence number sort last, by name, keeping the order total and deterministic.
    /// </remarks>
    private static List<ZipArchiveEntry> GetTimestampEntriesInChainOrder(ZipArchive zip)
    {
        return GetTimestampEntries(zip)
            .OrderBy(e => GetTimestampSequence(e.FullName) ?? int.MaxValue)
            .ThenBy(e => e.FullName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static readonly string OriginalTimestampName =
        Path.GetFileNameWithoutExtension(AsicConstants.TimestampFileName);

    /// <summary>
    /// The chain position encoded in a timestamp entry name: 1 for the original "timestamp.tst",
    /// N for an archive "timestamp-NNN.tst". Null when the name follows neither convention.
    /// </summary>
    private static int? GetTimestampSequence(string entryName)
    {
        var fileName = Path.GetFileNameWithoutExtension(entryName);

        if (string.Equals(fileName, OriginalTimestampName, StringComparison.OrdinalIgnoreCase))
            return 1;

        if (fileName.StartsWith(AsicConstants.ArchiveTimestampPrefix, StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(
                fileName.AsSpan(AsicConstants.ArchiveTimestampPrefix.Length),
                System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture,
                out var sequence) &&
            sequence > 0)
        {
            return sequence;
        }

        return null;
    }

    /// <summary>
    /// Determine the next archive timestamp entry name based on existing entries.
    /// timestamp.tst → timestamp-002.tst → timestamp-003.tst → ...
    /// </summary>
    private static string GetNextTimestampEntryName(List<ZipArchiveEntry> tsEntries)
    {
        var highest = tsEntries
            .Select(e => GetTimestampSequence(e.FullName))
            .Where(sequence => sequence.HasValue)
            .Select(sequence => sequence!.Value)
            .DefaultIfEmpty(1)
            .Max();

        return AsicConstants.MetaInfDir + "/"
            + AsicConstants.ArchiveTimestampPrefix
            + (highest + 1).ToString("D3", System.Globalization.CultureInfo.InvariantCulture)
            + AsicConstants.TimestampExtension;
    }

    /// <summary>
    /// Add a new timestamp entry to an existing container using ZipArchiveMode.Update.
    /// </summary>
    private static byte[] AddTimestampToContainer(byte[] containerBytes, string entryName, byte[] tokenBytes)
    {
        using var ms = new MemoryStream();
        ms.Write(containerBytes, 0, containerBytes.Length);

        using (var zip = new ZipArchive(ms, ZipArchiveMode.Update, leaveOpen: true))
        {
            var entry = zip.CreateEntry(entryName, CompressionLevel.Optimal);
            using var stream = entry.Open();
            stream.Write(tokenBytes, 0, tokenBytes.Length);
        }

        return ms.ToArray();
    }

    #endregion
}
