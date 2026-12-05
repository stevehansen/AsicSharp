using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Xml.Linq;
using AsicSharp;
using AsicSharp.Configuration;
using AsicSharp.Models;
using AsicSharp.Services;
using AwesomeAssertions;
using Microsoft.Extensions.Options;
using NSubstitute;
using Xunit;

namespace AsicSharp.Tests;

public class AsicServiceTests
{
    private readonly ITsaClient _mockTsa;
    private readonly AsicTimestampOptions _options;
    private readonly AsicService _service;

    public AsicServiceTests()
    {
        _mockTsa = Substitute.For<ITsaClient>();
        _options = new AsicTimestampOptions();
        _service = new AsicService(_mockTsa, _options);
    }

    [Fact]
    public async Task CreateAsync_ShouldProduceValidAsicSContainer()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Hello, ASiC-S!");
        var hash = SHA256.HashData(data);
        var fakeTokenBytes = CreateFakeTimestampToken();
        var timestamp = DateTimeOffset.UtcNow;

        _mockTsa.RequestTimestampAsync(
            Arg.Any<byte[]>(),
            Arg.Any<HashAlgorithmName>(),
            Arg.Any<CancellationToken>())
            .Returns(new TimestampResult
            {
                TokenBytes = fakeTokenBytes,
                Timestamp = timestamp
            });

        // Act
        var result = await _service.CreateAsync(data, "test.txt");

        // Assert
        result.ContainerBytes.Should().NotBeNullOrEmpty();
        result.Timestamp.Should().Be(timestamp);
        result.HashAlgorithm.Should().Be("SHA256");
        result.DataHash.Should().NotBeNullOrEmpty();
        result.TimestampAuthorityUrl.Should().Be(WellKnownTsa.DigiCert);
    }

    [Fact]
    public async Task CreateAsync_ContainerShouldBeValidZip()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Test data");
        SetupMockTsa();

        // Act
        var result = await _service.CreateAsync(data, "document.txt");

        // Assert — should be a valid ZIP
        using var zip = new ZipArchive(new MemoryStream(result.ContainerBytes), ZipArchiveMode.Read);

        zip.Entries.Should().HaveCountGreaterThanOrEqualTo(4); // mimetype, data, timestamp, README.txt

        // mimetype must be first
        zip.Entries[0].FullName.Should().Be("mimetype");

        // Check mimetype content
        using var reader = new StreamReader(zip.Entries[0].Open());
        var mimeContent = reader.ReadToEnd();
        mimeContent.Should().Be("application/vnd.etsi.asic-s+zip");

        // Data file should exist
        zip.GetEntry("document.txt").Should().NotBeNull();

        // Timestamp should exist
        zip.GetEntry("META-INF/timestamp.tst").Should().NotBeNull();
    }

    [Fact]
    public async Task CreateAsync_ContainerShouldContainReadme()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Test data");
        SetupMockTsa();

        // Act
        var result = await _service.CreateAsync(data, "document.txt");

        // Assert
        using var zip = new ZipArchive(new MemoryStream(result.ContainerBytes), ZipArchiveMode.Read);

        var readmeEntry = zip.GetEntry("META-INF/README.txt");
        readmeEntry.Should().NotBeNull();

        using var reader = new StreamReader(readmeEntry!.Open());
        var content = reader.ReadToEnd();
        content.Should().Contain("ASiC-S");
        content.Should().Contain("ETSI EN 319 162-1");
        content.Should().Contain("RFC 3161");
        content.Should().Contain("asicts verify");
        content.Should().Contain("https://github.com/stevehansen/AsicSharp");
    }

    [Fact]
    public async Task CreateAsync_ShouldPreserveOriginalData()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Important contract content");
        SetupMockTsa();

        // Act
        var result = await _service.CreateAsync(data, "contract.txt");

        // Assert — extract and compare
        var (fileName, extractedData) = _service.Extract(result.ContainerBytes);
        fileName.Should().Be("contract.txt");
        extractedData.Should().BeEquivalentTo(data);
    }

    [Fact]
    public async Task CreateAsync_WithEmptyData_ShouldThrow()
    {
        var act = () => _service.CreateAsync(Array.Empty<byte>(), "empty.txt");
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task CreateAsync_WithInvalidFileName_ShouldThrow()
    {
        var data = new byte[] { 1, 2, 3 };
        SetupMockTsa();

        var act = () => _service.CreateAsync(data, "path/to/file.txt");
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task CreateAsync_WithMimetypeFileName_ShouldThrow()
    {
        var data = new byte[] { 1, 2, 3 };
        SetupMockTsa();

        var act = () => _service.CreateAsync(data, "mimetype");
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public void Extract_WithInvalidZip_ShouldThrow()
    {
        var act = () => _service.Extract(new byte[] { 1, 2, 3 });
        act.Should().Throw<Exception>();
    }

    [Fact]
    public void Extract_WithPathTraversal_ShouldReturnSanitizedFileName()
    {
        // Arrange — craft a malicious container with path traversal in the entry name
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            // Malicious entry with path traversal
            var dataEntry = zip.CreateEntry("../../../evil.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("malicious content"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var containerBytes = ms.ToArray();

        // Act
        var (fileName, _) = _service.Extract(containerBytes);

        // Assert — path traversal stripped, only the base filename remains
        fileName.Should().Be("evil.txt");
    }

    [Fact]
    public void Verify_WithEmptyBytes_ShouldThrow()
    {
        var act = () => _service.Verify(Array.Empty<byte>());
        act.Should().Throw<ArgumentException>();
    }

    [Fact]
    public void Verify_WithInvalidZip_ShouldReturnInvalid()
    {
        var result = _service.Verify(new byte[] { 0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 });
        result.IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task CreateAsync_ExceedingMaxFileSize_ShouldThrow()
    {
        var data = new byte[10 * 1024 * 1024 + 1]; // 10 MB + 1 byte
        SetupMockTsa();

        var act = () => _service.CreateAsync(data, "large.bin");
        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*exceeds the maximum allowed size*");
    }

    [Fact]
    public async Task CreateAsync_WithMaxFileSizeDisabled_ShouldNotThrow()
    {
        var options = new AsicTimestampOptions { MaxFileSize = null };
        var service = new AsicService(_mockTsa, options);
        var data = new byte[11 * 1024 * 1024]; // 11 MB
        data[0] = 1; // ensure non-empty

        _mockTsa.RequestTimestampAsync(
            Arg.Any<byte[]>(),
            Arg.Any<HashAlgorithmName>(),
            Arg.Any<CancellationToken>())
            .Returns(new TimestampResult
            {
                TokenBytes = CreateFakeTimestampToken(),
                Timestamp = DateTimeOffset.UtcNow
            });

        var act = () => service.CreateAsync(data, "large.bin");
        await act.Should().NotThrowAsync();
    }

    [Fact]
    public async Task CreateExtendedAsync_ExceedingMaxFileSize_ShouldThrow()
    {
        var files = new List<(string FileName, byte[] Data)>
        {
            ("small.txt", new byte[] { 1, 2, 3 }),
            ("large.bin", new byte[10 * 1024 * 1024 + 1]) // 10 MB + 1 byte
        };
        SetupMockTsa();

        var act = () => _service.CreateExtendedAsync(files);
        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*exceeds the maximum allowed size*");
    }

    [Fact]
    public void Extract_ExceedingMaxFileSize_ShouldThrow()
    {
        // Build a container with a data entry that exceeds MaxFileSize
        var options = new AsicTimestampOptions { MaxFileSize = 5 };
        var service = new AsicService(_mockTsa, options);

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            var dataEntry = zip.CreateEntry("test.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("this content exceeds 5 bytes"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var act = () => service.Extract(ms.ToArray());
        act.Should().Throw<InvalidAsicContainerException>().WithMessage("*exceeds the maximum allowed size*");
    }

    [Fact]
    public void Verify_ExceedingMaxFileSize_ShouldReturnInvalid()
    {
        // Build a container with a data entry that exceeds MaxFileSize
        var options = new AsicTimestampOptions { MaxFileSize = 5 };
        var service = new AsicService(_mockTsa, options);

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            var dataEntry = zip.CreateEntry("test.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("this content exceeds 5 bytes"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        // Verify catches the exception and returns a failed result
        var result = service.Verify(ms.ToArray());
        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("exceeds the maximum allowed size");
    }

    [Fact]
    public void ExtractAll_ExceedingMaxFileSize_ShouldThrow()
    {
        // Build an ASiC-E-style container with an oversized entry
        var options = new AsicTimestampOptions { MaxFileSize = 5 };
        var service = new AsicService(_mockTsa, options);

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            var dataEntry = zip.CreateEntry("large.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("this content exceeds 5 bytes"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var act = () => service.ExtractAll(ms.ToArray());
        act.Should().Throw<InvalidAsicContainerException>().WithMessage("*exceeds the maximum allowed size*");
    }

    #region Timestamp Renewal Tests

    private static readonly string[] ChainAfterOneRenewal =
    [
        "META-INF/timestamp.tst",
        "META-INF/timestamp-002.tst"
    ];

    private static readonly string[] ChainAfterTwoRenewals =
    [
        "META-INF/timestamp.tst",
        "META-INF/timestamp-002.tst",
        "META-INF/timestamp-003.tst"
    ];

    [Fact]
    public async Task RenewAsync_ShouldAddArchiveTimestampToContainer()
    {
        // Arrange — create a container first
        var data = Encoding.UTF8.GetBytes("Hello, renewal!");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");

        // Act
        var renewResult = await _service.RenewAsync(createResult.ContainerBytes);

        // Assert — both timestamp files should exist
        using var zip = new ZipArchive(new MemoryStream(renewResult.ContainerBytes), ZipArchiveMode.Read);
        zip.GetEntry("META-INF/timestamp.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp-002.tst").Should().NotBeNull();
        renewResult.Timestamp.Should().NotBe(default);
        renewResult.DataHash.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task RenewAsync_ShouldPreserveOriginalContainerContents()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Preserved content");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "document.txt");

        // Act
        var renewResult = await _service.RenewAsync(createResult.ContainerBytes);

        // Assert — data file should be unchanged
        var (fileName, extractedData) = _service.Extract(renewResult.ContainerBytes);
        fileName.Should().Be("document.txt");
        extractedData.Should().BeEquivalentTo(data);
    }

    [Fact]
    public async Task RenewAsync_MultipleRenewals_ShouldIncrementEntryNames()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Multiple renewals");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");

        // Act — renew 3 times
        var renew1 = await _service.RenewAsync(createResult.ContainerBytes);
        var renew2 = await _service.RenewAsync(renew1.ContainerBytes);
        var renew3 = await _service.RenewAsync(renew2.ContainerBytes);

        // Assert — all 4 timestamps should exist with correct names
        using var zip = new ZipArchive(new MemoryStream(renew3.ContainerBytes), ZipArchiveMode.Read);
        zip.GetEntry("META-INF/timestamp.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp-002.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp-003.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp-004.tst").Should().NotBeNull();
    }

    [Fact]
    public async Task RenewAsync_WithEmptyBytes_ShouldThrow()
    {
        var act = () => _service.RenewAsync(Array.Empty<byte>());
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task RenewAsync_WithNoTimestamp_ShouldThrow()
    {
        // Build a container without a timestamp
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            var dataEntry = zip.CreateEntry("test.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("no timestamp"));
        }

        var act = () => _service.RenewAsync(ms.ToArray());
        await act.Should().ThrowAsync<InvalidAsicContainerException>();
    }

    [Fact]
    public async Task RenewAsync_Stream_ShouldWork()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Stream renewal");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");

        // Act
        using var stream = new MemoryStream(createResult.ContainerBytes);
        var renewResult = await _service.RenewAsync(stream);

        // Assert
        using var zip = new ZipArchive(new MemoryStream(renewResult.ContainerBytes), ZipArchiveMode.Read);
        zip.GetEntry("META-INF/timestamp.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp-002.tst").Should().NotBeNull();
    }

    [Fact]
    public async Task RenewAsync_PreservesMimetypeFirst()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Mimetype ordering");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");

        // Act
        var renewResult = await _service.RenewAsync(createResult.ContainerBytes);

        // Assert — mimetype should still be the first entry
        using var zip = new ZipArchive(new MemoryStream(renewResult.ContainerBytes), ZipArchiveMode.Read);
        zip.Entries[0].FullName.Should().Be("mimetype");
    }

    [Fact]
    public async Task Verify_SingleTimestamp_TimestampChainShouldBeNull()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Single timestamp");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");

        // Act
        var result = _service.Verify(createResult.ContainerBytes);

        // Assert — no chain for single-timestamp containers
        result.TimestampChain.Should().BeNull();
    }

    [Fact]
    public async Task Verify_RenewedContainer_ChainShouldStartWithTheOriginalTimestamp()
    {
        // Chain order must not come from the entry name: '-' (0x2D) sorts before '.' (0x2E),
        // so a lexicographic sort puts timestamp-002.tst ahead of the original timestamp.tst.
        var data = Encoding.UTF8.GetBytes("Chain ordering");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");
        var renew1 = await _service.RenewAsync(createResult.ContainerBytes);
        var renew2 = await _service.RenewAsync(renew1.ContainerBytes);

        // Act
        var verifyResult = _service.Verify(renew2.ContainerBytes);

        // Assert
        verifyResult.TimestampChain.Should().NotBeNull();
        verifyResult.TimestampChain!.Select(e => e.EntryName).Should().Equal(ChainAfterTwoRenewals);
    }

    [Fact]
    public async Task Verify_RenewedAsicEContainer_ChainShouldStartWithTheOriginalTimestamp()
    {
        // Same ordering rule on the ASiC-E path, which walks the chain in its own copy of the loop.
        var files = new List<(string FileName, byte[] Data)>
        {
            ("file1.txt", Encoding.UTF8.GetBytes("Extended content"))
        };
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(files);
        var renewResult = await _service.RenewAsync(createResult.ContainerBytes);

        // Act
        var verifyResult = _service.Verify(renewResult.ContainerBytes);

        // Assert
        verifyResult.TimestampChain.Should().NotBeNull();
        verifyResult.TimestampChain!.Select(e => e.EntryName).Should().Equal(ChainAfterOneRenewal);
    }

    [Fact]
    public async Task RenewAsync_SecondRenewal_ShouldCoverTheNewestToken()
    {
        // Arrange — a distinguishable token per TSA call, so the hash identifies what was covered
        var originalToken = Encoding.UTF8.GetBytes("TOKEN_ORIGINAL");
        var firstArchiveToken = Encoding.UTF8.GetBytes("TOKEN_ARCHIVE_002");
        var secondArchiveToken = Encoding.UTF8.GetBytes("TOKEN_ARCHIVE_003");

        _mockTsa.RequestTimestampAsync(
            Arg.Any<byte[]>(),
            Arg.Any<HashAlgorithmName>(),
            Arg.Any<CancellationToken>())
            .Returns(
                new TimestampResult { TokenBytes = originalToken, Timestamp = DateTimeOffset.UtcNow },
                new TimestampResult { TokenBytes = firstArchiveToken, Timestamp = DateTimeOffset.UtcNow },
                new TimestampResult { TokenBytes = secondArchiveToken, Timestamp = DateTimeOffset.UtcNow });

        var createResult = await _service.CreateAsync(Encoding.UTF8.GetBytes("Renewal target"), "test.txt");
        var renew1 = await _service.RenewAsync(createResult.ContainerBytes);

        // Act
        var renew2 = await _service.RenewAsync(renew1.ContainerBytes);

        // Assert — the second renewal chains onto timestamp-002.tst, not back onto the original
        renew2.DataHash.Should().Be(AsicCrypto.ToHexString(SHA256.HashData(firstArchiveToken)));
    }

    #endregion

    #region ASiC-E (Extended) Tests

    [Fact]
    public async Task CreateExtendedAsync_ShouldProduceValidAsicEContainer()
    {
        // Arrange
        var files = new List<(string FileName, byte[] Data)>
        {
            ("file1.pdf", Encoding.UTF8.GetBytes("PDF content")),
            ("file2.txt", Encoding.UTF8.GetBytes("Text content"))
        };
        SetupMockTsa();

        // Act
        var result = await _service.CreateExtendedAsync(files);

        // Assert
        result.ContainerBytes.Should().NotBeNullOrEmpty();
        result.HashAlgorithm.Should().Be("SHA256");
        result.DataHash.Should().NotBeNullOrEmpty();

        using var zip = new ZipArchive(new MemoryStream(result.ContainerBytes), ZipArchiveMode.Read);

        // mimetype must be first and ASiC-E
        zip.Entries[0].FullName.Should().Be("mimetype");
        using var reader = new StreamReader(zip.Entries[0].Open());
        reader.ReadToEnd().Should().Be("application/vnd.etsi.asic-e+zip");

        // Data files should exist
        zip.GetEntry("file1.pdf").Should().NotBeNull();
        zip.GetEntry("file2.txt").Should().NotBeNull();

        // Manifest and timestamp should exist
        zip.GetEntry("META-INF/ASiCManifest.xml").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/README.txt").Should().NotBeNull();
    }

    [Fact]
    public async Task CreateExtendedAsync_ContainerShouldContainManifest()
    {
        // Arrange
        var files = new List<(string FileName, byte[] Data)>
        {
            ("file1.pdf", Encoding.UTF8.GetBytes("PDF content")),
            ("file2.txt", Encoding.UTF8.GetBytes("Text content"))
        };
        SetupMockTsa();

        // Act
        var result = await _service.CreateExtendedAsync(files);

        // Assert
        using var zip = new ZipArchive(new MemoryStream(result.ContainerBytes), ZipArchiveMode.Read);
        var manifestEntry = zip.GetEntry("META-INF/ASiCManifest.xml");
        manifestEntry.Should().NotBeNull();

        using var stream = manifestEntry!.Open();
        var doc = XDocument.Load(stream);

        // Verify namespace
        XNamespace ns = "http://uri.etsi.org/02918/v1.2.1#";
        doc.Root!.Name.Should().Be(ns + "ASiCManifest");

        // Verify SigReference
        var sigRef = doc.Root.Element(ns + "SigReference");
        sigRef.Should().NotBeNull();
        sigRef!.Attribute("URI")!.Value.Should().Be("META-INF/timestamp.tst");
        sigRef.Attribute("MimeType")!.Value.Should().Be("application/vnd.etsi.timestamp-token");

        // Verify DataObjectReferences
        var dataRefs = doc.Root.Elements(ns + "DataObjectReference").ToList();
        dataRefs.Should().HaveCount(2);

        dataRefs[0].Attribute("URI")!.Value.Should().Be("file1.pdf");
        dataRefs[0].Attribute("MimeType")!.Value.Should().Be("application/pdf");
        // ETSI imports DigestMethod/DigestValue from XML-DSig, not the ASiC namespace
        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        dataRefs[0].Element(ns + "DigestMethod").Should().BeNull();
        dataRefs[0].Element(ds + "DigestMethod")!.Attribute("Algorithm")!.Value
            .Should().Be("http://www.w3.org/2001/04/xmlenc#sha256");
        dataRefs[0].Element(ds + "DigestValue")!.Value.Should().NotBeNullOrEmpty();

        dataRefs[1].Attribute("URI")!.Value.Should().Be("file2.txt");
        dataRefs[1].Attribute("MimeType")!.Value.Should().Be("text/plain");
    }

    [Fact]
    public async Task CreateExtendedAsync_ShouldPreserveAllData()
    {
        // Arrange
        var file1Data = Encoding.UTF8.GetBytes("First file content");
        var file2Data = Encoding.UTF8.GetBytes("Second file content");
        var files = new List<(string FileName, byte[] Data)>
        {
            ("first.txt", file1Data),
            ("second.txt", file2Data)
        };
        SetupMockTsa();

        // Act
        var result = await _service.CreateExtendedAsync(files);

        // Assert — extract all and compare
        var extracted = _service.ExtractAll(result.ContainerBytes);
        extracted.Should().HaveCount(2);
        extracted[0].FileName.Should().Be("first.txt");
        extracted[0].Data.Should().BeEquivalentTo(file1Data);
        extracted[1].FileName.Should().Be("second.txt");
        extracted[1].Data.Should().BeEquivalentTo(file2Data);
    }

    [Fact]
    public async Task CreateExtendedAsync_WithDuplicateFileNames_ShouldThrow()
    {
        var files = new List<(string FileName, byte[] Data)>
        {
            ("file.txt", new byte[] { 1 }),
            ("file.txt", new byte[] { 2 })
        };
        SetupMockTsa();

        var act = () => _service.CreateExtendedAsync(files);
        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*Duplicate*");
    }

    [Fact]
    public async Task CreateExtendedAsync_WithEmptyFileList_ShouldThrow()
    {
        var files = new List<(string FileName, byte[] Data)>();

        var act = () => _service.CreateExtendedAsync(files);
        await act.Should().ThrowAsync<ArgumentException>().WithMessage("*At least one file*");
    }

    [Fact]
    public async Task CreateExtendedAsync_ManifestDigestsShouldMatchFileContent()
    {
        // Arrange
        var file1Data = Encoding.UTF8.GetBytes("Content 1");
        var file2Data = Encoding.UTF8.GetBytes("Content 2");
        var files = new List<(string FileName, byte[] Data)>
        {
            ("a.txt", file1Data),
            ("b.pdf", file2Data)
        };
        SetupMockTsa();

        // Act
        var result = await _service.CreateExtendedAsync(files);

        // Assert — verify manifest digests match actual file hashes
        using var zip = new ZipArchive(new MemoryStream(result.ContainerBytes), ZipArchiveMode.Read);
        var manifestEntry = zip.GetEntry("META-INF/ASiCManifest.xml")!;
        using var stream = manifestEntry.Open();
        var doc = XDocument.Load(stream);

        XNamespace ns = "http://uri.etsi.org/02918/v1.2.1#";
        var dataRefs = doc.Root!.Elements(ns + "DataObjectReference").ToList();

        var expectedHash1 = Convert.ToBase64String(SHA256.HashData(file1Data));
        var expectedHash2 = Convert.ToBase64String(SHA256.HashData(file2Data));

        XNamespace ds = "http://www.w3.org/2000/09/xmldsig#";
        dataRefs[0].Element(ds + "DigestValue")!.Value.Should().Be(expectedHash1);
        dataRefs[1].Element(ds + "DigestValue")!.Value.Should().Be(expectedHash2);
    }

    [Fact]
    public async Task Verify_AsicEContainer_ShouldDetectContainerType()
    {
        // Arrange — build a minimal ASiC-E container
        var files = new List<(string FileName, byte[] Data)>
        {
            ("doc.txt", Encoding.UTF8.GetBytes("Hello"))
        };
        SetupMockTsa();

        var createResult = await _service.CreateExtendedAsync(files);

        // Act
        var verifyResult = _service.Verify(createResult.ContainerBytes);

        // Assert — should detect as ASiC-E (MIME type step reflects it)
        var mimeStep = verifyResult.Steps.FirstOrDefault(s => s.Name == "MIME type");
        mimeStep.Should().NotBeNull();
        mimeStep!.Detail.Should().Contain("ASiC-E");
        verifyResult.FileNames.Should().Contain("doc.txt");
    }

    [Fact]
    public void ExtractAll_ShouldReturnAllFiles_ForAsicS()
    {
        // Arrange — build a simple ASiC-S container manually
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            var dataEntry = zip.CreateEntry("test.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("test content"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        // Act
        var result = _service.ExtractAll(ms.ToArray());

        // Assert
        result.Should().HaveCount(1);
        result[0].FileName.Should().Be("test.txt");
    }

    [Fact]
    public async Task ExtractAll_ShouldReturnAllFiles_ForAsicE()
    {
        // Arrange
        var file1Data = Encoding.UTF8.GetBytes("File 1");
        var file2Data = Encoding.UTF8.GetBytes("File 2");
        var file3Data = Encoding.UTF8.GetBytes("File 3");
        var files = new List<(string FileName, byte[] Data)>
        {
            ("one.txt", file1Data),
            ("two.pdf", file2Data),
            ("three.json", file3Data)
        };
        SetupMockTsa();

        var createResult = await _service.CreateExtendedAsync(files);

        // Act
        var extracted = _service.ExtractAll(createResult.ContainerBytes);

        // Assert
        extracted.Should().HaveCount(3);
        extracted.Select(e => e.FileName).Should().BeEquivalentTo(["one.txt", "two.pdf", "three.json"]);
        extracted[0].Data.Should().BeEquivalentTo(file1Data);
        extracted[1].Data.Should().BeEquivalentTo(file2Data);
        extracted[2].Data.Should().BeEquivalentTo(file3Data);
    }

    [Fact]
    public async Task Verify_AsicE_WithUnreferencedZipEntry_ShouldReportItWithoutFailing()
    {
        // Arrange — a complete ASiC-E container, then an extra ZIP entry smuggled
        // in without touching the ASiCManifest.
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(
            [("doc.txt", Encoding.UTF8.GetBytes("Hello"))]);
        var tampered = AddZipEntry(createResult.ContainerBytes, "injected.txt", "not covered");

        // Act
        var clean = _service.Verify(createResult.ContainerBytes);
        var result = _service.Verify(tampered);

        // Assert — the injected entry adds no failing step, so it cannot flip the verdict.
        // (These unit tests feed a non-DER placeholder token, so the token steps fail either
        // way; IsValid staying true against a real token is covered in the integration set.)
        FailedStepNames(result).Should().BeEquivalentTo(FailedStepNames(clean));
        result.FileNames.Should().BeEquivalentTo(["doc.txt"]);

        // The uncovered entry is reported, and surfaced as a step.
        result.UnreferencedFileNames.Should().BeEquivalentTo(["injected.txt"]);

        var step = result.Steps.FirstOrDefault(s => s.Name == "Manifest completeness");
        step.Should().NotBeNull();
        step!.Passed.Should().BeTrue();
        step.Detail.Should().Contain("injected.txt");
    }

    [Fact]
    public async Task Verify_AsicE_WhenEveryEntryIsReferenced_ShouldReportNoUnreferencedFileNames()
    {
        // Arrange
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(
            [("one.txt", Encoding.UTF8.GetBytes("1")), ("two.txt", Encoding.UTF8.GetBytes("2"))]);

        // Act
        var result = _service.Verify(createResult.ContainerBytes);

        // Assert — empty, not null: the check ran and found nothing uncovered.
        result.UnreferencedFileNames.Should().NotBeNull();
        result.UnreferencedFileNames.Should().BeEmpty();

        var step = result.Steps.FirstOrDefault(s => s.Name == "Manifest completeness");
        step.Should().NotBeNull();
        step!.Passed.Should().BeTrue();
    }

    [Fact]
    public async Task Verify_AsicS_ShouldLeaveUnreferencedFileNamesNull()
    {
        // Arrange — ASiC-S has no manifest, so completeness does not apply.
        SetupMockTsa();
        var createResult = await _service.CreateAsync(Encoding.UTF8.GetBytes("data"), "test.txt");

        // Act
        var result = _service.Verify(createResult.ContainerBytes);

        // Assert
        result.UnreferencedFileNames.Should().BeNull();
        result.Steps.Should().NotContain(s => s.Name == "Manifest completeness");
    }

    [Fact]
    public async Task ExtractAll_AsicE_ShouldOmitUnreferencedZipEntries()
    {
        // Arrange
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(
            [("doc.txt", Encoding.UTF8.GetBytes("Hello"))]);
        var tampered = AddZipEntry(createResult.ContainerBytes, "injected.txt", "not covered");

        // Act
        var extracted = _service.ExtractAll(tampered);

        // Assert — only what the ASiCManifest covers comes back.
        extracted.Select(e => e.FileName).Should().BeEquivalentTo(["doc.txt"]);
    }

    [Fact]
    public async Task Extract_AsicE_ShouldReturnAManifestReferencedFile_NotWhicheverIsFirstInTheZip()
    {
        // Arrange — Extract takes the first data entry in ZIP order, and whoever rebuilt the
        // ZIP chose that order. Put an unreferenced entry ahead of the real one.
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(
            [("doc.txt", Encoding.UTF8.GetBytes("Covered"))]);
        var tampered = InsertDataEntryFirst(createResult.ContainerBytes, "injected.txt", "Never timestamped");

        // Act
        var (fileName, data) = _service.Extract(tampered);

        // Assert — the covered file, not the one the attacker placed first.
        fileName.Should().Be("doc.txt");
        Encoding.UTF8.GetString(data).Should().Be("Covered");
    }

    [Fact]
    public void ExtractAll_AsicE_WithUnparseableManifest_ShouldReturnEveryDataEntry()
    {
        // Arrange — a manifest that is not XML at all.
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            AddEntry(zip, "mimetype", "application/vnd.etsi.asic-e+zip");
            AddEntry(zip, "a.txt", "AAA");
            AddEntry(zip, "b.txt", "BBB");
            AddEntry(zip, "META-INF/ASiCManifest.xml", "this is not xml");
            AddEntry(zip, "META-INF/timestamp.tst", "FAKE_TOKEN");
        }

        var containerBytes = ms.ToArray();

        // Act + Assert — extraction falls back to every data entry rather than returning
        // nothing, which is safe only because Verify rejects the container outright. Both
        // halves are asserted together so the coupling cannot be broken silently.
        _service.ExtractAll(containerBytes).Select(e => e.FileName)
            .Should().BeEquivalentTo(["a.txt", "b.txt"]);

        var verifyResult = _service.Verify(containerBytes);
        verifyResult.IsValid.Should().BeFalse();
        verifyResult.Error.Should().Contain("ASiCManifest");
    }

    private static void AddEntry(ZipArchive zip, string name, string content)
    {
        var entry = zip.CreateEntry(name, CompressionLevel.Optimal);
        using var stream = entry.Open();
        stream.Write(Encoding.UTF8.GetBytes(content));
    }

    /// <summary>
    /// Rebuilds a container with an extra data entry placed ahead of every existing one,
    /// so ZIP order no longer agrees with the ASiCManifest.
    /// </summary>
    private static byte[] InsertDataEntryFirst(byte[] containerBytes, string entryName, string content)
    {
        using var source = new ZipArchive(new MemoryStream(containerBytes), ZipArchiveMode.Read);
        using var ms = new MemoryStream();
        using (var target = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimetype = source.GetEntry("mimetype")!;
            AddEntry(target, "mimetype", new StreamReader(mimetype.Open()).ReadToEnd());
            AddEntry(target, entryName, content);

            foreach (var entry in source.Entries.Where(e => e.FullName != "mimetype"))
            {
                var copy = target.CreateEntry(entry.FullName, CompressionLevel.Optimal);
                using var from = entry.Open();
                using var to = copy.Open();
                from.CopyTo(to);
            }
        }

        return ms.ToArray();
    }

    private static IEnumerable<string> FailedStepNames(AsicVerifyResult result)
        => result.Steps.Where(s => !s.Passed).Select(s => s.Name);

    /// <summary>Appends a data ZIP entry to a container without updating the ASiCManifest.</summary>
    private static byte[] AddZipEntry(byte[] containerBytes, string entryName, string content)
    {
        using var ms = new MemoryStream();
        ms.Write(containerBytes, 0, containerBytes.Length);
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Update, leaveOpen: true))
        {
            var entry = zip.CreateEntry(entryName, CompressionLevel.Optimal);
            using var stream = entry.Open();
            stream.Write(Encoding.UTF8.GetBytes(content));
        }

        return ms.ToArray();
    }

    [Fact]
    public async Task CreateExtendedAsync_ShouldReportEveryFileNameAndHash()
    {
        // Arrange
        var one = Encoding.UTF8.GetBytes("File one");
        var two = Encoding.UTF8.GetBytes("File two");
        SetupMockTsa();

        // Act
        var result = await _service.CreateExtendedAsync([("one.txt", one), ("two.pdf", two)]);

        // Assert — names in the order supplied ...
        result.FileNames.Should().Equal("one.txt", "two.pdf");

        // ... and a hex hash per file, matching a hash computed independently.
        result.FileHashes.Should().NotBeNull();
        result.FileHashes!.Keys.Should().BeEquivalentTo(["one.txt", "two.pdf"]);
        result.FileHashes["one.txt"].Should().Be(Convert.ToHexString(SHA256.HashData(one)).ToLowerInvariant());
        result.FileHashes["two.pdf"].Should().Be(Convert.ToHexString(SHA256.HashData(two)).ToLowerInvariant());

        // DataHash stays the manifest hash for ASiC-E — not any file's hash.
        result.FileHashes.Values.Should().NotContain(result.DataHash);
    }

    [Fact]
    public async Task CreateExtendedAsync_FileHashesShouldMatchManifestDigests()
    {
        // Arrange — the reported hashes must be the very ones written to the manifest,
        // or a caller recording them would record something the container does not claim.
        SetupMockTsa();

        // Act
        var result = await _service.CreateExtendedAsync(
            [("a.txt", Encoding.UTF8.GetBytes("AAA")), ("b.txt", Encoding.UTF8.GetBytes("BBB"))]);

        // Assert
        using var zip = new ZipArchive(new MemoryStream(result.ContainerBytes), ZipArchiveMode.Read);
        var manifest = XDocument.Parse(new StreamReader(zip.GetEntry("META-INF/ASiCManifest.xml")!.Open()).ReadToEnd());
        var ns = XNamespace.Get("http://uri.etsi.org/02918/v1.2.1#");

        foreach (var dataRef in manifest.Root!.Elements(ns + "DataObjectReference"))
        {
            var uri = dataRef.Attribute("URI")!.Value;
            var manifestDigest = Convert.FromBase64String(
                dataRef.Element(XNamespace.Get("http://www.w3.org/2000/09/xmldsig#") + "DigestValue")!.Value);
            result.FileHashes![uri].Should().Be(Convert.ToHexString(manifestDigest).ToLowerInvariant());
        }
    }

    [Fact]
    public async Task CreateAsync_ShouldReportTheSingleFileNameAndHash()
    {
        // Arrange — ASiC-S populates both too, so callers need not branch on profile.
        var data = Encoding.UTF8.GetBytes("payload");
        SetupMockTsa();

        // Act
        var result = await _service.CreateAsync(data, "test.txt");

        // Assert
        result.FileNames.Should().Equal("test.txt");
        result.FileHashes.Should().NotBeNull();
        result.FileHashes!["test.txt"].Should().Be(result.DataHash);
    }

    [Fact]
    public async Task RenewAsync_ShouldLeaveFileNamesAndHashesNull()
    {
        // Arrange — renewal adds a token and touches no data file, so it reports none.
        SetupMockTsa();
        var created = await _service.CreateAsync(Encoding.UTF8.GetBytes("payload"), "test.txt");

        // Act
        var renewed = await _service.RenewAsync(created.ContainerBytes);

        // Assert
        renewed.FileNames.Should().BeNull();
        renewed.FileHashes.Should().BeNull();
    }

    #endregion

    #region Stream overloads

    [Fact]
    public async Task CreateToStreamAsync_ShouldWriteTheSameContainerAsTheBufferingOverload()
    {
        // Arrange — the streaming path must produce a real ASiC-S container, not a near-miss.
        var payload = Encoding.UTF8.GetBytes("Streamed payload");
        SetupMockTsa();

        // Act
        using var output = new MemoryStream();
        var streamResult = await _service.CreateToStreamAsync(
            new MemoryStream(payload), "test.txt", output);
        var bufferedResult = await _service.CreateAsync(payload, "test.txt");

        // Assert — same entries, in the same order, with the same content.
        using var streamed = new ZipArchive(new MemoryStream(output.ToArray()), ZipArchiveMode.Read);
        using var buffered = new ZipArchive(new MemoryStream(bufferedResult.ContainerBytes), ZipArchiveMode.Read);

        streamed.Entries.Select(e => e.FullName)
            .Should().Equal(buffered.Entries.Select(e => e.FullName));

        foreach (var entry in buffered.Entries)
        {
            var counterpart = streamed.GetEntry(entry.FullName);
            counterpart.Should().NotBeNull($"'{entry.FullName}' should exist in the streamed container");
            ReadAll(counterpart!).Should().BeEquivalentTo(ReadAll(entry), $"content of '{entry.FullName}'");
        }

        // The reported metadata agrees with the buffering path too.
        streamResult.DataHash.Should().Be(bufferedResult.DataHash);
        streamResult.HashAlgorithm.Should().Be(bufferedResult.HashAlgorithm);
        streamResult.FileNames.Should().Equal("test.txt");
        streamResult.FileHashes!["test.txt"].Should().Be(streamResult.DataHash);
        streamResult.BytesWritten.Should().Be(output.Length);
    }

    [Fact]
    public async Task CreateToStreamAsync_ShouldProduceAContainerThatVerifies()
    {
        // Arrange
        SetupMockTsa();

        // Act
        using var output = new MemoryStream();
        await _service.CreateToStreamAsync(
            new MemoryStream(Encoding.UTF8.GetBytes("Round trip")), "doc.txt", output);

        // Assert — the structural steps pass; token steps need a real token (integration).
        var result = _service.Verify(output.ToArray());
        result.Steps.Should().Contain(s => s.Name == "MIME type" && s.Passed);
        result.Steps.Should().Contain(s => s.Name == "Data file" && s.Passed);
        result.FileName.Should().Be("doc.txt");
    }

    [Fact]
    public async Task CreateToStreamAsync_WithNonSeekableData_ShouldThrow()
    {
        // Arrange — the hash must reach the TSA before any byte is written, so the input is
        // read twice; a forward-only stream cannot serve that and must be rejected loudly.
        SetupMockTsa();
        using var forwardOnly = new ForwardOnlyStream(Encoding.UTF8.GetBytes("payload"));

        // Act
        var act = () => _service.CreateToStreamAsync(forwardOnly, "test.txt", new MemoryStream());

        // Assert
        (await act.Should().ThrowAsync<ArgumentException>())
            .WithMessage("*seekable*");
    }

    [Fact]
    public async Task CreateToStreamAsync_WithSigningCertificate_ShouldThrowNotSupported()
    {
        // Arrange — a CAdES signature needs the whole payload in memory, which is precisely
        // what this overload promises not to do. Refuse rather than silently buffer.
        using var certificate = SelfSignedCertificate();
        var options = new AsicTimestampOptions { SigningCertificate = certificate };
        var service = new AsicService(_mockTsa, options);
        SetupMockTsa();

        // Act
        var act = () => service.CreateToStreamAsync(
            new MemoryStream(Encoding.UTF8.GetBytes("payload")), "test.txt", new MemoryStream());

        // Assert
        await act.Should().ThrowAsync<NotSupportedException>();
    }

    [Fact]
    public async Task CreateToStreamAsync_ExceedingMaxFileSize_ShouldThrow()
    {
        // Arrange
        var options = new AsicTimestampOptions { MaxFileSize = 8 };
        var service = new AsicService(_mockTsa, options);
        SetupMockTsa();

        // Act
        var act = () => service.CreateToStreamAsync(
            new MemoryStream(new byte[64]), "big.bin", new MemoryStream());

        // Assert — enforced from the stream's length, before a single byte is written.
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task Verify_StreamOverload_ShouldMatchTheByteArrayOverload()
    {
        // Arrange
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync(
            [("one.txt", Encoding.UTF8.GetBytes("1")), ("two.txt", Encoding.UTF8.GetBytes("2"))]);

        // Act
        var fromBytes = _service.Verify(created.ContainerBytes);
        var fromStream = _service.Verify(new MemoryStream(created.ContainerBytes));

        // Assert — step for step, the same verdict.
        fromStream.Steps.Select(s => (s.Name, s.Passed, s.Detail))
            .Should().Equal(fromBytes.Steps.Select(s => (s.Name, s.Passed, s.Detail)));
        fromStream.IsValid.Should().Be(fromBytes.IsValid);
        fromStream.DataHash.Should().Be(fromBytes.DataHash);
        fromStream.FileNames.Should().Equal(fromBytes.FileNames!);
    }

    [Fact]
    public void Verify_StreamOverload_WithNonSeekableStream_ShouldThrow()
    {
        // Arrange — ZipArchive would silently buffer it all, so refuse instead of pretending.
        using var forwardOnly = new ForwardOnlyStream(new byte[32]);

        // Act
        var act = () => _service.Verify(forwardOnly);

        // Assert
        act.Should().Throw<ArgumentException>().WithMessage("*seekable*");
    }

    [Fact]
    public async Task ExtractToStreamAsync_ShouldWriteTheDataFileAndReturnItsName()
    {
        // Arrange
        var payload = Encoding.UTF8.GetBytes("Extract me");
        SetupMockTsa();
        var created = await _service.CreateAsync(payload, "doc.txt");

        // Act
        using var output = new MemoryStream();
        var fileName = await _service.ExtractToStreamAsync(
            new MemoryStream(created.ContainerBytes), output);

        // Assert
        fileName.Should().Be("doc.txt");
        output.ToArray().Should().BeEquivalentTo(payload);
    }

    [Fact]
    public async Task ExtractToStreamAsync_AsicE_ShouldSkipUnreferencedZipEntries()
    {
        // Arrange — same coverage rule as Extract: ZIP order must not decide what comes out.
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync(
            [("doc.txt", Encoding.UTF8.GetBytes("Covered"))]);
        var tampered = InsertDataEntryFirst(created.ContainerBytes, "injected.txt", "Never timestamped");

        // Act
        using var output = new MemoryStream();
        var fileName = await _service.ExtractToStreamAsync(new MemoryStream(tampered), output);

        // Assert
        fileName.Should().Be("doc.txt");
        Encoding.UTF8.GetString(output.ToArray()).Should().Be("Covered");
    }

    [Fact]
    public async Task CreateToStreamAsync_ShouldNotAllocateTheWholePayload()
    {
        // This is the whole point of the overload, so assert it rather than trusting it: a
        // 64 MB payload must not produce anything like 64 MB of allocation. The byte[] path
        // allocates the payload at least twice over (input array plus container array).
        const int payloadSize = 64 * 1024 * 1024;
        var options = new AsicTimestampOptions { MaxFileSize = null };
        var service = new AsicService(_mockTsa, options);
        SetupMockTsa();

        var payloadPath = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName() + ".bin");

        try
        {
            using (var file = File.Create(payloadPath))
            {
                var chunk = new byte[64 * 1024];
                for (var written = 0; written < payloadSize; written += chunk.Length)
                    file.Write(chunk, 0, chunk.Length);
            }

            using var input = File.OpenRead(payloadPath);
            using var output = new MemoryStream();

            var before = GC.GetTotalAllocatedBytes(precise: true);
            await service.CreateToStreamAsync(input, "big.bin", output);
            var allocated = GC.GetTotalAllocatedBytes(precise: true) - before;

            // Generous ceiling — the point is the order of magnitude, not a tight budget.
            allocated.Should().BeLessThan(payloadSize / 8,
                "the payload should be hashed and copied in chunks, never materialised");
        }
        finally
        {
            if (File.Exists(payloadPath))
                File.Delete(payloadPath);
        }
    }

    private static X509Certificate2 SelfSignedCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=AsicSharp Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static byte[] ReadAll(ZipArchiveEntry entry)
    {
        using var stream = entry.Open();
        using var ms = new MemoryStream();
        stream.CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>A readable stream that cannot seek, like a network or pipe stream.</summary>
    private sealed class ForwardOnlyStream : Stream
    {
        private readonly MemoryStream _inner;

        public ForwardOnlyStream(byte[] data) => _inner = new MemoryStream(data);

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => _inner.Position;
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                _inner.Dispose();
            base.Dispose(disposing);
        }
    }

    #endregion

    #region Stream and file-based creation

    [Fact]
    public async Task CreateAsync_StreamOverload_ShouldProduceValidContainer()
    {
        // Arrange
        var data = Encoding.UTF8.GetBytes("Stream data");
        SetupMockTsa();

        // Act
        using var stream = new MemoryStream(data);
        var result = await _service.CreateAsync(stream, "stream-test.txt");

        // Assert
        result.ContainerBytes.Should().NotBeNullOrEmpty();
        var (fileName, extractedData) = _service.Extract(result.ContainerBytes);
        fileName.Should().Be("stream-test.txt");
        extractedData.Should().BeEquivalentTo(data);
    }

    [Fact]
    public async Task CreateAsync_WithNullData_ShouldThrow()
    {
        var act = () => _service.CreateAsync((byte[])null!, "test.txt");
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task CreateAsync_WithNullFileName_ShouldThrow()
    {
        var act = () => _service.CreateAsync(new byte[] { 1 }, null!);
        await act.Should().ThrowAsync<ArgumentException>();
    }

    [Fact]
    public async Task CreateFromFileAsync_HappyPath_ShouldCreateContainer()
    {
        // Arrange
        SetupMockTsa();
        var tempFile = Path.GetTempFileName();
        try
        {
            var data = Encoding.UTF8.GetBytes("File content for testing");
            File.WriteAllBytes(tempFile, data);

            // Act
            var result = await _service.CreateFromFileAsync(tempFile);

            // Assert
            result.ContainerBytes.Should().NotBeNullOrEmpty();
            var (_, extractedData) = _service.Extract(result.ContainerBytes);
            extractedData.Should().BeEquivalentTo(data);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task CreateFromFileAsync_MissingFile_ShouldThrowFileNotFoundException()
    {
        var act = () => _service.CreateFromFileAsync("/nonexistent/path/ghost.txt");
        await act.Should().ThrowAsync<FileNotFoundException>();
    }

    [Fact]
    public async Task CreateExtendedFromFilesAsync_MissingFile_ShouldThrowFileNotFoundException()
    {
        string[] paths = ["/nonexistent/ghost.pdf"];
        var act = () => _service.CreateExtendedFromFilesAsync(paths);
        await act.Should().ThrowAsync<FileNotFoundException>();
    }

    #endregion

    #region VerifyFile and RenewFile

    [Fact]
    public async Task VerifyFile_HappyPath_ShouldReturnResult()
    {
        // Arrange
        SetupMockTsa();
        var data = Encoding.UTF8.GetBytes("Verify file content");
        var createResult = await _service.CreateAsync(data, "doc.txt");
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tempFile, createResult.ContainerBytes);

            // Act
            var result = _service.VerifyFile(tempFile);

            // Assert
            result.Steps.Should().NotBeEmpty();
            result.FileName.Should().Be("doc.txt");
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public void VerifyFile_MissingFile_ShouldThrowFileNotFoundException()
    {
        var act = () => _service.VerifyFile("/nonexistent/container.asics");
        act.Should().Throw<FileNotFoundException>();
    }

    [Fact]
    public async Task RenewFileAsync_HappyPath_ShouldReturnResult()
    {
        // Arrange
        SetupMockTsa();
        var data = Encoding.UTF8.GetBytes("Renew file content");
        var createResult = await _service.CreateAsync(data, "doc.txt");
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tempFile, createResult.ContainerBytes);

            // Act
            var result = await _service.RenewFileAsync(tempFile);

            // Assert
            result.ContainerBytes.Should().NotBeNullOrEmpty();
            result.Timestamp.Should().NotBe(default);
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task RenewFileAsync_MissingFile_ShouldThrowFileNotFoundException()
    {
        var act = () => _service.RenewFileAsync("/nonexistent/container.asics");
        await act.Should().ThrowAsync<FileNotFoundException>();
    }

    #endregion

    #region Verification edge cases

    [Fact]
    public void Verify_MissingMimetypeEntry_ShouldReturnFailedMimeStep()
    {
        // Build a ZIP without a mimetype entry
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var dataEntry = zip.CreateEntry("test.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("some data"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var result = _service.Verify(ms.ToArray());

        var mimeStep = result.Steps.FirstOrDefault(s => s.Name == "MIME type");
        mimeStep.Should().NotBeNull();
        mimeStep!.Passed.Should().BeFalse();
        mimeStep.Detail.Should().Contain("Missing");
    }

    [Fact]
    public void Verify_WrongMimetypeContent_ShouldReturnFailedMimeStep()
    {
        // Build a ZIP with wrong mimetype content
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/zip");

            var dataEntry = zip.CreateEntry("test.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("some data"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var result = _service.Verify(ms.ToArray());

        var mimeStep = result.Steps.FirstOrDefault(s => s.Name == "MIME type");
        mimeStep.Should().NotBeNull();
        mimeStep!.Passed.Should().BeFalse();
        mimeStep.Detail.Should().Contain("Unexpected");
    }

    [Fact]
    public void Verify_NoDataFile_ShouldReturnInvalid()
    {
        // Build a container with mimetype and timestamp but no data file
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8))
                writer.Write("application/vnd.etsi.asic-s+zip");

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var result = _service.Verify(ms.ToArray());

        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("No data file");
    }

    [Fact]
    public async Task Verify_RenewedContainer_TimestampChainShouldBePopulated()
    {
        // Arrange — create and renew
        var data = Encoding.UTF8.GetBytes("Chain test");
        SetupMockTsa();
        var createResult = await _service.CreateAsync(data, "test.txt");
        var renewResult = await _service.RenewAsync(createResult.ContainerBytes);

        // Act
        var verifyResult = _service.Verify(renewResult.ContainerBytes);

        // Assert
        verifyResult.TimestampChain.Should().NotBeNull();
        verifyResult.TimestampChain.Should().HaveCount(2);
        verifyResult.TimestampChain![0].Order.Should().Be(1);
        verifyResult.TimestampChain[1].Order.Should().Be(2);
    }

    #endregion

    #region ASiC-E verification edge cases

    [Fact]
    public async Task Verify_AsicE_TamperedDataFile_ShouldFailDigestStep()
    {
        // Arrange — create a valid ASiC-E then tamper with a data file
        var files = new List<(string FileName, byte[] Data)>
        {
            ("file1.txt", Encoding.UTF8.GetBytes("Original content"))
        };
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(files);

        var tamperedBytes = TamperDataFileInContainer(createResult.ContainerBytes, "file1.txt", "Tampered content");

        // Act
        var result = _service.Verify(tamperedBytes);

        // Assert
        result.IsValid.Should().BeFalse();
        var digestStep = result.Steps.FirstOrDefault(s => s.Name.Contains("file1.txt"));
        digestStep.Should().NotBeNull();
        digestStep!.Passed.Should().BeFalse();
        digestStep.Detail.Should().Contain("mismatch");
    }

    [Fact]
    public void Verify_AsicE_MissingManifest_ShouldReturnInvalid()
    {
        // Build an ASiC-E container (by mimetype) but without an ASiCManifest.xml
        var noBom = new UTF8Encoding(false);
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), noBom))
                writer.Write("application/vnd.etsi.asic-e+zip");

            var dataEntry = zip.CreateEntry("doc.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("some data"));

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var result = _service.Verify(ms.ToArray());

        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("ASiCManifest");
    }

    [Fact]
    public void Verify_AsicE_MalformedManifestXml_ShouldReturnInvalid()
    {
        // Build an ASiC-E container with invalid XML in the manifest
        var noBom = new UTF8Encoding(false);
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), noBom))
                writer.Write("application/vnd.etsi.asic-e+zip");

            var dataEntry = zip.CreateEntry("doc.txt", CompressionLevel.Optimal);
            using (var stream = dataEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("some data"));

            var manifestEntry = zip.CreateEntry("META-INF/ASiCManifest.xml", CompressionLevel.Optimal);
            using (var writer = new StreamWriter(manifestEntry.Open(), noBom))
                writer.Write("<<< not valid XML >>>");

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var result = _service.Verify(ms.ToArray());

        result.IsValid.Should().BeFalse();
        result.Error.Should().Contain("Invalid ASiCManifest XML");
    }

    [Fact]
    public void Verify_AsicE_MissingReferencedFile_ShouldReturnInvalid()
    {
        // Build an ASiC-E container with a manifest that references a non-existent file
        var ns = "http://uri.etsi.org/02918/v1.2.1#";
        var manifestXml = $@"<?xml version=""1.0"" encoding=""utf-8""?>
<ASiCManifest xmlns=""{ns}"">
  <SigReference URI=""META-INF/timestamp.tst"" MimeType=""application/vnd.etsi.timestamp-token"" />
  <DataObjectReference URI=""ghost.pdf"" MimeType=""application/pdf"">
    <DigestMethod Algorithm=""http://www.w3.org/2001/04/xmlenc#sha256"" />
    <DigestValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</DigestValue>
  </DataObjectReference>
</ASiCManifest>";
        var noBom = new UTF8Encoding(false);

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using (var writer = new StreamWriter(mimeEntry.Open(), noBom))
                writer.Write("application/vnd.etsi.asic-e+zip");

            var manifestEntry = zip.CreateEntry("META-INF/ASiCManifest.xml", CompressionLevel.Optimal);
            using (var writer = new StreamWriter(manifestEntry.Open(), noBom))
                writer.Write(manifestXml);

            var tsEntry = zip.CreateEntry("META-INF/timestamp.tst", CompressionLevel.Optimal);
            using (var stream = tsEntry.Open())
                stream.Write(Encoding.UTF8.GetBytes("FAKE_TOKEN"));
        }

        var result = _service.Verify(ms.ToArray());

        result.IsValid.Should().BeFalse();
        var ghostStep = result.Steps.FirstOrDefault(s => s.Detail != null && s.Detail.Contains("ghost.pdf"));
        ghostStep.Should().NotBeNull();
        ghostStep!.Passed.Should().BeFalse();
        ghostStep.Detail.Should().Contain("not found in container");
    }

    #endregion

    #region GetContainerType

    [Fact]
    public async Task GetContainerType_AsicSContainer_ShouldReturnSimple()
    {
        var data = Encoding.UTF8.GetBytes("Simple container");
        SetupMockTsa();
        var result = await _service.CreateAsync(data, "test.txt");

        _service.GetContainerType(result.ContainerBytes).Should().Be(AsicContainerType.Simple);
    }

    [Fact]
    public async Task GetContainerType_AsicEContainer_ShouldReturnExtended()
    {
        var files = new List<(string FileName, byte[] Data)>
        {
            ("doc.txt", Encoding.UTF8.GetBytes("Extended container"))
        };
        SetupMockTsa();
        var result = await _service.CreateExtendedAsync(files);

        _service.GetContainerType(result.ContainerBytes).Should().Be(AsicContainerType.Extended);
    }

    [Fact]
    public void GetContainerType_RandomBytes_ShouldReturnNone()
    {
        _service.GetContainerType(new byte[] { 1, 2, 3, 4, 5 }).Should().Be(AsicContainerType.None);
    }

    [Fact]
    public void GetContainerType_EmptyBytes_ShouldReturnNone()
    {
        _service.GetContainerType(Array.Empty<byte>()).Should().Be(AsicContainerType.None);
    }

    [Fact]
    public void GetContainerType_NullBytes_ShouldReturnNone()
    {
        _service.GetContainerType(null!).Should().Be(AsicContainerType.None);
    }

    [Fact]
    public void GetContainerType_ZipWithUnknownMimetype_ShouldReturnNone()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var mimeEntry = zip.CreateEntry("mimetype", CompressionLevel.NoCompression);
            using var writer = new StreamWriter(mimeEntry.Open(), Encoding.UTF8);
            writer.Write("application/zip");
        }

        _service.GetContainerType(ms.ToArray()).Should().Be(AsicContainerType.None);
    }

    [Fact]
    public void GetContainerType_ZipWithManifestButNoMimetype_ShouldReturnExtended()
    {
        // Fallback detection: ASiCManifest.xml present without proper mimetype
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var manifestEntry = zip.CreateEntry("META-INF/ASiCManifest.xml", CompressionLevel.Optimal);
            using var writer = new StreamWriter(manifestEntry.Open(), Encoding.UTF8);
            writer.Write("<ASiCManifest/>");
        }

        _service.GetContainerType(ms.ToArray()).Should().Be(AsicContainerType.Extended);
    }

    [Fact]
    public async Task GetContainerType_AsicSMimetypeWithManifest_ShouldAgreeWithVerify()
    {
        // Verify routes on manifest presence over the mimetype; the probe must too.
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync([("a.txt", Encoding.UTF8.GetBytes("A"))]);
        var relabelled = ReplaceEntry(created.ContainerBytes, "mimetype", "application/vnd.etsi.asic-s+zip");

        _service.GetContainerType(relabelled).Should().Be(AsicContainerType.Extended);
        _service.Verify(relabelled).Steps.Should().Contain(s => s.Name == "ASiCManifest");
    }

    #endregion

    #region Review fixes: manifest namespace, duplicates, renewal, CAdES

    [Fact]
    public void Verify_AsicE_LegacyAsicNamespaceDigests_ShouldStillVerifyFileDigest()
    {
        // Containers written before the XML-DSig fix carry DigestValue in the ASiC namespace.
        var data = Encoding.UTF8.GetBytes("legacy");
        var manifestXml = $@"<?xml version=""1.0"" encoding=""utf-8""?>
<ASiCManifest xmlns=""http://uri.etsi.org/02918/v1.2.1#"">
  <SigReference URI=""META-INF/timestamp.tst"" MimeType=""application/vnd.etsi.timestamp-token"" />
  <DataObjectReference URI=""a.txt"" MimeType=""text/plain"">
    <DigestMethod Algorithm=""http://www.w3.org/2001/04/xmlenc#sha256"" />
    <DigestValue>{Convert.ToBase64String(SHA256.HashData(data))}</DigestValue>
  </DataObjectReference>
</ASiCManifest>";

        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            AddEntry(zip, "mimetype", "application/vnd.etsi.asic-e+zip");
            AddEntry(zip, "a.txt", "legacy");
            AddEntry(zip, "META-INF/ASiCManifest.xml", manifestXml);
            AddEntry(zip, "META-INF/timestamp.tst", "FAKE_TOKEN");
        }

        var result = _service.Verify(ms.ToArray());

        result.Steps.Should().Contain(s => s.Name == "Data file: a.txt" && s.Passed);
    }

    [Fact]
    public async Task Verify_DuplicateDataEntryName_ShouldFailContainerStructure()
    {
        SetupMockTsa();
        var created = await _service.CreateAsync(Encoding.UTF8.GetBytes("original"), "contract.pdf");
        var shadowed = AddZipEntry(created.ContainerBytes, "contract.pdf", "tampered");

        var result = _service.Verify(shadowed);

        result.IsValid.Should().BeFalse();
        FailedStepNames(result).Should().Contain("Container structure");
        result.Error.Should().Contain("Duplicate ZIP entry name");
    }

    [Fact]
    public async Task Verify_AsicE_CaseVariantDuplicateEntry_ShouldFailContainerStructure()
    {
        // Distinct in the ZIP, but the same file once extracted on Windows or macOS.
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync([("Report.pdf", Encoding.UTF8.GetBytes("original"))]);
        var shadowed = AddZipEntry(created.ContainerBytes, "report.pdf", "tampered");

        _service.Verify(shadowed).IsValid.Should().BeFalse();
    }

    [Fact]
    public async Task Extract_DuplicateDataEntryName_ShouldThrowInvalidContainer()
    {
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync([("contract.pdf", Encoding.UTF8.GetBytes("original"))]);
        var shadowed = AddZipEntry(created.ContainerBytes, "contract.pdf", "tampered");

        _service.Invoking(s => s.Extract(shadowed)).Should().Throw<InvalidAsicContainerException>();
        _service.Invoking(s => s.ExtractAll(shadowed)).Should().Throw<InvalidAsicContainerException>();
        await _service.Awaiting(s => s.ExtractToStreamAsync(new MemoryStream(shadowed), new MemoryStream()))
            .Should().ThrowAsync<InvalidAsicContainerException>();
    }

    [Fact]
    public async Task RenewFileAsync_ShouldRewriteTheFileInPlace()
    {
        SetupMockTsa();
        var created = await _service.CreateAsync(Encoding.UTF8.GetBytes("archive me"), "doc.txt");
        var tempFile = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(tempFile, created.ContainerBytes);

            var result = await _service.RenewFileAsync(tempFile);

            File.ReadAllBytes(tempFile).Should().Equal(result.ContainerBytes);
            using var zip = new ZipArchive(File.OpenRead(tempFile), ZipArchiveMode.Read);
            zip.GetEntry("META-INF/timestamp-002.tst").Should().NotBeNull();
            File.Exists(tempFile + ".renew.tmp").Should().BeFalse();
        }
        finally
        {
            File.Delete(tempFile);
        }
    }

    [Fact]
    public async Task CreateAsync_WithSigningCertificate_ShouldTimestampTheSignatureValueWithConfiguredAlgorithm()
    {
        // id-aa-signatureTimeStampToken must cover SignerInfo.signature (RFC 3161 App. A),
        // and the CMS digest must follow the configured algorithm rather than fixed SHA-256.
        using var certificate = SelfSignedCertificate();
        var options = new AsicTimestampOptions
        {
            SigningCertificate = certificate,
            HashAlgorithm = HashAlgorithmName.SHA512
        };
        var service = new AsicService(_mockTsa, options);
        _mockTsa.RequestTimestampAsync(Arg.Any<byte[]>(), Arg.Any<HashAlgorithmName>(), Arg.Any<CancellationToken>())
            .Returns(new TimestampResult
            {
                TokenBytes = [0x04, 0x01, 0x00], // DER OCTET STRING: SignedCms re-encodes attribute values
                Timestamp = DateTimeOffset.UtcNow
            });

        var created = await service.CreateAsync(Encoding.UTF8.GetBytes("signed"), "doc.txt");

        using var zip = new ZipArchive(new MemoryStream(created.ContainerBytes), ZipArchiveMode.Read);
        var signedCms = new SignedCms(new ContentInfo(Encoding.UTF8.GetBytes("signed")), detached: true);
        signedCms.Decode(ReadAll(zip.GetEntry("META-INF/signature.p7s")!));
        var signerInfo = signedCms.SignerInfos[0];

        signerInfo.DigestAlgorithm.Value.Should().Be("2.16.840.1.101.3.4.2.3"); // SHA-512
        signerInfo.UnsignedAttributes.Cast<CryptographicAttributeObject>()
            .Should().Contain(a => a.Oid.Value == "1.2.840.113549.1.9.16.2.14");

        var expectedHash = SHA512.HashData(signerInfo.GetSignature());
        await _mockTsa.Received(1).RequestTimestampAsync(
            Arg.Is<byte[]>(h => h.SequenceEqual(expectedHash)),
            HashAlgorithmName.SHA512,
            Arg.Any<CancellationToken>());
    }

    /// <summary>Rebuilds a container with one entry's content replaced, order preserved.</summary>
    private static byte[] ReplaceEntry(byte[] containerBytes, string entryName, string content) =>
        ReplaceEntry(containerBytes, entryName, Encoding.UTF8.GetBytes(content));

    private static byte[] ReplaceEntry(byte[] containerBytes, string entryName, byte[] content)
    {
        using var source = new ZipArchive(new MemoryStream(containerBytes), ZipArchiveMode.Read);
        using var ms = new MemoryStream();
        using (var target = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var entry in source.Entries)
            {
                if (entry.FullName == entryName)
                {
                    using var replaced = target.CreateEntry(entryName).Open();
                    replaced.Write(content);
                    continue;
                }

                var copy = target.CreateEntry(entry.FullName, CompressionLevel.Optimal);
                using var from = entry.Open();
                using var to = copy.Open();
                from.CopyTo(to);
            }
        }

        return ms.ToArray();
    }

    #endregion

    #region Verification with real tokens (in-memory TSA)

    [Fact]
    public async Task Verify_TokenHashAlgorithmDiffersFromOptions_ShouldReportDataHashInTokenAlgorithm()
    {
        using var tsa = new TestTimestampAuthority();
        var sha512Options = new AsicTimestampOptions { HashAlgorithm = HashAlgorithmName.SHA512 };
        var creator = new AsicService(tsa.CreateClient(sha512Options), sha512Options);
        var data = Encoding.UTF8.GetBytes("hash algorithm follows the token");
        var created = await creator.CreateAsync(data, "doc.txt");

        var verifier = new AsicService(tsa.CreateClient(), new AsicTimestampOptions()); // SHA-256 default
        var result = verifier.Verify(created.ContainerBytes);

        result.IsValid.Should().BeTrue();
        result.HashAlgorithm.Should().Be("SHA512");
        result.DataHash.Should().BeEquivalentTo(Convert.ToHexString(SHA512.HashData(data)));
    }

    [Fact]
    public async Task Verify_TokenWithTrailingBytes_ShouldFailDecode()
    {
        using var tsa = new TestTimestampAuthority();
        var service = new AsicService(tsa.CreateClient(), _options);
        var created = await service.CreateAsync(Encoding.UTF8.GetBytes("trailing"), "doc.txt");

        using var zip = new ZipArchive(new MemoryStream(created.ContainerBytes), ZipArchiveMode.Read);
        var token = ReadAll(zip.GetEntry(AsicConstants.TimestampEntryPath)!);
        var tampered = ReplaceEntry(created.ContainerBytes, AsicConstants.TimestampEntryPath, [.. token, 0x00]);

        var result = service.Verify(tampered);

        result.IsValid.Should().BeFalse();
        result.Steps.Should().Contain(s => s.Name == "Timestamp token decode" && !s.Passed
            && s.Detail!.Contains("trailing", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Verify_TokenWithUnknownHashAlgorithm_ShouldFailDecodeWithoutThrowing()
    {
        using var tsa = new TestTimestampAuthority();
        var service = new AsicService(tsa.CreateClient(), _options);
        var created = await service.CreateAsync(Encoding.UTF8.GetBytes("unknown oid"), "doc.txt");
        var token = tsa.IssueToken(new byte[32], new Oid("1.2.3.4.5"));
        var tampered = ReplaceEntry(created.ContainerBytes, AsicConstants.TimestampEntryPath, token);

        var result = service.Verify(tampered);

        result.IsValid.Should().BeFalse();
        result.Steps.Should().Contain(s => s.Name == "Timestamp token decode" && !s.Passed);
    }

    [Fact]
    public async Task Verify_ModifiedData_ShouldFailHashButKeepTsaSignatureValid()
    {
        using var tsa = new TestTimestampAuthority();
        var service = new AsicService(tsa.CreateClient(), _options);
        var created = await service.CreateAsync(Encoding.UTF8.GetBytes("original"), "doc.txt");
        var tampered = TamperDataFileInContainer(created.ContainerBytes, "doc.txt", "modified");

        var result = service.Verify(tampered);

        result.IsValid.Should().BeFalse();
        result.Steps.Should().Contain(s => s.Name == "Timestamp signature" && s.Passed);
        FailedStepNames(result).Should().Equal("Data hash match");
    }

    #endregion

    #region ASiCManifest URI and digest interop

    [Fact]
    public async Task CreateExtendedAsync_FileNameWithSpace_ShouldPercentEncodeManifestUriAndVerify()
    {
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync([("my file.txt", Encoding.UTF8.GetBytes("spaced"))]);

        using (var zip = new ZipArchive(new MemoryStream(created.ContainerBytes), ZipArchiveMode.Read))
        {
            var manifest = Encoding.UTF8.GetString(ReadAll(zip.GetEntry(AsicConstants.AsicManifestEntryPath)!));
            manifest.Should().Contain("URI=\"my%20file.txt\"");
            zip.GetEntry("my file.txt").Should().NotBeNull();
        }

        var result = _service.Verify(created.ContainerBytes);
        result.Steps.Should().Contain(s => s.Name == "Data file: my file.txt" && s.Passed);
        result.UnreferencedFileNames.Should().BeNullOrEmpty();
    }

    [Fact]
    public async Task Verify_AsicE_LiteralUnencodedUri_ShouldStillResolve()
    {
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync([("my file.txt", Encoding.UTF8.GetBytes("spaced"))]);
        var legacy = RewriteManifest(created.ContainerBytes, m => m.Replace("my%20file.txt", "my file.txt", StringComparison.Ordinal));

        var result = _service.Verify(legacy);

        result.Steps.Should().Contain(s => s.Name == "Data file: my file.txt" && s.Passed);
    }

    [Fact]
    public async Task Verify_AsicE_DigestValueWithWhitespace_ShouldMatch()
    {
        SetupMockTsa();
        var created = await _service.CreateExtendedAsync([("a.txt", Encoding.UTF8.GetBytes("wrapped digest"))]);
        var wrapped = RewriteManifest(created.ContainerBytes, m =>
        {
            var start = m.IndexOf("DigestValue>", StringComparison.Ordinal) + "DigestValue>".Length;
            return m.Insert(start + 10, "\n  ").Insert(start, "\n  ");
        });

        var result = _service.Verify(wrapped);

        result.Steps.Should().Contain(s => s.Name == "Data file: a.txt" && s.Passed);
    }

    private static byte[] RewriteManifest(byte[] containerBytes, Func<string, string> rewrite)
    {
        using var zip = new ZipArchive(new MemoryStream(containerBytes), ZipArchiveMode.Read);
        var manifest = Encoding.UTF8.GetString(ReadAll(zip.GetEntry(AsicConstants.AsicManifestEntryPath)!));
        return ReplaceEntry(containerBytes, AsicConstants.AsicManifestEntryPath, rewrite(manifest));
    }

    #endregion

    #region ValidateFileName

    [Fact]
    public async Task CreateAsync_WithMetaInfPrefixedFileName_ShouldSucceed()
    {
        // A file literally named "META-INFSummary.pdf" should be allowed
        // since it doesn't contain path separators
        var data = new byte[] { 1, 2, 3 };
        SetupMockTsa();

        var result = await _service.CreateAsync(data, "META-INFSummary.pdf");
        result.ContainerBytes.Should().NotBeNullOrEmpty();
    }

    [Fact]
    public async Task CreateAsync_WithMetaInfExactName_ShouldThrow()
    {
        var data = new byte[] { 1, 2, 3 };
        SetupMockTsa();

        var act = () => _service.CreateAsync(data, "META-INF");
        await act.Should().ThrowAsync<ArgumentException>();
    }

    #endregion

    #region CreateExtendedFromFilesAsync + Extract on ASiC-E

    [Fact]
    public async Task CreateExtendedFromFilesAsync_HappyPath_ShouldCreateContainer()
    {
        SetupMockTsa();
        var tempDir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(tempDir);
        try
        {
            var file1 = Path.Combine(tempDir, "a.txt");
            var file2 = Path.Combine(tempDir, "b.pdf");
            File.WriteAllText(file1, "File A content");
            File.WriteAllBytes(file2, new byte[] { 1, 2, 3 });

            // Act
            var result = await _service.CreateExtendedFromFilesAsync(new[] { file1, file2 });

            // Assert
            result.ContainerBytes.Should().NotBeNullOrEmpty();
            var extracted = _service.ExtractAll(result.ContainerBytes);
            extracted.Should().HaveCount(2);
            extracted.Select(e => e.FileName).Should().BeEquivalentTo(["a.txt", "b.pdf"]);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task Extract_OnAsicEContainer_ShouldReturnFirstDataFile()
    {
        // Arrange
        var files = new List<(string FileName, byte[] Data)>
        {
            ("first.txt", Encoding.UTF8.GetBytes("First")),
            ("second.txt", Encoding.UTF8.GetBytes("Second"))
        };
        SetupMockTsa();
        var result = await _service.CreateExtendedAsync(files);

        // Act — Extract returns only the first manifest-referenced data file for ASiC-E
        var (fileName, data) = _service.Extract(result.ContainerBytes);

        // Assert
        fileName.Should().Be("first.txt");
        data.Should().BeEquivalentTo(Encoding.UTF8.GetBytes("First"));
    }

    [Fact]
    public async Task RenewAsync_OnAsicEContainer_ShouldAddArchiveTimestamp()
    {
        // Arrange
        var files = new List<(string FileName, byte[] Data)>
        {
            ("doc.txt", Encoding.UTF8.GetBytes("Extended renewal"))
        };
        SetupMockTsa();
        var createResult = await _service.CreateExtendedAsync(files);

        // Act
        var renewResult = await _service.RenewAsync(createResult.ContainerBytes);

        // Assert
        using var zip = new ZipArchive(new MemoryStream(renewResult.ContainerBytes), ZipArchiveMode.Read);
        zip.GetEntry("META-INF/timestamp.tst").Should().NotBeNull();
        zip.GetEntry("META-INF/timestamp-002.tst").Should().NotBeNull();
    }

    #endregion

    private void SetupMockTsa()
    {
        _mockTsa.RequestTimestampAsync(
            Arg.Any<byte[]>(),
            Arg.Any<HashAlgorithmName>(),
            Arg.Any<CancellationToken>())
            .Returns(new TimestampResult
            {
                TokenBytes = CreateFakeTimestampToken(),
                Timestamp = DateTimeOffset.UtcNow
            });
    }

    /// <summary>
    /// Creates a minimal fake token for container structure tests.
    /// Real timestamp verification tests need integration tests with an actual TSA.
    /// </summary>
    private static byte[] CreateFakeTimestampToken()
    {
        // This is a minimal DER-encoded structure, not a real timestamp.
        // Real integration tests should hit an actual TSA.
        return Encoding.UTF8.GetBytes("FAKE_TIMESTAMP_TOKEN_FOR_STRUCTURE_TESTS");
    }

    private static byte[] TamperDataFileInContainer(byte[] containerBytes, string fileName, string newContent)
    {
        using var inputMs = new MemoryStream(containerBytes);
        using var inputZip = new ZipArchive(inputMs, ZipArchiveMode.Read);

        using var outputMs = new MemoryStream();
        using (var outputZip = new ZipArchive(outputMs, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var entry in inputZip.Entries)
            {
                var newEntry = outputZip.CreateEntry(entry.FullName,
                    entry.FullName == "mimetype" ? CompressionLevel.NoCompression : CompressionLevel.Optimal);

                using var entryStream = newEntry.Open();
                if (entry.FullName == fileName)
                {
                    // Replace with tampered content
                    entryStream.Write(Encoding.UTF8.GetBytes(newContent));
                }
                else
                {
                    using var originalStream = entry.Open();
                    originalStream.CopyTo(entryStream);
                }
            }
        }

        return outputMs.ToArray();
    }
}
