using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace AsicSharp.Tests;

/// <summary>
/// An in-memory RFC 3161 TSA: answers a DER timestamp request with a genuinely signed
/// TimeStampResp, so token decoding and signature checks can run without the network.
/// </summary>
internal sealed class TestTimestampAuthority : IDisposable
{
    private const string TstInfoContentType = "1.2.840.113549.1.9.16.1.4";
    private const string SigningCertificateV2 = "1.2.840.113549.1.9.16.2.47";
    private const string TimeStampingEku = "1.3.6.1.5.5.7.3.8";

    public X509Certificate2 Certificate { get; }

    public TestTimestampAuthority()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=AsicSharp Test TSA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(TimeStampingEku) }, critical: true));
        Certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    /// <summary>Builds the TimeStampResp for <paramref name="requestBytes"/>.</summary>
    /// <param name="corruptSignature">Flip a bit of the CMS signature value, as a forger or a
    /// corrupting proxy would, while leaving the structure, imprint and nonce intact.</param>
    public byte[] Respond(byte[] requestBytes, bool corruptSignature = false)
    {
        if (!Rfc3161TimestampRequest.TryDecode(requestBytes, out var request, out _))
            throw new InvalidOperationException("Not a timestamp request.");

        var tokenInfo = new Rfc3161TimestampTokenInfo(
            new Oid("1.2.3.4"),
            request.HashAlgorithmId,
            request.GetMessageHash(),
            new byte[] { 0x01 },
            DateTimeOffset.UtcNow,
            nonce: request.GetNonce());

        var signedCms = new SignedCms(new ContentInfo(new Oid(TstInfoContentType), tokenInfo.Encode()));
        var signer = new CmsSigner(SubjectIdentifierType.IssuerAndSerialNumber, Certificate)
        {
            IncludeOption = request.RequestSignerCertificate ? X509IncludeOption.EndCertOnly : X509IncludeOption.None
        };
        signer.SignedAttributes.Add(new AsnEncodedData(SigningCertificateV2, EncodeSigningCertificateV2()));
        signedCms.ComputeSignature(signer);

        var token = signedCms.Encode();
        if (corruptSignature)
        {
            // With no unsigned attributes the SignerInfo's signature value ends the encoding.
            token[^1] ^= 0x01;
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
                writer.WriteInteger(0); // PKIStatus granted
            writer.WriteEncodedValue(token);
        }

        return writer.Encode();
    }

    /// <summary>SigningCertificateV2 with one ESSCertIDv2 using the default SHA-256.</summary>
    private byte[] EncodeSigningCertificateV2()
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        using (writer.PushSequence())
        using (writer.PushSequence())
            writer.WriteOctetString(SHA256.HashData(Certificate.RawData));
        return writer.Encode();
    }

    public void Dispose() => Certificate.Dispose();
}
