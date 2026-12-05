using System.Security.Cryptography;
using System.Text;

namespace AsicSharp.Services;

/// <summary>
/// Shared cryptographic helpers used by <see cref="TsaClient"/> and <see cref="AsicService"/>.
/// </summary>
internal static class AsicCrypto
{
    public static byte[] ComputeHash(byte[] data, HashAlgorithmName algorithmName)
    {
        using var algorithm = CreateHashAlgorithm(algorithmName);
        return algorithm.ComputeHash(data);
    }

    /// <summary>
    /// Hashes a stream from its current position to its end, reading in chunks so a large
    /// file is never held in memory at once.
    /// </summary>
    public static byte[] ComputeHash(Stream data, HashAlgorithmName algorithmName)
    {
        using var algorithm = CreateHashAlgorithm(algorithmName);
        return algorithm.ComputeHash(data);
    }

    /// <summary>Async, cancellable counterpart of <see cref="ComputeHash(Stream, HashAlgorithmName)"/>.</summary>
    public static async Task<byte[]> ComputeHashAsync(
        Stream data, HashAlgorithmName algorithmName, CancellationToken cancellationToken)
    {
        using var algorithm = CreateHashAlgorithm(algorithmName);
        var buffer = new byte[81920];
        int read;
        while ((read = await data.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false)) > 0)
            algorithm.TransformBlock(buffer, 0, read, null, 0);
        algorithm.TransformFinalBlock(buffer, 0, 0);
        return algorithm.Hash!;
    }

    public static HashAlgorithm CreateHashAlgorithm(HashAlgorithmName name)
    {
        if (name == HashAlgorithmName.SHA256) return SHA256.Create();
        if (name == HashAlgorithmName.SHA384) return SHA384.Create();
        if (name == HashAlgorithmName.SHA512) return SHA512.Create();
        if (name == HashAlgorithmName.SHA1) return SHA1.Create();
        throw new ArgumentException($"Unsupported hash algorithm: {name.Name}", nameof(name));
    }

    public static string ToHexString(byte[] bytes)
    {
#if NET5_0_OR_GREATER
        return Convert.ToHexString(bytes).ToLowerInvariant();
#else
        var sb = new StringBuilder(bytes.Length * 2);
        foreach (var b in bytes)
            sb.Append(b.ToString("x2", System.Globalization.CultureInfo.InvariantCulture));
        return sb.ToString();
#endif
    }
}
