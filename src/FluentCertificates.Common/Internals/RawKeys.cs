using System.Security.Cryptography;


namespace FluentCertificates.Internals;

/// <summary>Reads public keys held as raw bytes, which carry nothing to say what they are.</summary>
internal static class RawKeys
{
    private const byte UncompressedPoint = 4;


    /// <exception cref="NotSupportedException">The family has no raw form.</exception>
    internal static void ThrowIfNoRawForm(KeyAlgorithm algorithm)
    {
#pragma warning disable FLUENTCERT001 // Classifying a family is not use of the experimental surface
        if (!algorithm.IsEllipticCurve && algorithm.Family != KeyAlgorithmFamily.MLDsa) {
#pragma warning restore FLUENTCERT001
            throw CreateNoRawFormException(algorithm.Family);
        }
    }


    internal static NotSupportedException CreateNoRawFormException(KeyAlgorithmFamily family)
        => new($"{family} keys have no raw public form. Only elliptic-curve and ML-DSA keys do.");


    /// <returns>A new public key, owned by the caller.</returns>
    /// <exception cref="CryptographicException">The bytes are not a public key of the algorithm.</exception>
    /// <exception cref="NotSupportedException">The family has no raw form, or the platform cannot read the key.</exception>
    internal static CertificateKey ImportPublicKey(KeyAlgorithm algorithm, ReadOnlySpan<byte> data)
    {
        ThrowIfNoRawForm(algorithm);
        var key = algorithm.IsEllipticCurve ? ImportPoint(algorithm, data) : ImportMLDsa(algorithm, data);
        key.KnownHasPrivateKey = false;
        return key;
    }


    private static CertificateKey ImportPoint(KeyAlgorithm algorithm, ReadOnlySpan<byte> data)
    {
        var curve = algorithm.Curve!.Value;
        var key = algorithm.Family == KeyAlgorithmFamily.ECDsa ? (ECAlgorithm)ECDsa.Create(curve) : ECDiffieHellman.Create(curve);
        try {
            var size = (key.KeySize + 7) / 8;
            if (data.Length != 1 + 2 * size || data[0] != UncompressedPoint) {
                throw new CryptographicException(
                    $"Expected an uncompressed point for {algorithm.Name}, which is {1 + 2 * size} bytes starting with 0x04.");
            }
            //The platform refuses a point that is not on the curve
            try {
                key.ImportParameters(new ECParameters {
                    Curve = curve,
                    Q = new ECPoint { X = data.Slice(1, size).ToArray(), Y = data.Slice(1 + size).ToArray() }
                });
            } catch (PlatformNotSupportedException ex) {
                //Windows says this of such a point. The curve itself was accepted above.
                throw new CryptographicException($"The point is not on the curve {algorithm.Name}.", ex);
            }
            return new CertificateKey(key);

        } catch {
            key.Dispose();
            throw;
        }
    }


    private static CertificateKey ImportMLDsa(KeyAlgorithm algorithm, ReadOnlySpan<byte> data)
    {
#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // The caller named the algorithm
        var parameterSet = PostQuantumSupport.GetMLDsaAlgorithmFor(algorithm);
        if (data.Length != parameterSet.PublicKeySizeInBytes) {
            throw new CryptographicException(
                $"Expected an {algorithm.Name} public key, which is {parameterSet.PublicKeySizeInBytes} bytes, but got {data.Length}.");
        }
        return new CertificateKey(MLDsa.ImportMLDsaPublicKey(parameterSet, data));
#pragma warning restore FLUENTCERT001, SYSLIB5006
#else
        throw new PlatformNotSupportedException($"{algorithm.Name} keys require .NET 10 or later.");
#endif
    }
}
