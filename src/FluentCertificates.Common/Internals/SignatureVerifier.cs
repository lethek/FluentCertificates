using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

internal static class SignatureVerifier
{
    /// <summary>
    /// Verifies a signature over <paramref name="tbs"/> using the issuer's public key.
    /// </summary>
    /// <param name="algorithmIdentifier">The encoded <c>AlgorithmIdentifier</c> SEQUENCE the signature was made with.</param>
    /// <param name="tbs">The signed bytes.</param>
    /// <param name="sig">The signature.</param>
    /// <param name="issuer">The certificate holding the public key.</param>
    /// <returns>True if the signature is valid; otherwise, false.</returns>
    /// <exception cref="NotSupportedException">The algorithm is not recognised, is post-quantum on a target before .NET 10, or is RSASSA-PSS with parameters .NET cannot verify.</exception>
    internal static bool VerifySignature(ReadOnlyMemory<byte> algorithmIdentifier, ReadOnlySpan<byte> tbs, ReadOnlySpan<byte> sig, X509Certificate2 issuer)
    {
        var algorithm = SignatureAlgorithm.FromAlgorithmIdentifier(algorithmIdentifier);
        SignatureAlgorithm.ThrowIfPssParametersNotVerifiable(algorithmIdentifier);

        //Each Get*PublicKey call returns a fresh instance that this method owns and must release
        switch (algorithm.Family) {
            #pragma warning disable CS0618 // Type or member is obsolete
            case KeyAlgorithmFamily.Dsa: {
                //Built from the SubjectPublicKeyInfo rather than through GetDSAPublicKey, which on Windows
                //hands back a legacy CSP key that knows no hash algorithm beyond SHA-1 and throws for the
                //SHA-256 the certificate was signed with
                using var key = DSA.Create();
                try {
                    key.ImportSubjectPublicKeyInfo(issuer.PublicKey.ExportSubjectPublicKeyInfo(), out _);
                } catch (CryptographicException) {
                    //The issuer's key is not a DSA key, which is a signature that does not verify
                    return false;
                }
                return key.VerifyData(tbs, sig, algorithm.HashAlgorithm!.Value, DSASignatureFormat.Rfc3279DerSequence);
            }
            #pragma warning restore CS0618 // Type or member is obsolete
            case KeyAlgorithmFamily.Rsa: {
                using var key = issuer.GetRSAPublicKey();
                return key != null && key.VerifyData(tbs, sig, algorithm.HashAlgorithm!.Value, algorithm.RSASignaturePadding!);
            }
            case KeyAlgorithmFamily.ECDsa: {
                using var key = KeyImporter.GetECDsaPublicKey(issuer);
                return key != null && key.VerifyData(tbs, sig, algorithm.HashAlgorithm!.Value, DSASignatureFormat.Rfc3279DerSequence);
            }
#if NET10_0_OR_GREATER
            //The post-quantum algorithms absorb the message directly, so there is no hash to pass and no
            //signature format to pick
            #pragma warning disable FLUENTCERT001 // Verifying a post-quantum signature is internal plumbing
            case KeyAlgorithmFamily.MLDsa: {
                #pragma warning disable SYSLIB5006
                using var key = issuer.GetMLDsaPublicKey();
                return key != null && key.VerifyData(tbs, sig);
                #pragma warning restore SYSLIB5006
            }
            case KeyAlgorithmFamily.SlhDsa: {
                #pragma warning disable SYSLIB5006
                using var key = issuer.GetSlhDsaPublicKey();
                return key != null && key.VerifyData(tbs, sig);
                #pragma warning restore SYSLIB5006
            }
            case KeyAlgorithmFamily.CompositeMLDsa: {
                #pragma warning disable SYSLIB5006
                using var key = issuer.GetCompositeMLDsaPublicKey();
                return key != null && key.VerifyData(tbs, sig);
                #pragma warning restore SYSLIB5006
            }
            #pragma warning restore FLUENTCERT001
#endif
            default:
                //Reached only for a post-quantum algorithm on a target before .NET 10, which cannot verify it. That is not
                //a signature that failed, so it must not read as one
                throw new NotSupportedException($"A {algorithm.Family} signature cannot be verified on this target framework");
        }
    }
}
