using System.Security.Cryptography;
using System.Text;

using NSecAlgorithm = NSec.Cryptography.SignatureAlgorithm;
using NSecKey = NSec.Cryptography.Key;
using NSecKeyBlobFormat = NSec.Cryptography.KeyBlobFormat;
using NSecKeyCreationParameters = NSec.Cryptography.KeyCreationParameters;
using NSecKeyExportPolicies = NSec.Cryptography.KeyExportPolicies;
using NSecPublicKey = NSec.Cryptography.PublicKey;


namespace FluentCertificates;

/// <summary>
/// An <c>ssh-mldsa44-ed25519</c> key pair, and the signing and verification draft-ietf-sshm-composite-sigs-01
/// s4.2 specifies for it.
/// </summary>
/// <remarks>
/// <para>
/// Both components sign the same message representative,
/// <c>M' = "CompositeAlgorithmSignatures2025" || Label || 0x00 || SHA-512(data)</c>. The <c>0x00</c> is the
/// length of the composite context, which SSH always leaves empty. ML-DSA-44 signs <c>M'</c> as pure ML-DSA
/// with <c>Label</c> as its context, and Ed25519 signs it as pure Ed25519. A signature is valid only when both
/// components are.
/// </para>
/// <para>
/// ML-DSA comes from .NET 10's <c>MLDsa</c>, so on earlier frameworks, or a platform without ML-DSA-44, every
/// member throws <see cref="PlatformNotSupportedException"/>. Availability is settled by
/// <see cref="KeyAlgorithm.IsSupported"/>, not by naming platforms.
/// </para>
/// </remarks>
internal sealed class SshMLDsa44Ed25519Key : IDisposable
{
    /// <summary>The composite signature label for ML-DSA-44 with Ed25519 and SHA-512.</summary>
    private static readonly byte[] Label = Encoding.ASCII.GetBytes("COMPSIG-MLDSA44-Ed25519-SHA512");

    private static readonly byte[] Prefix = Encoding.ASCII.GetBytes("CompositeAlgorithmSignatures2025");

    public const int PublicKeySize = SshKeyTypes.MLDsa44KeySize + SshKeyTypes.Ed25519KeySize;
    public const int SignatureSize = SshKeyTypes.MLDsa44SignatureSize + SshKeyTypes.Ed25519SignatureSize;


    /// <exception cref="PlatformNotSupportedException">Thrown when ML-DSA-44 is not available here.</exception>
    public static void ThrowIfUnsupported()
    {
#pragma warning disable FLUENTCERT001 // Checking availability is not use of the experimental surface
        if (!KeyAlgorithm.MLDsa44.IsSupported) {
            throw new PlatformNotSupportedException($"ML-DSA-44, half of the {SshKeyTypes.MLDsa44Ed25519} hybrid, is not available on this runtime or platform");
        }
#pragma warning restore FLUENTCERT001
    }


    /// <summary>Generates a new key pair.</summary>
    /// <exception cref="PlatformNotSupportedException">Thrown when ML-DSA-44 is not available here.</exception>
    public static SshMLDsa44Ed25519Key Generate()
    {
        ThrowIfUnsupported();
#if NET10_0_OR_GREATER
        var mlDsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        try {
            //An Ed25519 key must allow export, or it could never be saved
            var ed25519 = new NSecKey(NSecAlgorithm.Ed25519, new NSecKeyCreationParameters { ExportPolicy = NSecKeyExportPolicies.AllowPlaintextExport });
            return new SshMLDsa44Ed25519Key(mlDsa, ed25519);
        } catch {
            mlDsa.Dispose();
            throw;
        }
#else
        throw new System.Diagnostics.UnreachableException();
#endif
    }


    /// <summary>Exports the composite public key: the ML-DSA-44 key followed by the Ed25519 key.</summary>
    public byte[] ExportPublicKey()
    {
#if NET10_0_OR_GREATER
        return [.._mlDsa.ExportMLDsaPublicKey(), .._ed25519.PublicKey.Export(NSecKeyBlobFormat.RawPublicKey)];
#else
        throw new System.Diagnostics.UnreachableException();
#endif
    }


    /// <summary>Signs <paramref name="data"/>, returning the ML-DSA-44 signature followed by the Ed25519 signature.</summary>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
#if NET10_0_OR_GREATER
        var message = GetMessageRepresentative(data);
        return [.._mlDsa.SignData(message, Label), ..NSecAlgorithm.Ed25519.Sign(_ed25519, message)];
#else
        throw new System.Diagnostics.UnreachableException();
#endif
    }


    /// <summary>
    /// Verifies a composite signature, as <see cref="Sign"/> returns it, against a composite public key, as
    /// <see cref="ExportPublicKey"/> returns it.
    /// </summary>
    /// <exception cref="PlatformNotSupportedException">Thrown when ML-DSA-44 is not available here.</exception>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        ThrowIfUnsupported();
#if NET10_0_OR_GREATER
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) {
            return false;
        }

        var message = GetMessageRepresentative(data);
        using var mlDsa = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa44, publicKey[..SshKeyTypes.MLDsa44KeySize]);
        return mlDsa.VerifyData(message, signature[..SshKeyTypes.MLDsa44SignatureSize], Label)
            && NSecPublicKey.TryImport(NSecAlgorithm.Ed25519, publicKey[SshKeyTypes.MLDsa44KeySize..], NSecKeyBlobFormat.RawPublicKey, out var ed25519)
            && NSecAlgorithm.Ed25519.Verify(ed25519!, message, signature[SshKeyTypes.MLDsa44SignatureSize..]);
#else
        throw new System.Diagnostics.UnreachableException();
#endif
    }


    /// <summary>Releases both component keys.</summary>
    public void Dispose()
    {
#if NET10_0_OR_GREATER
        _mlDsa.Dispose();
        _ed25519.Dispose();
#endif
    }


#if NET10_0_OR_GREATER
    private SshMLDsa44Ed25519Key(MLDsa mlDsa, NSecKey ed25519)
    {
        _mlDsa = mlDsa;
        _ed25519 = ed25519;
    }


    /// <summary>Builds <c>M'</c>, the message both components sign. See the class remarks.</summary>
    private static byte[] GetMessageRepresentative(ReadOnlySpan<byte> data)
        => [..Prefix, ..Label, 0x00, ..SHA512.HashData(data)];


    private readonly MLDsa _mlDsa;
    private readonly NSecKey _ed25519;
#endif
}
