using System.Diagnostics.CodeAnalysis;


namespace FluentCertificates;

/// <summary>
/// An SSH key algorithm together with the parameters that make it concrete: Ed25519, ECDSA on one of the three
/// NIST curves, RSA with a key length, or the ML-DSA-44 + Ed25519 hybrid.
/// </summary>
/// <remarks>
/// Every instance is a key type OpenSSH supports, so there is no way to name one it does not. Fixed choices are
/// static fields (<see cref="Ed25519"/>); RSA, which takes a key length, is a static method
/// (<see cref="RSA(int)"/>).
/// </remarks>
public sealed record SshKeyAlgorithm
{
    /// <summary>Ed25519 (<c>ssh-ed25519</c>).</summary>
    public static readonly SshKeyAlgorithm Ed25519 = new(SshKeyTypes.Ed25519);

    /// <summary>ECDSA on nistp256 (<c>ecdsa-sha2-nistp256</c>).</summary>
    public static readonly SshKeyAlgorithm ECDsaP256 = new(SshKeyTypes.NistP256);

    /// <summary>ECDSA on nistp384 (<c>ecdsa-sha2-nistp384</c>).</summary>
    public static readonly SshKeyAlgorithm ECDsaP384 = new(SshKeyTypes.NistP384);

    /// <summary>ECDSA on nistp521 (<c>ecdsa-sha2-nistp521</c>).</summary>
    public static readonly SshKeyAlgorithm ECDsaP521 = new(SshKeyTypes.NistP521);

    /// <summary>
    /// The ML-DSA-44 + Ed25519 hybrid (<c>ssh-mldsa44-ed25519</c>) of draft-ietf-sshm-composite-sigs-01, which
    /// OpenSSH 10.6p1 and later support. Its certificates are <c>ssh-mldsa44-ed25519-cert</c>.
    /// </summary>
    /// <remarks>
    /// Generating a key needs ML-DSA-44, which .NET 10 provides where the platform does; check
    /// <see cref="IsSupported"/>. Elsewhere, including every framework before .NET 10, <see cref="SshKey.Create"/>
    /// throws <see cref="PlatformNotSupportedException"/>. OpenSSH keeps such a key only in its own private key
    /// format, so save it with <see cref="SshKey.ExportOpenSshPrivateKeyPem"/>, not as PKCS#8.
    /// </remarks>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly SshKeyAlgorithm MLDsa44WithEd25519 = new(SshKeyTypes.MLDsa44Ed25519);


    /// <summary>RSA (<c>ssh-rsa</c>) with the default key length of 4096 bits.</summary>
    public static SshKeyAlgorithm RSA() => RSA(4096);


    /// <summary>RSA (<c>ssh-rsa</c>) with the specified key length.</summary>
    /// <param name="keyLength">The key length in bits.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="keyLength"/> is not positive.</exception>
    public static SshKeyAlgorithm RSA(int keyLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keyLength);
        return new SshKeyAlgorithm(SshKeyTypes.Rsa) { KeyLength = keyLength };
    }


    private SshKeyAlgorithm(string keyType)
        => KeyType = keyType;


    /// <summary>Gets the SSH key type of the keys this generates, such as <c>ssh-ed25519</c>.</summary>
    public string KeyType { get; }

    /// <summary>Gets the key length in bits for RSA, or <see langword="null"/> for the other algorithms.</summary>
    public int? KeyLength { get; private init; }

    /// <summary>
    /// Gets whether keys of this algorithm can be generated, and their signatures checked, on this runtime and
    /// platform. Only <see cref="MLDsa44WithEd25519"/> can be unavailable: it needs ML-DSA-44, which .NET 10
    /// provides where the platform does.
    /// </summary>
    public bool IsSupported
    {
        get
        {
#pragma warning disable FLUENTCERT001 // Checking availability is not use of the experimental surface
            return KeyType != SshKeyTypes.MLDsa44Ed25519 || KeyAlgorithm.MLDsa44.IsSupported;
#pragma warning restore FLUENTCERT001
        }
    }
}
