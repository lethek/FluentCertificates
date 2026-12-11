namespace FluentCertificates;

/// <summary>
/// An SSH key algorithm together with the parameters that make it concrete: Ed25519, ECDSA on one of the three
/// NIST curves, or RSA with a key length.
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
}
