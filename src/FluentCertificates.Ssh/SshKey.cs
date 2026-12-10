using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

using NSecAlgorithm = NSec.Cryptography.SignatureAlgorithm;
using NSecKey = NSec.Cryptography.Key;
using NSecKeyBlobFormat = NSec.Cryptography.KeyBlobFormat;
using NSecKeyCreationParameters = NSec.Cryptography.KeyCreationParameters;
using NSecKeyExportPolicies = NSec.Cryptography.KeyExportPolicies;


namespace FluentCertificates;

/// <summary>
/// An SSH key pair: RSA, ECDSA on nistp256, nistp384 or nistp521, or Ed25519. It signs in SSH signature
/// format and exposes its public key as an <see cref="SshPublicKey"/>.
/// </summary>
/// <remarks>
/// <para>
/// An <see cref="SshKey"/> owns the key it wraps and disposes it, as <see cref="CertificateKey"/> does. Where
/// the caller supplies the key, the library never disposes the <see cref="SshKey"/>; dispose it when finished.
/// </para>
/// <para>
/// RSA keys sign with <c>rsa-sha2-512</c> unless <c>rsa-sha2-256</c> is asked for. SHA-1 <c>ssh-rsa</c>
/// signatures are never produced.
/// </para>
/// </remarks>
public sealed class SshKey : IDisposable
{
    /// <summary>Wraps an RSA or ECDSA key.</summary>
    /// <param name="key">
    /// The key to wrap: RSA, or ECDSA on nistP256, nistP384 or nistP521. This instance takes ownership of it.
    /// </param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key is of a type or curve SSH does not support.</exception>
    public SshKey(CertificateKey key)
    {
        ArgumentNullException.ThrowIfNull(key);

        var writer = new SshWriter();
        switch (key.AsAsymmetricAlgorithm) {
            case RSA rsa:
                var rsaParameters = rsa.ExportParameters(false);
                writer.WriteString(SshKeyTypes.Rsa);
                writer.WriteMPInt(rsaParameters.Exponent);
                writer.WriteMPInt(rsaParameters.Modulus);
                break;

            case ECDsa ecdsa:
                var ecParameters = ecdsa.ExportParameters(false);
                var curve = SshKeyTypes.GetCurve(ecParameters.Curve);
                writer.WriteString(curve.KeyType);
                writer.WriteString(curve.Identifier);
                writer.WriteString([0x04, ..ecParameters.Q.X!, ..ecParameters.Q.Y!]);
                break;

            default:
                throw new NotSupportedException($"SSH supports RSA, ECDSA and Ed25519 keys, not {key.Family}");
        }

        _key = key;
        PublicKey = SshPublicKey.FromBlob(writer.GetBytes(), null);
    }


    private SshKey(NSecKey key)
    {
        var writer = new SshWriter();
        writer.WriteString(SshKeyTypes.Ed25519);
        writer.WriteString(key.PublicKey.Export(NSecKeyBlobFormat.RawPublicKey));

        _key = key;
        PublicKey = SshPublicKey.FromBlob(writer.GetBytes(), null);
    }


    /// <summary>Generates a new RSA or ECDSA key.</summary>
    /// <param name="algorithm">
    /// An RSA algorithm, or ECDSA on nistP256, nistP384 or nistP521. Use <see cref="CreateEd25519"/> for an
    /// Ed25519 key.
    /// </param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="algorithm"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the algorithm is not one SSH supports.</exception>
    public static SshKey Create(KeyAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);

        return algorithm.Family switch {
            KeyAlgorithmFamily.Rsa => new SshKey(new CertificateKey(RSA.Create(algorithm.KeyLength!.Value))),
            KeyAlgorithmFamily.ECDsa => new SshKey(new CertificateKey(ECDsa.Create(SshKeyTypes.GetCurve(algorithm.Curve!.Value).NamedCurve))),
            _ => throw new NotSupportedException($"SSH supports RSA, ECDSA and Ed25519 keys, not {algorithm.Name}")
        };
    }


    /// <summary>Generates a new Ed25519 key.</summary>
    public static SshKey CreateEd25519()
        => new(new NSecKey(NSecAlgorithm.Ed25519, new NSecKeyCreationParameters { ExportPolicy = Ed25519ExportPolicy }));


    /// <summary>Gets the public half of this key. Its <see cref="SshPublicKey.Comment"/> is <see langword="null"/>.</summary>
    public SshPublicKey PublicKey { get; }


    /// <summary>
    /// Signs <paramref name="data"/>, returning an SSH signature blob: the signature format name followed by
    /// the signature, each as an SSH string. RSA keys sign with <c>rsa-sha2-512</c>.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>
    /// The signature, in format <c>rsa-sha2-512</c>, <c>ecdsa-sha2-nistp256</c>, <c>ecdsa-sha2-nistp384</c>,
    /// <c>ecdsa-sha2-nistp521</c> or <c>ssh-ed25519</c>.
    /// </returns>
    /// <exception cref="ObjectDisposedException">Thrown when this key has been disposed.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data)
        => _key is CertificateKey { AsAsymmetricAlgorithm: RSA }
            ? Sign(data, HashAlgorithmName.SHA512)
            : SignWithoutRsa(data);


    /// <summary>
    /// Signs <paramref name="data"/> with an RSA key, using <c>rsa-sha2-256</c> or <c>rsa-sha2-512</c>.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <param name="rsaHash"><see cref="HashAlgorithmName.SHA256"/> or <see cref="HashAlgorithmName.SHA512"/>.</param>
    /// <returns>The signature, as for <see cref="Sign(ReadOnlySpan{byte})"/>.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="rsaHash"/> is neither SHA-256 nor SHA-512.</exception>
    /// <exception cref="InvalidOperationException">Thrown when this is not an RSA key.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when this key has been disposed.</exception>
    public byte[] Sign(ReadOnlySpan<byte> data, HashAlgorithmName rsaHash)
    {
        if (_key is not CertificateKey { AsAsymmetricAlgorithm: RSA rsa }) {
            throw new InvalidOperationException($"Only an RSA key takes a hash algorithm; this is a {PublicKey.KeyType} key");
        }

        var format = SshKeyTypes.GetRsaSignatureFormat(rsaHash)
            ?? throw new ArgumentException($"SSH RSA signatures use SHA-256 or SHA-512, not {rsaHash.Name}", nameof(rsaHash));

        return WriteSignature(format, rsa.SignData(data, rsaHash, RSASignaturePadding.Pkcs1));
    }


    /// <summary>Verifies an SSH signature blob against this key's public key.</summary>
    /// <param name="data">The data that was signed.</param>
    /// <param name="signature">The signature, as <see cref="Sign(ReadOnlySpan{byte})"/> returns it.</param>
    /// <returns>Whether the signature is valid. See <see cref="SshPublicKey.Verify"/>.</returns>
    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        => PublicKey.Verify(data, signature);


    /// <summary>
    /// Exports the private key as an unencrypted PKCS#8 PEM string, which <c>ssh</c>, <c>ssh-add</c> and
    /// <c>ssh-keygen</c> load. OpenSSH reads an Ed25519 key in this format from version 9.6.
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when this key has been disposed.</exception>
    public string ExportPkcs8PrivateKeyPem()
    {
        switch (_key) {
            case CertificateKey key:
                return key.ExportPkcs8PrivateKeyPem();

            default:
                var pkcs8 = ((NSecKey)_key).Export(NSecKeyBlobFormat.PkixPrivateKey);
                try {
                    return PemEncoding.WriteString(PrivateKeyLabel, pkcs8);
                } finally {
                    CryptographicOperations.ZeroMemory(pkcs8);
                }
        }
    }


    /// <summary>
    /// Exports the private key as an encrypted PKCS#8 PEM string, which OpenSSH loads given the password.
    /// </summary>
    /// <param name="password">The password to encrypt with.</param>
    /// <param name="parameters">The encryption parameters.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when this key has been disposed.</exception>
    public string ExportEncryptedPkcs8PrivateKeyPem(ReadOnlySpan<char> password, PbeParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);

        switch (_key) {
            case CertificateKey key:
                return key.ExportEncryptedPkcs8PrivateKeyPem(password, parameters);

            default:
                var pkcs8 = ((NSecKey)_key).Export(NSecKeyBlobFormat.PkixPrivateKey);
                try {
                    var info = Pkcs8PrivateKeyInfo.Decode(pkcs8, out _, skipCopy: true);
                    return PemEncoding.WriteString(EncryptedPrivateKeyLabel, info.Encrypt(password, parameters));
                } finally {
                    CryptographicOperations.ZeroMemory(pkcs8);
                }
        }
    }


    /// <summary>Releases the wrapped key.</summary>
    public void Dispose()
        => _key.Dispose();


    private byte[] SignWithoutRsa(ReadOnlySpan<byte> data)
    {
        switch (_key) {
            case NSecKey ed25519:
                return WriteSignature(SshKeyTypes.Ed25519, NSecAlgorithm.Ed25519.Sign(ed25519, data));

            case CertificateKey { AsAsymmetricAlgorithm: ECDsa ecdsa }:
                var curve = SshKeyTypes.GetCurve(PublicKey.KeyType);
                var signature = ecdsa.SignData(data, curve.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                var inner = new SshWriter();
                inner.WriteMPInt(signature.AsSpan(0, curve.FieldSize));
                inner.WriteMPInt(signature.AsSpan(curve.FieldSize));
                return WriteSignature(curve.KeyType, inner.GetBytes());

            default:
                //Unreachable: the constructors admit only RSA, ECDSA and Ed25519, and Sign takes RSA itself
                throw new InvalidOperationException($"Cannot sign with a {PublicKey.KeyType} key");
        }
    }


    private static byte[] WriteSignature(string format, ReadOnlySpan<byte> signature)
    {
        var writer = new SshWriter();
        writer.WriteString(format);
        writer.WriteString(signature);
        return writer.GetBytes();
    }


    private const string PrivateKeyLabel = "PRIVATE KEY";
    private const string EncryptedPrivateKeyLabel = "ENCRYPTED PRIVATE KEY";

    //An Ed25519 key must allow export, or it could never be saved
    private const NSecKeyExportPolicies Ed25519ExportPolicy = NSecKeyExportPolicies.AllowPlaintextExport;

    private readonly IDisposable _key;
}
