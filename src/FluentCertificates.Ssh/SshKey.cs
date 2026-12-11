using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

using NSecAlgorithm = NSec.Cryptography.SignatureAlgorithm;
using NSecKey = NSec.Cryptography.Key;
using NSecKeyBlobFormat = NSec.Cryptography.KeyBlobFormat;
using NSecKeyCreationParameters = NSec.Cryptography.KeyCreationParameters;
using NSecKeyExportPolicies = NSec.Cryptography.KeyExportPolicies;


namespace FluentCertificates;

/// <summary>
/// An SSH key pair: RSA, ECDSA on nistp256, nistp384 or nistp521, Ed25519, or the ML-DSA-44 + Ed25519 hybrid.
/// It signs in SSH signature format and exposes its public key as an <see cref="SshPublicKey"/>.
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
                throw SshKeyTypes.CreateUnsupportedAlgorithmException(key.Family.ToString());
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


    private SshKey(SshMLDsa44Ed25519Key key)
    {
        var writer = new SshWriter();
        writer.WriteString(SshKeyTypes.MLDsa44Ed25519);
        writer.WriteString(key.ExportPublicKey());

        _key = key;
        PublicKey = SshPublicKey.FromBlob(writer.GetBytes(), null);
    }


    /// <summary>Generates a new key.</summary>
    /// <param name="algorithm">The algorithm to generate a key for.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="algorithm"/> is <see langword="null"/>.</exception>
    /// <exception cref="PlatformNotSupportedException">
    /// Thrown for <see cref="SshKeyAlgorithm.MLDsa44WithEd25519"/> where ML-DSA-44 is not available.
    /// </exception>
    public static SshKey Create(SshKeyAlgorithm algorithm)
    {
        ArgumentNullException.ThrowIfNull(algorithm);

        return algorithm.KeyType switch {
            SshKeyTypes.Ed25519 => new SshKey(new NSecKey(NSecAlgorithm.Ed25519, new NSecKeyCreationParameters { ExportPolicy = Ed25519ExportPolicy })),
            SshKeyTypes.Rsa => new SshKey(new CertificateKey(RSA.Create(algorithm.KeyLength!.Value))),
            SshKeyTypes.MLDsa44Ed25519 => CreateMLDsa44Ed25519(),
            _ => new SshKey(new CertificateKey(ECDsa.Create(SshKeyTypes.GetCurve(algorithm.KeyType).NamedCurve)))
        };
    }


    /// <summary>
    /// Imports an RSA, ECDSA or Ed25519 private key from the first unencrypted PKCS#8 <c>PRIVATE KEY</c> block
    /// in <paramref name="input"/>, as <see cref="ExportPkcs8PrivateKeyPem"/> and <c>openssl genpkey</c> write it.
    /// Other PEM blocks are skipped. OpenSSH's own <c>OPENSSH PRIVATE KEY</c> format is not read.
    /// </summary>
    /// <param name="input">The PEM text.</param>
    /// <returns>A new key, which the caller owns and must dispose.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="input"/> holds no <c>PRIVATE KEY</c> block.</exception>
    /// <exception cref="CryptographicException">Thrown when the block is not a well-formed private key.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key is of a type or curve SSH does not support.</exception>
    public static SshKey ImportFromPem(ReadOnlySpan<char> input)
    {
        var pkcs8 = DecodePemBlock(input, PrivateKeyLabel)
            ?? throw new ArgumentException($"The input contains no '{PrivateKeyLabel}' PEM block", nameof(input));
        try {
            return ImportPkcs8PrivateKey(pkcs8);
        } finally {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }


    /// <summary>
    /// Imports an RSA, ECDSA or Ed25519 private key from the first encrypted PKCS#8
    /// <c>ENCRYPTED PRIVATE KEY</c> block in <paramref name="input"/>, as
    /// <see cref="ExportEncryptedPkcs8PrivateKeyPem"/> and <c>openssl genpkey</c> with a cipher write it.
    /// Other PEM blocks are skipped.
    /// </summary>
    /// <param name="input">The PEM text.</param>
    /// <param name="password">The password the key is encrypted with.</param>
    /// <returns>A new key, which the caller owns and must dispose.</returns>
    /// <exception cref="ArgumentException">Thrown when <paramref name="input"/> holds no <c>ENCRYPTED PRIVATE KEY</c> block.</exception>
    /// <exception cref="CryptographicException">
    /// Thrown when the password is wrong or the block is not a well-formed private key.
    /// </exception>
    /// <exception cref="NotSupportedException">Thrown when the key is of a type or curve SSH does not support.</exception>
    public static SshKey ImportFromEncryptedPem(ReadOnlySpan<char> input, ReadOnlySpan<char> password)
    {
        var encrypted = DecodePemBlock(input, EncryptedPrivateKeyLabel)
            ?? throw new ArgumentException($"The input contains no '{EncryptedPrivateKeyLabel}' PEM block", nameof(input));

        var pkcs8 = Pkcs8PrivateKeyInfo.DecryptAndDecode(password, encrypted, out _).Encode();
        try {
            return ImportPkcs8PrivateKey(pkcs8);
        } finally {
            CryptographicOperations.ZeroMemory(pkcs8);
        }
    }


    /// <summary>Gets the public half of this key. Its <see cref="SshPublicKey.Comment"/> is <see langword="null"/>.</summary>
    public SshPublicKey PublicKey { get; }


    /// <summary>
    /// Signs <paramref name="data"/>, returning an SSH signature blob: the signature format name followed by
    /// the signature, each as an SSH string. RSA keys sign with <c>rsa-sha2-512</c>.
    /// </summary>
    /// <param name="data">The data to sign.</param>
    /// <returns>
    /// The signature, in format <c>rsa-sha2-512</c>, <c>ecdsa-sha2-nistp256</c>, <c>ecdsa-sha2-nistp384</c>,
    /// <c>ecdsa-sha2-nistp521</c>, <c>ssh-ed25519</c> or <c>ssh-mldsa44-ed25519</c>.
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
    /// <c>ssh-keygen</c> load.
    /// </summary>
    /// <remarks>
    /// OpenSSH 9.9 and later load an Ed25519 key in this format. OpenSSH 9.7 and earlier refuse it, which
    /// includes Ubuntu 24.04's 9.6p1, and 9.8 is untested.
    /// </remarks>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    /// <exception cref="NotSupportedException">Thrown for an <c>ssh-mldsa44-ed25519</c> key, which OpenSSH cannot read as PKCS#8.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when this key has been disposed.</exception>
    public string ExportPkcs8PrivateKeyPem()
    {
        ThrowIfHybrid();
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
    /// <remarks>
    /// An Ed25519 key in this format needs OpenSSH 9.9 or later, as for <see cref="ExportPkcs8PrivateKeyPem"/>.
    /// </remarks>
    /// <param name="password">The password to encrypt with.</param>
    /// <param name="parameters">The encryption parameters.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="parameters"/> is <see langword="null"/>.</exception>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    /// <exception cref="NotSupportedException">Thrown for an <c>ssh-mldsa44-ed25519</c> key, which OpenSSH cannot read as PKCS#8.</exception>
    /// <exception cref="ObjectDisposedException">Thrown when this key has been disposed.</exception>
    public string ExportEncryptedPkcs8PrivateKeyPem(ReadOnlySpan<char> password, PbeParameters parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        ThrowIfHybrid();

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

            case SshMLDsa44Ed25519Key hybrid:
                return WriteSignature(SshKeyTypes.MLDsa44Ed25519, hybrid.Sign(data));

            case CertificateKey { AsAsymmetricAlgorithm: ECDsa ecdsa }:
                var curve = SshKeyTypes.GetCurve(PublicKey.KeyType);
                var signature = ecdsa.SignData(data, curve.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
                var inner = new SshWriter();
                inner.WriteMPInt(signature.AsSpan(0, curve.FieldSize));
                inner.WriteMPInt(signature.AsSpan(curve.FieldSize));
                return WriteSignature(curve.KeyType, inner.GetBytes());

            default:
                //Unreachable: the constructors admit only RSA, ECDSA, Ed25519 and the hybrid, and Sign takes RSA itself
                throw new InvalidOperationException($"Cannot sign with a {PublicKey.KeyType} key");
        }
    }


    /// <summary>Decodes the first PEM block labelled <paramref name="label"/>, or returns <see langword="null"/> if there is none.</summary>
    private static byte[]? DecodePemBlock(ReadOnlySpan<char> input, string label)
    {
        while (PemEncoding.TryFind(input, out var fields)) {
            if (input[fields.Label].SequenceEqual(label)) {
                var data = new byte[fields.DecodedDataLength];
                Convert.TryFromBase64Chars(input[fields.Base64Data], data, out _);
                return data;
            }
            input = input[fields.Location.End..];
        }

        return null;
    }


    /// <exception cref="CryptographicException">Thrown when <paramref name="pkcs8"/> is not a well-formed private key.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key is of a type or curve SSH does not support.</exception>
    private static SshKey ImportPkcs8PrivateKey(byte[] pkcs8)
    {
        var algorithm = Pkcs8PrivateKeyInfo.Decode(pkcs8, out _, skipCopy: true).AlgorithmId.Value;
        switch (algorithm) {
            case Oids.Rsa:
                return ImportPkcs8PrivateKey(RSA.Create(), pkcs8);

            case Oids.EcPublicKey:
                return ImportPkcs8PrivateKey(ECDsa.Create(), pkcs8);

            case Oids.Ed25519:
                if (!NSecKey.TryImport(NSecAlgorithm.Ed25519, pkcs8, NSecKeyBlobFormat.PkixPrivateKey, out var key, new NSecKeyCreationParameters { ExportPolicy = Ed25519ExportPolicy })) {
                    throw new CryptographicException("The Ed25519 private key is not well formed");
                }
                return new SshKey(key!);

            default:
                throw SshKeyTypes.CreateUnsupportedAlgorithmException($"the key algorithm {algorithm}");
        }
    }


    private static SshKey ImportPkcs8PrivateKey(AsymmetricAlgorithm key, byte[] pkcs8)
    {
        try {
            key.ImportPkcs8PrivateKey(pkcs8, out _);
            return new SshKey(new CertificateKey(key));
        } catch {
            key.Dispose();
            throw;
        }
    }


    private static SshKey CreateMLDsa44Ed25519()
    {
        var key = SshMLDsa44Ed25519Key.Generate();
        try {
            return new SshKey(key);
        } catch {
            key.Dispose();
            throw;
        }
    }


    /// <summary>OpenSSH keeps a hybrid key only in its own format, so offering PKCS#8 would make a file nothing reads.</summary>
    /// <exception cref="NotSupportedException">Thrown when this is an <c>ssh-mldsa44-ed25519</c> key.</exception>
    private void ThrowIfHybrid()
    {
        if (_key is SshMLDsa44Ed25519Key) {
            throw new NotSupportedException($"OpenSSH cannot read an {SshKeyTypes.MLDsa44Ed25519} key as PKCS#8");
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
