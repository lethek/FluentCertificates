using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;


namespace FluentCertificates;

/// <summary>
/// Holds a key belonging to a certificate, whether classical or post-quantum, and exposes what the library
/// needs from it without the caller having to know which kind it is.
/// </summary>
/// <remarks>
/// <para>
/// This type exists because .NET's post-quantum key types do not derive from
/// <see cref="AsymmetricAlgorithm"/> - they derive from <see cref="Object"/> and implement
/// <see cref="IDisposable"/>. Any signature typed as <see cref="AsymmetricAlgorithm"/> is therefore a wall
/// that ML-DSA and its relatives cannot pass, which is why <c>GetPrivateKey()</c> returns this instead.
/// </para>
/// <para>
/// A <see cref="CertificateKey"/> owns the key it wraps and disposes it. Where the library hands one back it
/// hands back a fresh instance each time, so dispose it when finished; disposing it does not affect the
/// certificate it came from or any other instance. Where the caller supplies one, the library never disposes
/// it. Dispose the <see cref="CertificateKey"/> itself rather than anything reached through
/// <see cref="AsAsymmetricAlgorithm"/> or <c>AsMLDsa</c>.
/// </para>
/// </remarks>
public sealed class CertificateKey : IDisposable
{
    /// <summary>Wraps a classical key.</summary>
    /// <param name="key">The key to wrap. This instance takes ownership of it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key's algorithm is not recognised.</exception>
    public CertificateKey(AsymmetricAlgorithm key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _key = key;
        Family = key switch {
            ECDsa => KeyAlgorithmFamily.ECDsa,
            ECDiffieHellman => KeyAlgorithmFamily.ECDiffieHellman,
            RSA => KeyAlgorithmFamily.Rsa,
#pragma warning disable CS0618 // Type or member is obsolete
            DSA => KeyAlgorithmFamily.Dsa,
#pragma warning restore CS0618 // Type or member is obsolete
            _ => throw new NotSupportedException($"Unsupported {nameof(AsymmetricAlgorithm)}: {key.GetType()}")
        };
    }


    /// <summary>Gets the family of key this holds.</summary>
    public KeyAlgorithmFamily Family { get; }


    /// <summary>
    /// Gets the algorithm of this key, including its curve, RSA or DSA key length, or post-quantum parameter set.
    /// </summary>
    /// <returns>The algorithm.</returns>
    /// <exception cref="CryptographicException">Thrown when the key cannot be asked for its parameters.</exception>
    /// <exception cref="NotSupportedException">Thrown when the library does not know the parameter set.</exception>
    public KeyAlgorithm GetKeyAlgorithm()
    {
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006, FLUENTCERT001 // Reading what an existing key is does not opt in
        var name = _key switch {
            MLDsa key => key.Algorithm.Name,
            SlhDsa key => key.Algorithm.Name,
            CompositeMLDsa key => key.Algorithm.Name,
            MLKem key => key.Algorithm.Name,
            _ => null
        };
        if (name != null) {
            return KeyAlgorithm.PostQuantumAlgorithms.FirstOrDefault(x => x.Name == name)
                ?? throw new NotSupportedException($"Unsupported post-quantum parameter set: {name}");
        }
#pragma warning restore SYSLIB5006, FLUENTCERT001
#endif
#pragma warning disable CS0618 // Type or member is obsolete
        return _key switch {
            ECDsa ecdsa => KeyAlgorithm.ECDsa(ecdsa.ExportParameters(false).Curve),
            ECDiffieHellman ecdh => KeyAlgorithm.ECDiffieHellman(ecdh.ExportParameters(false).Curve),
            RSA rsa => KeyAlgorithm.RSA(rsa.KeySize),
            DSA dsa => KeyAlgorithm.DSA(dsa.KeySize),
            _ => throw new NotSupportedException($"Unsupported key type: {_key.GetType()}")
        };
#pragma warning restore CS0618 // Type or member is obsolete
    }


    /// <summary>
    /// Gets whether this holds a private key. This is <see langword="false"/> for a public key, and
    /// <see langword="true"/> for any private key that works, including one that cannot be exported.
    /// </summary>
    /// <remarks>
    /// For a key supplied by the caller which will not export its private half, this is found out by using the
    /// key once, which a hardware token may prompt for.
    /// </remarks>
    public bool HasPrivateKey
    {
        get {
            if (KnownHasPrivateKey is { } known) {
                return known;
            }

            //Only a success is remembered: a cancelled prompt or an absent token may not recur
            var found = Succeeds(() => CryptographicOperations.ZeroMemory(ExportPkcs8PrivateKey())) || CanUsePrivateKey();
            if (found) {
                KnownHasPrivateKey = true;
            }
            return found;
        }
    }


    /// <summary>What is already known from where the key came from, sparing <see cref="HasPrivateKey"/> the question.</summary>
    internal bool? KnownHasPrivateKey { private get; set; }


    /// <summary>Whether keys of this family sign at all, whichever half of one this holds.</summary>
#pragma warning disable FLUENTCERT001 // Classifying a family is not use of the experimental surface
    internal bool IsSigningFamily
        => Family is not (KeyAlgorithmFamily.ECDiffieHellman or KeyAlgorithmFamily.MLKem);
#pragma warning restore FLUENTCERT001


    /// <summary>
    /// Gets whether this key can produce signatures. This is <see langword="false"/> for a public key, and for the
    /// key-agreement and key-encapsulation families, which have no signing operation at all.
    /// </summary>
    /// <remarks>
    /// An RSA key that will not export and may only decrypt still reports <see langword="true"/>, because
    /// holding a private key is all that is checked.
    /// </remarks>
#pragma warning disable FLUENTCERT001 // Classifying a family is not use of the experimental surface
    public bool CanSign
        => IsSigningFamily && HasPrivateKey;


    /// <summary>Gets whether this holds a post-quantum key.</summary>
    public bool IsPostQuantum
        => Family is KeyAlgorithmFamily.MLDsa or KeyAlgorithmFamily.SlhDsa
            or KeyAlgorithmFamily.CompositeMLDsa or KeyAlgorithmFamily.MLKem;
#pragma warning restore FLUENTCERT001


    /// <summary>
    /// Gets the wrapped key as an <see cref="AsymmetricAlgorithm"/>, or <see langword="null"/> if it is a
    /// post-quantum key, which does not derive from that type.
    /// </summary>
    /// <remarks>
    /// The returned instance belongs to this <see cref="CertificateKey"/>. Do not dispose it separately;
    /// dispose this instead.
    /// </remarks>
    public AsymmetricAlgorithm? AsAsymmetricAlgorithm => _key as AsymmetricAlgorithm;


    /// <summary>
    /// Exports the public key as a DER-encoded SubjectPublicKeyInfo structure.
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    public byte[] ExportSubjectPublicKeyInfo()
        => _key switch {
            AsymmetricAlgorithm key => key.ExportSubjectPublicKeyInfo(),
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
            MLDsa key => key.ExportSubjectPublicKeyInfo(),
            SlhDsa key => key.ExportSubjectPublicKeyInfo(),
            CompositeMLDsa key => key.ExportSubjectPublicKeyInfo(),
            MLKem key => key.ExportSubjectPublicKeyInfo(),
#pragma warning restore SYSLIB5006
#endif
            _ => throw new NotSupportedException($"Cannot export a public key of type {_key.GetType()}")
        };


    /// <summary>
    /// Exports the public key as raw bytes: the uncompressed point (0x04, X, Y) of an elliptic-curve key, or the
    /// encoded public key of an ML-DSA key.
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    /// <exception cref="NotSupportedException">Thrown for every other family.</exception>
    public byte[] ExportRawPublicKey()
    {
        if (_key is ECDsa or ECDiffieHellman) {
            var parameters = ExportEcParameters(includePrivate: false);
            return [4, .. parameters.Q.X!, .. parameters.Q.Y!];
        }
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006, FLUENTCERT001 // Reading an existing key does not opt in
        if (_key is MLDsa mldsa) {
            return mldsa.ExportMLDsaPublicKey();
        }
#pragma warning restore SYSLIB5006, FLUENTCERT001
#endif
        throw new NotSupportedException($"{Family} keys have no raw public form. Only elliptic-curve and ML-DSA keys do.");
    }


    /// <summary>Exports the private scalar of an elliptic-curve key. The caller clears it when finished.</summary>
    /// <exception cref="CryptographicException">Thrown for a public key, and when the key cannot be exported.</exception>
    /// <exception cref="NotSupportedException">Thrown for every other family.</exception>
    public byte[] ExportRawPrivateKey()
    {
        if (_key is not (ECDsa or ECDiffieHellman)) {
            throw new NotSupportedException($"{Family} keys have no raw private form. Only elliptic-curve keys do.");
        }
        return ExportEcParameters(includePrivate: true).D!;
    }


    private ECParameters ExportEcParameters(bool includePrivate)
        => _key is ECDsa ecdsa
            ? ecdsa.ExportParameters(includePrivate)
            : ((ECDiffieHellman)_key).ExportParameters(includePrivate);


    /// <summary>
    /// Exports the private key as a DER-encoded PKCS#8 PrivateKeyInfo structure.
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    public byte[] ExportPkcs8PrivateKey()
        => _key switch {
            AsymmetricAlgorithm key => key.ExportPkcs8PrivateKey(),
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
            MLDsa key => key.ExportPkcs8PrivateKey(),
            SlhDsa key => key.ExportPkcs8PrivateKey(),
            CompositeMLDsa key => key.ExportPkcs8PrivateKey(),
            MLKem key => key.ExportPkcs8PrivateKey(),
#pragma warning restore SYSLIB5006
#endif
            _ => throw new NotSupportedException($"Cannot export a private key of type {_key.GetType()}")
        };


    /// <summary>
    /// Exports the private key as an unencrypted PKCS#8 PEM string.
    /// </summary>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    public string ExportPkcs8PrivateKeyPem()
        => _key switch {
            AsymmetricAlgorithm key => key.ExportPkcs8PrivateKeyPem(),
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
            MLDsa key => key.ExportPkcs8PrivateKeyPem(),
            SlhDsa key => key.ExportPkcs8PrivateKeyPem(),
            CompositeMLDsa key => key.ExportPkcs8PrivateKeyPem(),
            MLKem key => key.ExportPkcs8PrivateKeyPem(),
#pragma warning restore SYSLIB5006
#endif
            _ => throw new NotSupportedException($"Cannot export a private key of type {_key.GetType()}")
        };


    /// <summary>
    /// Exports the private key as an encrypted PKCS#8 PEM string.
    /// </summary>
    /// <param name="password">The password to encrypt with.</param>
    /// <param name="parameters">The encryption parameters.</param>
    /// <exception cref="CryptographicException">Thrown when the key cannot be exported.</exception>
    public string ExportEncryptedPkcs8PrivateKeyPem(ReadOnlySpan<char> password, PbeParameters parameters)
        => _key switch {
            AsymmetricAlgorithm key => key.ExportEncryptedPkcs8PrivateKeyPem(password, parameters),
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
            MLDsa key => key.ExportEncryptedPkcs8PrivateKeyPem(password, parameters),
            SlhDsa key => key.ExportEncryptedPkcs8PrivateKeyPem(password, parameters),
            CompositeMLDsa key => key.ExportEncryptedPkcs8PrivateKeyPem(password, parameters),
            MLKem key => key.ExportEncryptedPkcs8PrivateKeyPem(password, parameters),
#pragma warning restore SYSLIB5006
#endif
            _ => throw new NotSupportedException($"Cannot export a private key of type {_key.GetType()}")
        };


    /// <summary>
    /// Attaches this key to a certificate, returning a new certificate that carries it.
    /// </summary>
    /// <param name="cert">The certificate to attach the key to.</param>
    /// <returns>
    /// A new certificate holding the private key. The original is unaffected and remains the caller's to
    /// dispose.
    /// </returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="cert"/> is <see langword="null"/>.</exception>
    /// <exception cref="NotSupportedException">Thrown when the key's type cannot be attached.</exception>
    public X509Certificate2 CopyToCertificate(X509Certificate2 cert)
    {
        ArgumentNullException.ThrowIfNull(cert);
        return _key switch {
#pragma warning disable CS0618 // Type or member is obsolete
            DSA dsa => cert.CopyWithPrivateKey(dsa),
#pragma warning restore CS0618 // Type or member is obsolete
            RSA rsa => cert.CopyWithPrivateKey(rsa),
            ECDsa ecdsa => cert.CopyWithPrivateKey(ecdsa),
            ECDiffieHellman ecdh => cert.CopyWithPrivateKey(ecdh),
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
            MLDsa mldsa => cert.CopyWithPrivateKey(mldsa),
            SlhDsa slhdsa => cert.CopyWithPrivateKey(slhdsa),
            CompositeMLDsa composite => cert.CopyWithPrivateKey(composite),
            MLKem mlkem => cert.CopyWithPrivateKey(mlkem),
#pragma warning restore SYSLIB5006
#endif
            _ => throw new NotSupportedException($"Cannot attach a private key of type {_key.GetType()} to a certificate")
        };
    }


    /// <summary>Releases the wrapped key.</summary>
    public void Dispose()
    {
        if (_key is IDisposable disposable) {
            disposable.Dispose();
        }
    }


    /// <summary>Implicitly wraps a classical key.</summary>
    /// <param name="key">The key to wrap.</param>
    [return: NotNullIfNotNull(nameof(key))]
    public static implicit operator CertificateKey?(AsymmetricAlgorithm? key)
        => key == null ? null : new CertificateKey(key);


    /// <summary>Tries the private operation of the key, which is all a non-exportable key can be asked to do.</summary>
    private bool CanUsePrivateKey()
    {
        //A provider may sign only the digest length its policy or curve calls for
        byte[][] hashes = [new byte[32], new byte[48], new byte[64]];
        switch (_key) {
            case RSA rsa:
                (HashAlgorithmName Name, byte[] Hash)[] digests = [
                    (HashAlgorithmName.SHA256, hashes[0]),
                    (HashAlgorithmName.SHA384, hashes[1]),
                    (HashAlgorithmName.SHA512, hashes[2])
                ];
                RSAEncryptionPadding[] paddings = [RSAEncryptionPadding.OaepSHA1, RSAEncryptionPadding.OaepSHA256, RSAEncryptionPadding.Pkcs1];
                return digests.Any(x => Succeeds(() => rsa.SignHash(x.Hash, x.Name, RSASignaturePadding.Pkcs1))
                        || Succeeds(() => rsa.SignHash(x.Hash, x.Name, RSASignaturePadding.Pss)))
                    || paddings.Any(x => Succeeds(() => rsa.Decrypt(rsa.Encrypt(hashes[0], x), x)));
            case ECDsa ecdsa:
                return hashes.Any(x => Succeeds(() => ecdsa.SignHash(x)));
#pragma warning disable CS0618 // Type or member is obsolete
            case DSA dsa:
                //A 1024-bit key takes a SHA-1 sized hash, and some providers will take no other
                return Succeeds(() => dsa.CreateSignature(new byte[20])) || hashes.Any(x => Succeeds(() => dsa.CreateSignature(x)));
#pragma warning restore CS0618
            case ECDiffieHellman ecdh:
                return Succeeds(() => {
                    using var peer = ecdh.PublicKey;
                    ecdh.DeriveKeyMaterial(peer);
                });
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
            case MLDsa mldsa:
                return Succeeds(() => mldsa.SignData(hashes[0]));
            case SlhDsa slhdsa:
                return Succeeds(() => slhdsa.SignData(hashes[0]));
            case CompositeMLDsa composite:
                return Succeeds(() => composite.SignData(hashes[0]));
            case MLKem mlkem:
                return Succeeds(() => mlkem.Decapsulate(new byte[mlkem.Algorithm.CiphertextSizeInBytes]));
#pragma warning restore SYSLIB5006
#endif
            default:
                return false;
        }
    }


    private static bool Succeeds(Action operation)
    {
        try {
            operation();
            return true;
        } catch (Exception ex) when (ex is CryptographicException or NotSupportedException or NotImplementedException) {
            return false;
        }
    }


    private readonly object _key;

#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
    /// <summary>Wraps an ML-DSA key.</summary>
    /// <param name="key">The key to wrap. This instance takes ownership of it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    [Experimental(Experiments.PostQuantumCryptography)]
    public CertificateKey(MLDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _key = key;
        Family = KeyAlgorithmFamily.MLDsa;
    }


    /// <summary>Wraps an SLH-DSA key.</summary>
    /// <param name="key">The key to wrap. This instance takes ownership of it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    [Experimental(Experiments.PostQuantumCryptography)]
    public CertificateKey(SlhDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _key = key;
        Family = KeyAlgorithmFamily.SlhDsa;
    }


    /// <summary>Wraps a Composite ML-DSA key.</summary>
    /// <param name="key">The key to wrap. This instance takes ownership of it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    [Experimental(Experiments.PostQuantumCryptography)]
    public CertificateKey(CompositeMLDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _key = key;
        Family = KeyAlgorithmFamily.CompositeMLDsa;
    }


    /// <summary>Wraps an ML-KEM key.</summary>
    /// <param name="key">The key to wrap. This instance takes ownership of it.</param>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is <see langword="null"/>.</exception>
    [Experimental(Experiments.PostQuantumCryptography)]
    public CertificateKey(MLKem key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _key = key;
        Family = KeyAlgorithmFamily.MLKem;
    }


    /// <summary>
    /// Gets the wrapped key as an <see cref="MLKem"/>, or <see langword="null"/> if it is not one.
    /// </summary>
    /// <remarks>
    /// The returned instance belongs to this <see cref="CertificateKey"/>. Do not dispose it separately.
    /// </remarks>
    [Experimental(Experiments.PostQuantumCryptography)]
    public MLKem? AsMLKem => _key as MLKem;


    /// <summary>Implicitly wraps an ML-KEM key.</summary>
    /// <param name="key">The key to wrap.</param>
    [Experimental(Experiments.PostQuantumCryptography)]
    [return: NotNullIfNotNull(nameof(key))]
    public static implicit operator CertificateKey?(MLKem? key)
        => key == null ? null : new CertificateKey(key);


    /// <summary>
    /// Gets the wrapped key as an <see cref="MLDsa"/>, or <see langword="null"/> if it is not one.
    /// </summary>
    /// <remarks>
    /// The returned instance belongs to this <see cref="CertificateKey"/>. Do not dispose it separately.
    /// </remarks>
    [Experimental(Experiments.PostQuantumCryptography)]
    public MLDsa? AsMLDsa => _key as MLDsa;


    /// <summary>
    /// Gets the wrapped key as an <see cref="SlhDsa"/>, or <see langword="null"/> if it is not one.
    /// </summary>
    /// <remarks>
    /// The returned instance belongs to this <see cref="CertificateKey"/>. Do not dispose it separately.
    /// </remarks>
    [Experimental(Experiments.PostQuantumCryptography)]
    public SlhDsa? AsSlhDsa => _key as SlhDsa;


    /// <summary>
    /// Gets the wrapped key as a <see cref="CompositeMLDsa"/>, or <see langword="null"/> if it is not one.
    /// </summary>
    /// <remarks>
    /// The returned instance belongs to this <see cref="CertificateKey"/>. Do not dispose it separately.
    /// </remarks>
    [Experimental(Experiments.PostQuantumCryptography)]
    public CompositeMLDsa? AsCompositeMLDsa => _key as CompositeMLDsa;


    /// <summary>Implicitly wraps an ML-DSA key.</summary>
    /// <param name="key">The key to wrap.</param>
    [Experimental(Experiments.PostQuantumCryptography)]
    [return: NotNullIfNotNull(nameof(key))]
    public static implicit operator CertificateKey?(MLDsa? key)
        => key == null ? null : new CertificateKey(key);


    /// <summary>Implicitly wraps an SLH-DSA key.</summary>
    /// <param name="key">The key to wrap.</param>
    [Experimental(Experiments.PostQuantumCryptography)]
    [return: NotNullIfNotNull(nameof(key))]
    public static implicit operator CertificateKey?(SlhDsa? key)
        => key == null ? null : new CertificateKey(key);


    /// <summary>Implicitly wraps a Composite ML-DSA key.</summary>
    /// <param name="key">The key to wrap.</param>
    [Experimental(Experiments.PostQuantumCryptography)]
    [return: NotNullIfNotNull(nameof(key))]
    public static implicit operator CertificateKey?(CompositeMLDsa? key)
        => key == null ? null : new CertificateKey(key);
#pragma warning restore SYSLIB5006
#endif
}
