using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

using FluentCertificates.Internals;

using ECCurveType = System.Security.Cryptography.ECCurve;


namespace FluentCertificates;

/// <summary>
/// Describes a key algorithm together with the parameters that make it concrete: a key length for RSA and DSA,
/// a curve for the elliptic-curve algorithms, or a parameter set for the post-quantum ones.
/// </summary>
/// <remarks>
/// <para>
/// Every instance is a complete, valid choice of algorithm. There is no way to name RSA without a key length or
/// ML-DSA without a parameter set, and no way to attach a curve to RSA, so the combinations that used to be
/// rejected at build time cannot be expressed at all.
/// </para>
/// <para>
/// Fixed parameter sets are exposed as static fields (<see cref="MLDsa65"/>); families that take a parameter are
/// exposed as static methods (<see cref="RSA(int)"/>). See <see cref="Default"/> for each family's default.
/// </para>
/// <para>
/// The post-quantum members exist on every target framework so that the public surface does not vary by TFM.
/// Generating one requires .NET 10 or later and platform support for that algorithm; see
/// <see cref="IsSupported"/>.
/// </para>
/// </remarks>
public sealed record KeyAlgorithm
{
    /// <summary>RSA with the default key length of 4096 bits.</summary>
    public static KeyAlgorithm RSA() => RSA(4096);

    /// <summary>RSA with the specified key length.</summary>
    /// <param name="keyLength">The key length in bits.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="keyLength"/> is not positive.</exception>
    public static KeyAlgorithm RSA(int keyLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keyLength);
        return new KeyAlgorithm(KeyAlgorithmFamily.Rsa, $"RSA-{keyLength}", Oids.Rsa, canSign: true) { KeyLength = keyLength };
    }

    /// <summary>DSA with the default key length of 1024 bits.</summary>
    [Obsolete("DSA is deprecated for certificate use. Consider using ECDsa, RSA or ML-DSA instead.")]
    public static KeyAlgorithm DSA() => DSA(1024);

    /// <summary>DSA with the specified key length.</summary>
    /// <param name="keyLength">The key length in bits.</param>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="keyLength"/> is not positive.</exception>
    [Obsolete("DSA is deprecated for certificate use. Consider using ECDsa, RSA or ML-DSA instead.")]
    public static KeyAlgorithm DSA(int keyLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(keyLength);
#pragma warning disable CS0618 // Type or member is obsolete
        return new KeyAlgorithm(KeyAlgorithmFamily.Dsa, $"DSA-{keyLength}", Oids.Dsa, canSign: true) { KeyLength = keyLength };
#pragma warning restore CS0618 // Type or member is obsolete
    }

    /// <summary>ECDsa on the default curve, nistP384.</summary>
    public static KeyAlgorithm ECDsa() => ECDsa(ECCurveType.NamedCurves.nistP384);

    /// <summary>ECDsa on the specified curve.</summary>
    /// <param name="curve">The elliptic curve to generate the key on.</param>
    /// <exception cref="ArgumentException">Thrown if <paramref name="curve"/> is a named curve carrying no OID.</exception>
    public static KeyAlgorithm ECDsa(ECCurveType curve)
        => new(KeyAlgorithmFamily.ECDsa, $"ECDsa-{DescribeCurve(GetValidatedCurve(curve))}", Oids.EcPublicKey, canSign: true) { Curve = curve };

    /// <summary>ECDH key agreement on the default curve, nistP384.</summary>
    public static KeyAlgorithm ECDiffieHellman() => ECDiffieHellman(ECCurveType.NamedCurves.nistP384);

    /// <summary>
    /// ECDH key agreement on the specified curve. An ECDH key cannot sign, so a certificate for one must be
    /// issued by a CA and cannot itself be a CA or a code-signing, OCSP-signing, CRL-signing or time-stamping certificate.
    /// </summary>
    /// <param name="curve">The elliptic curve to generate the key on.</param>
    /// <exception cref="ArgumentException">Thrown if <paramref name="curve"/> is a named curve carrying no OID.</exception>
    public static KeyAlgorithm ECDiffieHellman(ECCurveType curve)
        => new(KeyAlgorithmFamily.ECDiffieHellman, $"ECDH-{DescribeCurve(GetValidatedCurve(curve))}", Oids.EcPublicKey, canSign: false) { Curve = curve };


    /// <summary>
    /// The default algorithm for a family, for callers that hold a <see cref="KeyAlgorithmFamily"/> rather
    /// than a full algorithm: a family is an enum and so can appear in an attribute, a switch label or a
    /// configuration value, where an algorithm cannot.
    /// </summary>
    /// <param name="family">The family to take the default of.</param>
    /// <returns>
    /// RSA-4096, DSA-1024, nistP384 for either elliptic-curve family, ML-DSA-87, SLH-DSA-SHA2-128f (the
    /// lowest security level), ML-DSA-87 with ECDSA P-384 for Composite ML-DSA, or ML-KEM-1024.
    /// </returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if the family has no default.</exception>
    public static KeyAlgorithm Default(KeyAlgorithmFamily family)
    {
#pragma warning disable CS0618 // Type or member is obsolete
#pragma warning disable FLUENTCERT001 // Post-quantum support is experimental
        return family switch {
            KeyAlgorithmFamily.Rsa => RSA(),
            KeyAlgorithmFamily.Dsa => DSA(),
            KeyAlgorithmFamily.ECDsa => ECDsa(),
            KeyAlgorithmFamily.ECDiffieHellman => ECDiffieHellman(),
            KeyAlgorithmFamily.MLDsa => MLDsa87,
            KeyAlgorithmFamily.SlhDsa => SlhDsaSha2_128f,
            KeyAlgorithmFamily.CompositeMLDsa => MLDsa87WithECDsaP384,
            KeyAlgorithmFamily.MLKem => MLKem1024,
            _ => throw new ArgumentOutOfRangeException(nameof(family), family, $"No default algorithm for {family}")
        };
#pragma warning restore FLUENTCERT001
#pragma warning restore CS0618 // Type or member is obsolete
    }


    /// <summary>ML-DSA-44 (FIPS 204), the smallest of the three parameter sets.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa44 = new(KeyAlgorithmFamily.MLDsa, "ML-DSA-44", Oids.MLDsa44, canSign: true);

    /// <summary>ML-DSA-65 (FIPS 204).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65 = new(KeyAlgorithmFamily.MLDsa, "ML-DSA-65", Oids.MLDsa65, canSign: true);

    /// <summary>ML-DSA-87 (FIPS 204), the largest of the three parameter sets.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87 = new(KeyAlgorithmFamily.MLDsa, "ML-DSA-87", Oids.MLDsa87, canSign: true);


    /// <summary>SLH-DSA-SHA2-128s (FIPS 205). The <c>s</c> sets favour signature size over signing speed.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaSha2_128s = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128s", Oids.SlhDsaSha2_128s, canSign: true);

    /// <summary>SLH-DSA-SHA2-128f (FIPS 205). The <c>f</c> sets favour signing speed over signature size.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaSha2_128f = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-128f", Oids.SlhDsaSha2_128f, canSign: true);

    /// <summary>SLH-DSA-SHA2-192s (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaSha2_192s = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192s", Oids.SlhDsaSha2_192s, canSign: true);

    /// <summary>SLH-DSA-SHA2-192f (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaSha2_192f = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-192f", Oids.SlhDsaSha2_192f, canSign: true);

    /// <summary>SLH-DSA-SHA2-256s (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaSha2_256s = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256s", Oids.SlhDsaSha2_256s, canSign: true);

    /// <summary>SLH-DSA-SHA2-256f (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaSha2_256f = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHA2-256f", Oids.SlhDsaSha2_256f, canSign: true);

    /// <summary>SLH-DSA-SHAKE-128s (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaShake128s = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128s", Oids.SlhDsaShake128s, canSign: true);

    /// <summary>SLH-DSA-SHAKE-128f (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaShake128f = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-128f", Oids.SlhDsaShake128f, canSign: true);

    /// <summary>SLH-DSA-SHAKE-192s (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaShake192s = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192s", Oids.SlhDsaShake192s, canSign: true);

    /// <summary>SLH-DSA-SHAKE-192f (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaShake192f = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-192f", Oids.SlhDsaShake192f, canSign: true);

    /// <summary>SLH-DSA-SHAKE-256s (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaShake256s = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256s", Oids.SlhDsaShake256s, canSign: true);

    /// <summary>SLH-DSA-SHAKE-256f (FIPS 205).</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm SlhDsaShake256f = new(KeyAlgorithmFamily.SlhDsa, "SLH-DSA-SHAKE-256f", Oids.SlhDsaShake256f, canSign: true);


    /// <summary>MLDSA44-RSA2048-PSS-SHA256, pairing ML-DSA-44 with RSA-2048 PSS.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa44WithRSA2048Pss = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA44-RSA2048-PSS-SHA256", Oids.MLDsa44WithRSA2048Pss, canSign: true);

    /// <summary>MLDSA44-RSA2048-PKCS15-SHA256, pairing ML-DSA-44 with RSA-2048 PKCS#1 v1.5.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa44WithRSA2048Pkcs15 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA44-RSA2048-PKCS15-SHA256", Oids.MLDsa44WithRSA2048Pkcs15, canSign: true);

    /// <summary>MLDSA44-Ed25519-SHA512, pairing ML-DSA-44 with Ed25519.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa44WithEd25519 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA44-Ed25519-SHA512", Oids.MLDsa44WithEd25519, canSign: true);

    /// <summary>MLDSA44-ECDSA-P256-SHA256, pairing ML-DSA-44 with ECDSA on P-256.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa44WithECDsaP256 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA44-ECDSA-P256-SHA256", Oids.MLDsa44WithECDsaP256, canSign: true);

    /// <summary>MLDSA65-RSA3072-PSS-SHA512, pairing ML-DSA-65 with RSA-3072 PSS.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithRSA3072Pss = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-RSA3072-PSS-SHA512", Oids.MLDsa65WithRSA3072Pss, canSign: true);

    /// <summary>MLDSA65-RSA3072-PKCS15-SHA512, pairing ML-DSA-65 with RSA-3072 PKCS#1 v1.5.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithRSA3072Pkcs15 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-RSA3072-PKCS15-SHA512", Oids.MLDsa65WithRSA3072Pkcs15, canSign: true);

    /// <summary>MLDSA65-RSA4096-PSS-SHA512, pairing ML-DSA-65 with RSA-4096 PSS.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithRSA4096Pss = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-RSA4096-PSS-SHA512", Oids.MLDsa65WithRSA4096Pss, canSign: true);

    /// <summary>MLDSA65-RSA4096-PKCS15-SHA512, pairing ML-DSA-65 with RSA-4096 PKCS#1 v1.5.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithRSA4096Pkcs15 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-RSA4096-PKCS15-SHA512", Oids.MLDsa65WithRSA4096Pkcs15, canSign: true);

    /// <summary>MLDSA65-ECDSA-P256-SHA512, pairing ML-DSA-65 with ECDSA on P-256.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithECDsaP256 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-ECDSA-P256-SHA512", Oids.MLDsa65WithECDsaP256, canSign: true);

    /// <summary>MLDSA65-ECDSA-P384-SHA512, pairing ML-DSA-65 with ECDSA on P-384.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithECDsaP384 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-ECDSA-P384-SHA512", Oids.MLDsa65WithECDsaP384, canSign: true);

    /// <summary>MLDSA65-ECDSA-brainpoolP256r1-SHA512, pairing ML-DSA-65 with ECDSA on brainpoolP256r1.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithECDsaBrainpoolP256r1 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-ECDSA-brainpoolP256r1-SHA512", Oids.MLDsa65WithECDsaBrainpoolP256r1, canSign: true);

    /// <summary>MLDSA65-Ed25519-SHA512, pairing ML-DSA-65 with Ed25519.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa65WithEd25519 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA65-Ed25519-SHA512", Oids.MLDsa65WithEd25519, canSign: true);

    /// <summary>MLDSA87-ECDSA-P384-SHA512, pairing ML-DSA-87 with ECDSA on P-384.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87WithECDsaP384 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA87-ECDSA-P384-SHA512", Oids.MLDsa87WithECDsaP384, canSign: true);

    /// <summary>MLDSA87-ECDSA-brainpoolP384r1-SHA512, pairing ML-DSA-87 with ECDSA on brainpoolP384r1.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87WithECDsaBrainpoolP384r1 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA87-ECDSA-brainpoolP384r1-SHA512", Oids.MLDsa87WithECDsaBrainpoolP384r1, canSign: true);

    /// <summary>MLDSA87-Ed448-SHAKE256, pairing ML-DSA-87 with Ed448.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87WithEd448 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA87-Ed448-SHAKE256", Oids.MLDsa87WithEd448, canSign: true);

    /// <summary>MLDSA87-RSA3072-PSS-SHA512, pairing ML-DSA-87 with RSA-3072 PSS.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87WithRSA3072Pss = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA87-RSA3072-PSS-SHA512", Oids.MLDsa87WithRSA3072Pss, canSign: true);

    /// <summary>MLDSA87-RSA4096-PSS-SHA512, pairing ML-DSA-87 with RSA-4096 PSS.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87WithRSA4096Pss = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA87-RSA4096-PSS-SHA512", Oids.MLDsa87WithRSA4096Pss, canSign: true);

    /// <summary>MLDSA87-ECDSA-P521-SHA512, pairing ML-DSA-87 with ECDSA on P-521.</summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLDsa87WithECDsaP521 = new(KeyAlgorithmFamily.CompositeMLDsa, "MLDSA87-ECDSA-P521-SHA512", Oids.MLDsa87WithECDsaP521, canSign: true);


    /// <summary>
    /// ML-KEM-512 (FIPS 203) key encapsulation. Cannot sign, so a certificate for one must be issued by a
    /// CA and cannot itself be a CA or a code-signing, OCSP-signing, CRL-signing or time-stamping certificate.
    /// </summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLKem512 = new(KeyAlgorithmFamily.MLKem, "ML-KEM-512", Oids.MLKem512, canSign: false);

    /// <summary>
    /// ML-KEM-768 (FIPS 203) key encapsulation. Cannot sign, so a certificate for one must be issued by a
    /// CA and cannot itself be a CA or a code-signing, OCSP-signing, CRL-signing or time-stamping certificate.
    /// </summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLKem768 = new(KeyAlgorithmFamily.MLKem, "ML-KEM-768", Oids.MLKem768, canSign: false);

    /// <summary>
    /// ML-KEM-1024 (FIPS 203) key encapsulation. Cannot sign, so a certificate for one must be issued by a
    /// CA and cannot itself be a CA or a code-signing, OCSP-signing, CRL-signing or time-stamping certificate.
    /// </summary>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static readonly KeyAlgorithm MLKem1024 = new(KeyAlgorithmFamily.MLKem, "ML-KEM-1024", Oids.MLKem1024, canSign: false);


    /// <summary>
    /// Every post-quantum algorithm this library knows, whether or not the current platform supports it.
    /// </summary>
    /// <remarks>
    /// Useful for enumerating parameter sets in tests and diagnostics. Filter with
    /// <see cref="IsSupported"/> before trying to generate a key from one.
    /// </remarks>
    [Experimental(Experiments.PostQuantumCryptography)]
    public static IReadOnlyList<KeyAlgorithm> PostQuantumAlgorithms { get; } = [
        MLDsa44, MLDsa65, MLDsa87,
        SlhDsaSha2_128s, SlhDsaSha2_128f, SlhDsaSha2_192s, SlhDsaSha2_192f, SlhDsaSha2_256s, SlhDsaSha2_256f,
        SlhDsaShake128s, SlhDsaShake128f, SlhDsaShake192s, SlhDsaShake192f, SlhDsaShake256s, SlhDsaShake256f,
        MLDsa44WithRSA2048Pss, MLDsa44WithRSA2048Pkcs15, MLDsa44WithEd25519, MLDsa44WithECDsaP256,
        MLDsa65WithRSA3072Pss, MLDsa65WithRSA3072Pkcs15, MLDsa65WithRSA4096Pss, MLDsa65WithRSA4096Pkcs15,
        MLDsa65WithECDsaP256, MLDsa65WithECDsaP384, MLDsa65WithECDsaBrainpoolP256r1, MLDsa65WithEd25519,
        MLDsa87WithECDsaP384, MLDsa87WithECDsaBrainpoolP384r1, MLDsa87WithEd448,
        MLDsa87WithRSA3072Pss, MLDsa87WithRSA4096Pss, MLDsa87WithECDsaP521,
        MLKem512, MLKem768, MLKem1024
    ];


    /// <summary>Gets the family this algorithm belongs to.</summary>
    public KeyAlgorithmFamily Family { get; }

    /// <summary>
    /// Gets the algorithm's name, which for a post-quantum algorithm is its FIPS parameter-set name.
    /// </summary>
    /// <remarks>A display label, not an identity: for an elliptic curve it carries whichever friendly name the
    /// curve was built with, so one curve can read as <c>ECDsa-nistP256</c> or <c>ECDsa-ECDSA_P256</c>
    /// depending on how it was named and on the platform. Equality does not consult it.</remarks>
    public string Name { get; }

    /// <summary>
    /// Gets the OID that identifies this algorithm in a certificate's SubjectPublicKeyInfo.
    /// </summary>
    /// <remarks>
    /// This does not identify the algorithm uniquely for every family: ECDsa and ECDiffieHellman share
    /// <see cref="Oids.EcPublicKey"/>, and RSA of any key length carries <see cref="Oids.Rsa"/>. The
    /// post-quantum OIDs do identify their parameter set exactly.
    /// </remarks>
    public string Oid { get; }

    /// <summary>Gets the key length in bits for RSA and DSA, or <see langword="null"/> for every other family.</summary>
    public int? KeyLength { get; private init; }

    /// <summary>Gets the curve for the elliptic-curve families, or <see langword="null"/> for every other family.</summary>
    public ECCurveType? Curve { get; private init; }

    /// <summary>
    /// Gets whether keys of this algorithm can produce signatures. This is <see langword="false"/> for the
    /// key-agreement and key-encapsulation families, which cannot self-sign, cannot act as a CA, and cannot
    /// produce a PKCS#10 certificate-signing request.
    /// </summary>
    public bool CanSign { get; }

    /// <summary>Gets whether this algorithm is an elliptic-curve one, and so takes a <see cref="Curve"/>.</summary>
    public bool IsEllipticCurve => Family is KeyAlgorithmFamily.ECDsa or KeyAlgorithmFamily.ECDiffieHellman;

    /// <summary>Gets whether this algorithm is a post-quantum one.</summary>
#pragma warning disable FLUENTCERT001 // Classifying a family is not use of the experimental surface
    public bool IsPostQuantum
        => Family is KeyAlgorithmFamily.MLDsa or KeyAlgorithmFamily.SlhDsa
            or KeyAlgorithmFamily.CompositeMLDsa or KeyAlgorithmFamily.MLKem;
#pragma warning restore FLUENTCERT001

    /// <summary>
    /// Gets whether this algorithm can be used to build a certificate on the current runtime and platform.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The classical families are always supported. A post-quantum family requires .NET 10 or later and the
    /// platform's cryptographic provider to implement it. Availability is a runtime capability rather than a
    /// property of the operating system, so test it rather than inferring it from the OS.
    /// </para>
    /// <para>
    /// Known gaps as of .NET 10: SLH-DSA is unavailable on Windows; ML-KEM is unavailable on Windows because
    /// its private key cannot be attached to a certificate there; Composite ML-DSA is unavailable
    /// everywhere for certificate use, because although composite keys generate, no platform can yet build
    /// an <c>X509SignatureGenerator</c> from one; and four Composite parameter sets do not generate at all.
    /// </para>
    /// <para>
    /// This reports certificate usability, not merely key generation, since a certificate is what this
    /// library builds. An algorithm reporting <see langword="true"/> here will not fail in
    /// <c>CertificateBuilder.Create()</c> for want of platform support.
    /// </para>
    /// </remarks>
    public bool IsSupported => !IsPostQuantum || PostQuantumSupport.IsSupported(this);


    /// <summary>Generates a new private key of this algorithm.</summary>
    /// <remarks>
    /// This asks only whether the key can be generated, so it succeeds for some algorithms whose
    /// <see cref="IsSupported"/> is <see langword="false"/> because no certificate can be built from them.
    /// </remarks>
    /// <returns>A new <see cref="CertificateKey"/>, which the caller owns and should dispose.</returns>
    /// <exception cref="CryptographicException">Thrown when the key size is invalid.</exception>
    /// <exception cref="PlatformNotSupportedException">Thrown when the platform lacks the algorithm or curve.</exception>
    public CertificateKey GenerateKey()
    {
#if !NET10_0_OR_GREATER
        if (IsPostQuantum) {
            PostQuantumSupport.ThrowIfUnsupported(this);
        }
#endif

        try {
            return CreateKey();

        } catch (CryptographicException ex) when (IsEllipticCurve || IsPostQuantum) {
            //A missing curve or parameter set can be reported this way, as a bad RSA or DSA key size also is
            throw new PlatformNotSupportedException($"{Name} cannot be generated on this platform.", ex);
        }
    }


    /// <summary>Generates the key for <see cref="GenerateKey"/>, leaving the platform's own exceptions as they are.</summary>
    internal CertificateKey CreateKey()
    {
#if NET10_0_OR_GREATER
#pragma warning disable SYSLIB5006
#pragma warning disable FLUENTCERT001 // The caller named the family when it obtained this instance
        switch (Family) {
            case KeyAlgorithmFamily.MLDsa:
                return new CertificateKey(MLDsa.GenerateKey(PostQuantumSupport.GetMLDsaAlgorithmFor(this)));
            case KeyAlgorithmFamily.SlhDsa:
                return new CertificateKey(SlhDsa.GenerateKey(PostQuantumSupport.GetSlhDsaAlgorithmFor(this)));
            case KeyAlgorithmFamily.CompositeMLDsa:
                return new CertificateKey(CompositeMLDsa.GenerateKey(PostQuantumSupport.GetCompositeAlgorithmFor(this)));
            case KeyAlgorithmFamily.MLKem:
                return new CertificateKey(MLKem.GenerateKey(PostQuantumSupport.GetMLKemAlgorithmFor(this)));
        }
#pragma warning restore FLUENTCERT001
#pragma warning restore SYSLIB5006
#endif

        return new CertificateKey(Family switch {
            KeyAlgorithmFamily.ECDsa => System.Security.Cryptography.ECDsa.Create(Curve!.Value),
            KeyAlgorithmFamily.ECDiffieHellman => System.Security.Cryptography.ECDiffieHellman.Create(Curve!.Value),
            KeyAlgorithmFamily.Rsa => System.Security.Cryptography.RSA.Create(KeyLength!.Value),
#pragma warning disable CS0618 // Type or member is obsolete
            KeyAlgorithmFamily.Dsa => System.Security.Cryptography.DSA.Create(KeyLength!.Value),
#pragma warning restore CS0618 // Type or member is obsolete
            //Unreachable, so no test kills this: ThrowIfUnsupported rejects a post-quantum family the
            //target framework cannot generate, and the switch above takes the ones it can
            _ => throw new InvalidOperationException($"Unsupported {nameof(KeyAlgorithm)}: {Name}")
        });
    }


    /// <summary>Reads a public key of this algorithm held as raw bytes.</summary>
    /// <param name="data">
    /// For an elliptic-curve algorithm, the uncompressed point (0x04, X, Y). For ML-DSA, the encoded public key.
    /// </param>
    /// <returns>A new public key, owned by the caller.</returns>
    /// <exception cref="CryptographicException">The bytes are not a public key of this algorithm.</exception>
    /// <exception cref="NotSupportedException">
    /// The family has no raw form. Thrown as a <see cref="PlatformNotSupportedException"/> when this platform or target
    /// framework cannot read the key.
    /// </exception>
    public CertificateKey ImportRawPublicKey(ReadOnlySpan<byte> data)
        => RawKeys.ImportPublicKey(this, data);


    /// <summary>Returns the algorithm's <see cref="Name"/>.</summary>
    public override string ToString() => Name;


    /// <inheritdoc/>
    /// <remarks>
    /// <para>
    /// <see cref="Oid"/> is what makes a post-quantum parameter set distinct: every ML-DSA set shares a
    /// <see cref="Family"/> and carries no key length or curve, so the OID is what separates them.
    /// </para>
    /// <para>
    /// <see cref="Name"/> is deliberately not compared. It identifies nothing these four do not:
    /// <see cref="Family"/> separates ECDsa from ECDiffieHellman, <see cref="KeyLength"/> separates two RSA
    /// lengths, <see cref="GetCurveKey"/> separates two curves, and the OID separates two parameter sets.
    /// What it would add is instability, since for an elliptic curve the name carries whichever friendly name
    /// the curve was built with: nistP256 reads as <c>ECDsa-nistP256</c> from
    /// <see cref="ECCurveType.CreateFromFriendlyName"/> but <c>ECDsa-ECDSA_P256</c> from
    /// <see cref="ECCurveType.CreateFromValue"/> on the same machine, and differs again between Windows and
    /// Linux, so comparing it would make one curve unequal to itself.
    /// </para>
    /// </remarks>
    public bool Equals(KeyAlgorithm? other)
        => other != null
            && Family == other.Family
            && Oid == other.Oid
            && KeyLength == other.KeyLength
            && GetCurveKey(Curve) == GetCurveKey(other.Curve);

    /// <inheritdoc/>
    public override int GetHashCode()
        => HashCode.Combine(Family, Oid, KeyLength, GetCurveKey(Curve));


    private KeyAlgorithm(KeyAlgorithmFamily family, string name, string oid, bool canSign)
    {
        Family = family;
        Name = name;
        Oid = oid;
        CanSign = canSign;
    }


    /// <summary>
    /// An <see cref="ECCurveType"/> is a struct whose default equality is reflective and compares its byte
    /// arrays by reference, so record equality cannot use it directly. A named curve is identified by its OID;
    /// an explicit one has to be identified by its actual parameters, since two unrelated explicit curves
    /// would otherwise compare equal.
    /// </summary>
    /// <remarks>
    /// The prefix says how the curve is identified: <c>oid:</c>, <c>name:</c> or <c>explicit:</c>. An OID value
    /// and a friendly name need separate prefixes because only one of the two is guaranteed to be present -
    /// <c>new Oid(null, "nistP256")</c> has no value, and an unregistered OID has no name - and sharing one
    /// prefix would let a curve labelled with an OID string collide with the curve actually bearing it.
    /// The value is preferred because it identifies the curve, while a friendly name does not: two different
    /// curves can carry the same one.
    /// </remarks>
    private static string? GetCurveKey(ECCurveType? curve)
    {
        if (curve == null) {
            return null;
        }

        var value = curve.Value;
        if (value.IsNamed) {
            //Since Name left the equality comparison this branch is the only thing identifying a curve that
            //carries a friendly name and no OID value, and its prefix is what keeps such a curve from
            //colliding with the curve actually bearing that string as an OID.
            return value.Oid.Value is { } oid
                ? $"oid:{oid}"
                : $"name:{value.Oid.FriendlyName}";
        }

        return "explicit:" + String.Join(
            '|',
            Convert.ToHexString(value.A ?? []),
            Convert.ToHexString(value.B ?? []),
            Convert.ToHexString(value.G.X ?? []),
            Convert.ToHexString(value.G.Y ?? []),
            Convert.ToHexString(value.Order ?? []),
            Convert.ToHexString(value.Cofactor ?? []),
            Convert.ToHexString(value.Prime ?? []),
            Convert.ToHexString(value.Polynomial ?? []),
            Convert.ToHexString(value.Seed ?? []),
            value.CurveType
        );
    }


    /// <summary>
    /// A short label for <see cref="Name"/>. Unlike <see cref="GetCurveKey"/> this need not be unique: it is for
    /// humans, and equality never consults it for an explicit curve.
    /// </summary>
    private static string DescribeCurve(ECCurveType curve)
        => curve.IsNamed
            ? curve.Oid.FriendlyName ?? curve.Oid.Value!
            : "explicit";


    /// <summary>
    /// Returns <paramref name="curve"/> once it is known to be usable as an identity.
    /// </summary>
    /// <remarks>
    /// A named curve carries an OID value, a friendly name, or both: the factories fill in the missing half
    /// only when the OID is one the platform knows, and <c>CreateFromOid</c> refuses an <see cref="Oid"/>
    /// carrying neither. So a named curve reaching here has at least one of the two.
    /// The exception is an object initialiser, which leaves <c>Oid</c> null: without this, that curve would
    /// fail with a <see cref="NullReferenceException"/> from inside the library rather than saying what is
    /// wrong with it. This is why <see cref="DescribeCurve"/> and <see cref="GetCurveKey"/> can then assume at
    /// least one half is present.
    /// </remarks>
    /// <exception cref="ArgumentException">Thrown if the curve is named but carries no OID.</exception>
    private static ECCurveType GetValidatedCurve(ECCurveType curve)
    {
        if (curve.IsNamed && curve.Oid is null) {
            throw new ArgumentException(
                "A named elliptic curve must carry an OID. Build one with ECCurve.CreateFromValue, "
                + "ECCurve.CreateFromFriendlyName or ECCurve.NamedCurves rather than an object initialiser.",
                nameof(curve));
        }

        return curve;
    }
}
