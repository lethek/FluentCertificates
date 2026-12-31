namespace FluentCertificates.Internals;

/// <summary>What a structure found in a file, PEM text or bytes is.</summary>
internal enum ContentKind
{
    /// <summary>Nothing this library reads.</summary>
    Unknown,
    /// <summary>A PEM block that is cut short or whose body is not base64, so nothing could be decoded from it.</summary>
    DamagedBlock,
    Certificate,
    /// <summary>A PKCS#7 signed-data bundle of certificates.</summary>
    CertificateBundle,
    Pkcs12,
    /// <summary>A PKCS#8 PrivateKeyInfo.</summary>
    PrivateKey,
    /// <summary>A PKCS#8 EncryptedPrivateKeyInfo.</summary>
    EncryptedPrivateKey,
    RsaPrivateKey,
    EcPrivateKey,
    /// <summary>A PEM block encrypted by OpenSSL's own method and not by PKCS#8, which .NET cannot decrypt.</summary>
    LegacyEncryptedPrivateKey,
    /// <summary>A SubjectPublicKeyInfo.</summary>
    PublicKey,
    RsaPublicKey,
    CertificateSigningRequest,
    CertificateRevocationList
}
