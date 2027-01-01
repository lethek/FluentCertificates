using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

#pragma warning disable SYSLIB0057
internal static class CertTools
{
    /*
     * https://github.com/dotnet/runtime/blob/main/src/libraries/System.Security.Cryptography/docs/X509CertificateLoader.SecurityDesign.md
     */
    
    internal static X509Certificate2 LoadCertificate(ReadOnlySpan<byte> data)
#if NET9_0_OR_GREATER
        => X509CertificateLoader.LoadCertificate(data);
#else
        => new X509Certificate2(data);
#endif

    
    internal static X509Certificate2 LoadCertificateFromFile(string path)
#if NET9_0_OR_GREATER
        => X509CertificateLoader.LoadCertificateFromFile(path);
#else
        => new X509Certificate2(path);
#endif

    
    internal static X509Certificate2 LoadPkcs12(
        ReadOnlySpan<byte> data,
        string? password,
        X509KeyStorageFlags keyStorageFlags = X509KeyStorageFlags.DefaultKeySet)
#if NET9_0_OR_GREATER
        => X509CertificateLoader.LoadPkcs12(data, password, keyStorageFlags, CustomLimits);
#else
        => new X509Certificate2(data, password, keyStorageFlags);
#endif

    
    internal static X509Certificate2Collection LoadPkcs12Collection(
        ReadOnlySpan<byte> data,
        string? password,
        X509KeyStorageFlags keyStorageFlags = X509KeyStorageFlags.DefaultKeySet)
    {
#if NET9_0_OR_GREATER
        return X509CertificateLoader.LoadPkcs12Collection(data, password, keyStorageFlags, CustomLimits);
#else
        var collection = new X509Certificate2Collection();
        collection.Import(data, password, keyStorageFlags);

        //On Windows, TLS refuses a key that .NET 8 imported as part of a collection without PersistKeySet. Loading the
        //one certificate does not have the fault, and gives the first with a private key, which replaces its copy here.
        if (OperatingSystem.IsWindows() && !keyStorageFlags.HasFlag(X509KeyStorageFlags.PersistKeySet)
            && collection.Any(x => x.HasPrivateKey)) {
            var single = new X509Certificate2(data, password, keyStorageFlags);
            var index = collection.ToList().FindIndex(x => x.HasPrivateKey && x.Thumbprint == single.Thumbprint);
            if (index < 0) {
                single.Dispose();
            } else {
                collection[index].Dispose();
                collection[index] = single;
            }
        }
        return collection;
#endif
    }


    internal static X509Certificate2 LoadPkcs12FromFile(
        string path,
        string? password,
        X509KeyStorageFlags keyStorageFlags = X509KeyStorageFlags.DefaultKeySet)
#if NET9_0_OR_GREATER
        => X509CertificateLoader.LoadPkcs12FromFile(path, password, keyStorageFlags, CustomLimits);
#else
        => new X509Certificate2(path, password, keyStorageFlags);
#endif


    /// <summary>Reads the certificates out of a DER-encoded PKCS#7 bundle.</summary>
    internal static X509Certificate2Collection LoadPkcs7Collection(ReadOnlySpan<byte> data)
    {
        var cms = new SignedCms();
        cms.Decode(data);
        return cms.Certificates;
    }


    /// <summary>Reloads a certificate and its private key through PKCS#12, which is what applies key storage flags.</summary>
    /// <returns>A new certificate. The original is left for the caller to dispose.</returns>
    internal static X509Certificate2 ReloadWithFlags(X509Certificate2 cert, X509KeyStorageFlags keyStorageFlags)
    {
        var pkcs12 = cert.Export(X509ContentType.Pkcs12);
        try {
            return LoadPkcs12(pkcs12, null, keyStorageFlags);
        } finally {
            CryptographicOperations.ZeroMemory(pkcs12);
        }
    }


    /// <summary>Copies a certificate with an elliptic-curve private key attached.</summary>
    /// <remarks>
    /// Windows cannot read a public key whose point is compressed, so it cannot attach a key to such a certificate.
    /// The two are put in a PKCS#12 instead, which it pairs without reading the point.
    /// </remarks>
    internal static X509Certificate2 CopyWithEcPrivateKey<T>(X509Certificate2 cert, T key, Func<T, X509Certificate2> attach)
        where T : ECAlgorithm
    {
        try {
            return attach(key);
        } catch (CryptographicException) when (OperatingSystem.IsWindows() && IsCompressedPointOf(cert, key)) {
            return PairInPkcs12(cert, key);
        }
    }


    private static bool IsCompressedPointOf(X509Certificate2 cert, ECAlgorithm key)
    {
        var point = cert.GetPublicKey();
        var q = key.ExportParameters(false).Q;
        return point is [2 or 3, ..]
            && point[0] == (2 | (q.Y![^1] & 1))
            && point.AsSpan(1).SequenceEqual(q.X);
    }


    private static X509Certificate2 PairInPkcs12(X509Certificate2 cert, AsymmetricAlgorithm key)
    {
        //The password only has to match between writing and reading, as the bytes never leave this method
        const string password = "transient";
        var id = new Pkcs9LocalKeyId([1]);
        var contents = new Pkcs12SafeContents();
        contents.AddCertificate(cert).Attributes.Add(id);
        contents.AddShroudedKey(key, password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1))
            .Attributes.Add(id);
        var builder = new Pkcs12Builder();
        builder.AddSafeContentsUnencrypted(contents);
        builder.SealWithMac(password, HashAlgorithmName.SHA256, 1);
        return LoadPkcs12(builder.Encode(), password, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
    }


#if NET9_0_OR_GREATER
    private static readonly Pkcs12LoaderLimits CustomLimits = new(Pkcs12LoaderLimits.Defaults) {
        PreserveCertificateAlias = true,
        PreserveUnknownAttributes = true,
    };
#endif
}
#pragma warning restore SYSLIB0057
