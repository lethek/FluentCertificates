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


#if NET9_0_OR_GREATER
    private static readonly Pkcs12LoaderLimits CustomLimits = new(Pkcs12LoaderLimits.Defaults) {
        PreserveCertificateAlias = true,
        PreserveUnknownAttributes = true,
    };
#endif
}
#pragma warning restore SYSLIB0057
