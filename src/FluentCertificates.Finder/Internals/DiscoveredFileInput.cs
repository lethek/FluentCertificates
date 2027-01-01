using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A file found in a directory, which is skipped and reported rather than thrown for.</summary>
internal sealed class DiscoveredFileInput(CertificateDirectorySource directory, string path, FileFormat format)
    : FileInput(directory.FileSystem, path, directory.Password)
{
    private bool _reported;


    internal override bool SkipsFailures => true;


    /// <summary>Tells the directory's failure callback about this file, the first time only.</summary>
    internal override void Report(Exception failure)
    {
        if (!_reported) {
            _reported = true;
            directory.OnLoadFailure?.Invoke(Name, failure);
        }
    }


    internal override X509KeyStorageFlags? GetKeyStorageFlags(X509KeyStorageFlags? finderFlags)
        => directory.KeyStorageFlags ?? finderFlags;


    protected override CryptographicException CreateUnreadableCertificateException(Content content)
        => new($"The {content.AddLine($"{content.Label} block")} is damaged or not in a format that can be read.");


    protected override X509Certificate2Collection LoadAndNameFailure(Content content, Func<X509Certificate2Collection> load)
    {
        try {
            return load();
        } catch (CryptographicException ex) when (content.Line != null) {
            throw new CryptographicException($"Could not read the {content.AddLine($"{content.Label} block")}: {ex.Message}", ex);
        }
    }


    internal override CryptographicException? GetNoCertificateFailure(IReadOnlyList<Content> contents)
        => MayHoldNoCertificate(contents)
            ? null
            : new("The file holds no certificate in any encoding this source reads.");


    /// <summary>
    /// Whether a file holding no certificate is as it should be. PEM text called <c>.pem</c> or <c>.ca-bundle</c>,
    /// a binary PKCS#7 bundle, and anything recognised under an extension that promises no certificate may
    /// legitimately hold none.
    /// </summary>
    private bool MayHoldNoCertificate(IReadOnlyList<Content> contents)
    {
        if (format == FileFormat.Anything) {
            return !contents.All(x => x is { Kind: ContentKind.Unknown, Label: null });
        }
        return contents.Any(IsBinary)
            ? contents.All(x => x.Kind == ContentKind.CertificateBundle)
            : format == FileFormat.Pem;
    }


    /// <summary>Whether content is a whole binary file. A key encrypted by OpenSSL's own method has no label either.</summary>
    private static bool IsBinary(Content content)
        => content.Label is null && content.Kind != ContentKind.LegacyEncryptedPrivateKey;
}
