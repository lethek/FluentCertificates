using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A file found in a directory, which is skipped and reported rather than thrown for.</summary>
internal sealed class DiscoveredFileInput(CertificateDirectorySource directory, string path, FileFormat format)
    : FileInput(directory.FileSystem, path, directory.Password)
{
    private bool _reported;


    internal CertificateDirectorySource Directory => directory;

    internal FileFormat Format => format;


    /// <summary>Reads the certificates out of one structure of this file, passing over one of another kind.</summary>
    /// <param name="content">The structure.</param>
    /// <param name="loaderFlags">How the loader stores keys, which the directory's own flags override.</param>
    internal X509Certificate2Collection ReadCertificates(Content content, X509KeyStorageFlags? loaderFlags)
        => directory.ReadContent(content, directory.GetPkcs12Flags(loaderFlags));


    /// <summary>Tells the directory's failure callback about this file, the first time only.</summary>
    internal void Report(Exception failure)
    {
        if (!_reported) {
            _reported = true;
            directory.OnLoadFailure?.Invoke(Name, failure);
        }
    }


    /// <summary>
    /// What to report if this file holds no certificate, or <see langword="null"/> if its name and content allow that.
    /// </summary>
    internal CryptographicException? GetNoCertificateFailure(IReadOnlyList<Content> contents)
        => CertificateDirectorySource.MayHoldNoCertificate(contents, format)
            ? null
            : CertificateDirectorySource.CreateNoCertificateException();


    /// <summary>
    /// What a load of something other than certificates reports of this file, or <see langword="null"/>. A file
    /// holding what is wanted is not reported for holding no certificate.
    /// </summary>
    /// <param name="contents">What the file holds.</param>
    /// <param name="holdsWanted">Whether that includes what is being loaded.</param>
    internal CryptographicException? GetFailureUnlessWanted(IReadOnlyList<Content> contents, bool holdsWanted)
    {
        //A PFX is not opened here, so it is taken to hold certificates
        var holdsCertificate = contents.Any(x => x.IsUnreadableCertificate
            || x.Kind is ContentKind.Certificate or ContentKind.CertificateBundle or ContentKind.Pkcs12);
        return holdsWanted || holdsCertificate ? null : GetNoCertificateFailure(contents);
    }
}
