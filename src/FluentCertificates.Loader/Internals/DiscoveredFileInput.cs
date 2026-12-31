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


    /// <summary>Reads every certificate of this file, or none if a structure in it cannot be read.</summary>
    /// <param name="contents">What the file holds, of which a structure of another kind is passed over.</param>
    /// <param name="loaderFlags">How the loader stores keys, which the directory's own flags override.</param>
    /// <returns>The certificates, which the caller owns.</returns>
    internal X509Certificate2Collection ReadCertificates(IEnumerable<Content> contents, X509KeyStorageFlags? loaderFlags)
    {
        var certs = new X509Certificate2Collection();
        try {
            foreach (var content in contents) {
                certs.AddRange(directory.ReadContent(content, directory.GetPkcs12Flags(loaderFlags)));
            }
            return certs;

        } catch {
            //The caller never gets these, so nothing else can release what was read before the bad block.
            //Unobservable from a test, so a mutation run reports the loop below as a survivor.
            foreach (var cert in certs) {
                cert.Dispose();
            }
            throw;
        }
    }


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
