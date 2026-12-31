using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>
/// A certificate found by a <see cref="CertificateQuery"/>, together with where it was found.
/// </summary>
public record CertificateFinderResult
{
    /// <summary>The source the certificate was found in.</summary>
    public required AbstractCertificateSource Source { get; init; }


    /// <summary>
    /// Identifies the certificate within its source: the full path for a file, the location and name
    /// for a store, the thumbprint for a collection, or the name of PEM text or data, such as
    /// <c>the PEM text #2</c>. Two sources whose reach overlaps report the same location for the same certificate,
    /// so a caller who wants one result rather than two can collapse them on it.
    /// </summary>
    public required string Location { get; init; }


    /// <summary>The certificate that was found.</summary>
    /// <remarks>
    /// <para>
    /// A store, directory, file, PEM or data source returns a new instance, which the caller must dispose. A
    /// collection source returns the caller's own instance, which the library never disposes.
    /// </para>
    /// <para>
    /// Where a search attaches a private key to a certificate from a collection or a custom source, this is a copy
    /// instead, which the caller owns and must dispose. The source's <see cref="AbstractCertificateSource.Release"/> is
    /// given the original, so compare instances by reference to tell the two apart.
    /// </para>
    /// </remarks>
    public required X509Certificate2 Certificate { get; init; }


    /// <summary>Whether <see cref="Certificate"/> is a copy the search made, which the source knows nothing of.</summary>
    internal bool IsCopy { get; init; }


    /// <summary>Lets go of a result that the caller is not getting.</summary>
    internal void Discard()
    {
        if (IsCopy) {
            Certificate.Dispose();
        } else {
            Source.Release(this);
        }
    }
}
