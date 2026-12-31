using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>Certificates a source produced together, sharing one location.</summary>
/// <remarks>
/// Handing over a batch hands over the certificates in it: every one that does not reach the
/// caller is released through <see cref="AbstractCertificateSource.Release"/>, as is one the caller gets a copy of
/// because a search attached a private key to it. Produce one batch per group
/// the source materialises at once, such as a file or a store, since batches are pulled one at a time and
/// only as far as the caller reads.
/// </remarks>
public sealed class CertificateBatch
{
    /// <summary>Initializes a new instance of the <see cref="CertificateBatch"/> class.</summary>
    /// <param name="certificates">The certificates, copied into the batch.</param>
    /// <param name="location">Where they were found. See <see cref="CertificateFinderResult.Location"/>.</param>
    /// <exception cref="ArgumentNullException"><paramref name="certificates"/> or <paramref name="location"/> is null.</exception>
    public CertificateBatch(IEnumerable<X509Certificate2> certificates, string location)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        ArgumentNullException.ThrowIfNull(location);

        _certificates = certificates.ToArray();
        Location = location;
    }


    /// <summary>The certificates in this batch, in the order the source produced them.</summary>
    public IReadOnlyList<X509Certificate2> Certificates => _certificates;


    /// <summary>Where every certificate in this batch was found.</summary>
    public string Location { get; }


    /// <summary>
    /// Gives a certificate read from a file its private key, taking ownership of the certificate and returning the one
    /// to use.
    /// </summary>
    internal Func<X509Certificate2, X509Certificate2>? KeyAttacher { get; init; }


    /// <summary>
    /// Called as a certificate is about to be handed out, so that no key is imported for one the caller never reaches.
    /// </summary>
    internal void AttachPrivateKey(int index)
    {
        if (KeyAttacher != null) {
            _certificates[index] = KeyAttacher(_certificates[index]);
        }
    }


    /// <summary>
    /// Puts a copy of a certificate in its place, which belongs to whoever gets it and not to the source.
    /// </summary>
    internal void SetCopy(int index, X509Certificate2 copy)
    {
        _certificates[index] = copy;
        (_copies ??= []).Add(index);
    }


    internal bool IsCopy(int index)
        => _copies?.Contains(index) == true;


    private readonly X509Certificate2[] _certificates;
    private HashSet<int>? _copies;
}
