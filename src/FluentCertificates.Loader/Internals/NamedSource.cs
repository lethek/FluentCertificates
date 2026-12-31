using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>Searches a named source, refusing what a certificate load would refuse to read.</summary>
internal static class NamedSource
{
    /// <summary>One batch holding every certificate the source holds. Nothing is read until it is asked for.</summary>
    /// <param name="source">The source to read.</param>
    /// <param name="filter">The filter it is being searched with.</param>
    internal static IEnumerable<CertificateBatch> Enumerate<T>(T source, CertificateFilter filter)
        where T : AbstractCertificateSource, INamedSource
    {
        using var own = SearchKeys.CreateUnlessPartOf(filter, source);
        var keys = own ?? filter.SearchKeys!;
        keys.Gather();
        using var contents = LoaderContents.Read([source.CreateInput()]);
        yield return CreateBatch(source, contents, filter.KeyStorageFlags, keys);
    }


    /// <summary>The asynchronous counterpart of <see cref="Enumerate"/>.</summary>
    internal static async IAsyncEnumerable<CertificateBatch> EnumerateAsync<T>(
        T source,
        CertificateFilter filter,
        [EnumeratorCancellation] CancellationToken cancellationToken)
        where T : AbstractCertificateSource, INamedSource
    {
        using var own = SearchKeys.CreateUnlessPartOf(filter, source);
        var keys = own ?? filter.SearchKeys!;
        await keys.GatherAsync(cancellationToken).ConfigureAwait(false);
        using var contents = await LoaderContents.ReadAsync([source.CreateInput()], cancellationToken).ConfigureAwait(false);
        yield return CreateBatch(source, contents, filter.KeyStorageFlags, keys);
    }


    /// <summary>Gathering the keys has already refused what cannot be read.</summary>
    private static CertificateBatch CreateBatch(INamedSource source, LoaderContents contents, X509KeyStorageFlags? flags, SearchKeys keys)
    {
        var certs = new List<X509Certificate2>();
        try {
            CertificateSet.ReadCertificates(contents.Items[0], flags, certs.Add);
            return new(certs, source.GetLocation()) { KeyAttacher = keys.AttachKey };

        } catch {
            certs.ForEach(x => x.Dispose());
            throw;
        }
    }
}
