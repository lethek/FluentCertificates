using System.Runtime.CompilerServices;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>Searches a named source, refusing what a certificate load would refuse to read.</summary>
internal static class NamedSource
{
    /// <summary>One batch holding every certificate the source holds. Nothing is read until it is asked for.</summary>
    /// <param name="source">The source to read.</param>
    /// <param name="flags">How to store the private keys of a PFX, or <see langword="null"/> for the default.</param>
    internal static IEnumerable<CertificateBatch> Enumerate(INamedSource source, X509KeyStorageFlags? flags)
    {
        using var contents = LoaderContents.Read([source.CreateInput()]);
        yield return CreateBatch(source, contents, flags);
    }


    /// <summary>The asynchronous counterpart of <see cref="Enumerate"/>.</summary>
    internal static async IAsyncEnumerable<CertificateBatch> EnumerateAsync(
        INamedSource source,
        X509KeyStorageFlags? flags,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        using var contents = await LoaderContents.ReadAsync([source.CreateInput()], cancellationToken).ConfigureAwait(false);
        yield return CreateBatch(source, contents, flags);
    }


    private static CertificateBatch CreateBatch(INamedSource source, LoaderContents contents, X509KeyStorageFlags? flags)
    {
        var item = contents.Items[0];
        var keys = new List<InputKey>();
        var certs = new List<X509Certificate2>();
        try {
            //Keys first, as reading them tells a missing password from a wrong one
            KeyReader.ReadKeys(item, keys);
            CertificateSet.ReadCertificates(item, flags, certs.Add);
            contents.ThrowIfAnyUnrecognised();
            return new(certs, source.GetLocation());

        } catch {
            certs.ForEach(x => x.Dispose());
            throw;

        } finally {
            keys.ForEach(x => x.Clear());
        }
    }
}
