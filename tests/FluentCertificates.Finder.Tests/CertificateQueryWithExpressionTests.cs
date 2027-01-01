using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>
/// A finder's sources and a query's filter are replaced through their methods.
/// </summary>
public class CertificateQueryWithExpressionTests
{
    [Test]
    public async Task With_ReplacesTheSourcesAndTheFilter_AndLeavesTheOriginalIntact()
    {
        using var held = TestTools.LoadCertificateResource("ecdsa-no-key.pem");
        var store = new CertificateStoreSource("My", StoreLocation.CurrentUser);
        var original = new CertificateFinder().AddSource(store);
        var replacement = new CertificateCollectionSource([held]);

        var replaced = original.ClearSources().AddSource(replacement);
        var query = replaced.FindCertificates();
        var filtered = query.Where(x => false);

        await Assert.That(replaced.Sources.Single()).IsSameReferenceAs(replacement);
        await Assert.That(query.Single().Certificate).IsSameReferenceAs(held);
        await Assert.That(filtered.ToList()).IsEmpty();
        await Assert.That(query.Filter.IsEmpty).IsTrue();
        await Assert.That(original.Sources.Single()).IsSameReferenceAs(store);
    }
}
