using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>
/// The counterpart of the adapter's <c>with</c> expression test: a loader's sources and a query's filter are
/// replaced through their methods instead.
/// </summary>
public class CertificateQueryWithExpressionTests
{
    [Test]
    public async Task With_ReplacesTheSourcesAndTheFilter_AndLeavesTheOriginalIntact()
    {
        using var held = TestTools.LoadCertificateResource("ecdsa-no-key.pem");
        var store = new CertificateStoreSource("My", StoreLocation.CurrentUser);
        var original = new CertificateLoader().AddSource(store);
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
