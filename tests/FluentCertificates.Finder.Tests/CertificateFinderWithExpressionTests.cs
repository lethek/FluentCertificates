using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>The adapter keeps its sources in a loader, so <c>with</c> has to reach them there.</summary>
public class CertificateFinderWithExpressionTests
{
    [Test]
    public async Task With_ReplacesTheSourcesAndTheFilter_AndLeavesTheOriginalIntact()
    {
        using var held = TestTools.LoadCertificateResource("ecdsa-no-key.pem");
        var store = new CertificateStoreSource("My", StoreLocation.CurrentUser);
        var original = new CertificateFinder().AddSource(store);
        var replacement = new CertificateCollectionSource([held]);

        var replaced = original with { Sources = [replacement] };
        var filtered = replaced with { Filter = CertificateFilter.Empty.Add(x => false) };

        await Assert.That(replaced.Sources.Single()).IsSameReferenceAs(replacement);
        await Assert.That(replaced.Single().Certificate).IsSameReferenceAs(held);
        await Assert.That(filtered.ToList()).IsEmpty();
        await Assert.That(replaced.Filter.IsEmpty).IsTrue();
        await Assert.That(original.Sources.Single()).IsSameReferenceAs(store);
    }
}
