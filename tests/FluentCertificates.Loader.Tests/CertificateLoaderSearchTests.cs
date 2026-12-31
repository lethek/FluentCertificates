using System.IO.Abstractions.TestingHelpers;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

/// <summary>Searching the sources a loader holds.</summary>
public class CertificateLoaderSearchTests
{
    [Test]
    public async Task FindCertificates_OverHeldCertificates_YieldsTheCallersOwnInstances()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");

        var found = new CertificateLoader().AddCertificates(first, second).FindCertificates().ToList();

        await Assert.That(found.Select(x => x.Source.Kind)).IsEquivalentTo(["Collection", "Collection"], CollectionOrdering.Matching);
        await Assert.That(ReferenceEquals(found[0].Certificate, first)).IsTrue();
        await Assert.That(ReferenceEquals(found[1].Certificate, second)).IsTrue();
    }


    [Test]
    public async Task Where_AndTheNameMatchers_NarrowTheSearch_AndLeaveTheOriginalQueryIntact()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        var all = new CertificateLoader().AddCertificates(first, second).FindCertificates();

        var bySubject = all.WhereSubjectMatches(new X500DistinguishedName("CN=second"));
        var byIssuer = all.WhereIssuerMatches(new X500DistinguishedName("CN=first"));
        var byPredicate = all.Where(x => x.Certificate.Subject == "CN=second").Where(x => x.Certificate.Subject != "CN=first");

        await Assert.That(bySubject.Single().Certificate).IsSameReferenceAs(second);
        await Assert.That(byIssuer.Single().Certificate).IsSameReferenceAs(first);
        await Assert.That(byPredicate.Single().Certificate).IsSameReferenceAs(second);
        await Assert.That(byPredicate.Filter.Predicates.Length).IsEqualTo(2);
        await Assert.That(all.Filter.IsEmpty).IsTrue();
        await Assert.That(all.Count()).IsEqualTo(2);
    }


    [Test]
    public async Task Terminals_AnswerOverEverySource()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        var query = new CertificateLoader().AddCertificates(first).AddCertificates(second).FindCertificates();

        await Assert.That(query.Any(x => x.Certificate.Subject == "CN=second")).IsTrue();
        await Assert.That(query.All(x => x.Certificate.Subject == "CN=second")).IsFalse();
        await Assert.That(query.Count(x => true)).IsEqualTo(2);
        await Assert.That(query.First(x => true).Certificate).IsSameReferenceAs(first);
        await Assert.That(query.FirstOrDefault(x => false)).IsNull();
        await Assert.That(query.Last(x => true).Certificate).IsSameReferenceAs(second);
        await Assert.That(query.LastOrDefault(x => false)).IsNull();
        await Assert.That(query.Single(x => x.Certificate.Subject == "CN=first").Certificate).IsSameReferenceAs(first);
        await Assert.That(() => query.SingleOrDefault(x => true)).ThrowsExactly<InvalidOperationException>();
    }


    [Test]
    public async Task AsyncTerminalsAndEnumeration_AnswerAsTheSynchronousOnesDo()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        var query = new CertificateLoader().AddCertificates(first).AddCertificates(second).FindCertificates();

        var found = new List<X509Certificate2>();
        await foreach (var result in query.AsAsyncEnumerable()) {
            found.Add(result.Certificate);
        }

        await Assert.That(found.Select(x => x.Subject)).IsEquivalentTo(["CN=first", "CN=second"], CollectionOrdering.Matching);
        await Assert.That(await query.AnyAsync(x => x.Certificate.Subject == "CN=second")).IsTrue();
        await Assert.That(await query.AllAsync(x => x.Certificate.Subject == "CN=second")).IsFalse();
        await Assert.That(await query.CountAsync(x => true)).IsEqualTo(2);
        await Assert.That((await query.FirstAsync(x => true)).Certificate).IsSameReferenceAs(first);
        await Assert.That(await query.FirstOrDefaultAsync(x => false)).IsNull();
        await Assert.That((await query.LastAsync(x => true)).Certificate).IsSameReferenceAs(second);
        await Assert.That(await query.LastOrDefaultAsync(x => false)).IsNull();
        await Assert.That((await query.SingleAsync(x => x.Certificate.Subject == "CN=first")).Certificate).IsSameReferenceAs(first);
        await Assert.That(async () => await query.SingleOrDefaultAsync(x => true)).ThrowsExactly<InvalidOperationException>();
    }


    [Test]
    public async Task FindCertificates_OverACustomSource_PushesTheFilterDown_AndReleasesWhatItDiscards()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        using var third = CreateCertificate("third");
        var source = new RecordingSource(first, second, third);
        var query = new CertificateLoader().AddSource(source).FindCertificates();

        var found = query.First(x => x.Certificate.Subject == "CN=second");

        await Assert.That(found.Source).IsSameReferenceAs(source);
        await Assert.That(found.Location).IsEqualTo("recorded");
        await Assert.That(source.Filters.Single().Predicates.Length).IsEqualTo(1);
        await Assert.That(source.Released).IsEquivalentTo(["CN=first", "CN=third"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task Last_ReadsTheNewestSourceBackwards_AndStopsThere()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        using var third = CreateCertificate("third");
        var older = new RecordingSource(first);
        var newer = new RecordingSource(second, third);

        var found = new CertificateLoader().AddSource(older).AddSource(newer).FindCertificates().Last(x => true);

        await Assert.That(found.Certificate).IsSameReferenceAs(third);
        await Assert.That(newer.ReadDescending).IsTrue();
        await Assert.That(newer.Released).IsEquivalentTo(["CN=second"], CollectionOrdering.Matching);
        await Assert.That(older.Filters).IsEmpty();
    }


    [Test]
    public async Task FindCertificates_OverADirectory_ReadsItsFilesThroughTheLoadersFileSystem()
    {
        using var top = CreateCertificate("top");
        using var nested = CreateCertificate("nested");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/top.pem"] = new(top.ExportCertificatePem()),
            ["/certs/sub/nested.crt"] = new(nested.RawData),
            ["/other/top.cer"] = new(top.RawData)
        });
        var loader = new CertificateLoader(files);

        var flat = Read(loader.AddDirectory("/certs").FindCertificates());
        var deep = Read(loader.AddDirectory("/certs", recurse: true).FindCertificates());
        var narrowed = Read(loader.AddDirectory("/certs", recurse: true, searchPattern: "*.crt").FindCertificates());
        var several = Read(loader.AddDirectories("/certs", "/other").FindCertificates());

        await Assert.That(flat).IsEquivalentTo(["CN=top"], CollectionOrdering.Matching);
        await Assert.That(deep).IsEquivalentTo(["CN=top", "CN=nested"]);
        await Assert.That(narrowed).IsEquivalentTo(["CN=nested"], CollectionOrdering.Matching);
        await Assert.That(several).IsEquivalentTo(["CN=top", "CN=top"], CollectionOrdering.Matching);
    }


    /// <summary>Puts a certificate in a store of its own, so the test does not rest on what the machine holds.</summary>
    [Test]
    [UnsupportedOSPlatform("macos")]
    public async Task FindCertificates_OverAStore_YieldsWhatTheStoreHolds()
    {
        const string name = "FluentCertificatesTests";
        using var cert = CreateCertificate("stored");
        using var publicOnly = X509Certificate2.CreateFromPem(cert.ExportCertificatePem());
        using var store = new X509Store(name, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(publicOnly);
        try {
            var found = new CertificateLoader().AddStore(name, StoreLocation.CurrentUser).FindCertificates().ToList();

            try {
                await Assert.That(found.Select(x => x.Certificate.Thumbprint)).Contains(cert.Thumbprint);
                await Assert.That(found.Select(x => x.Location).Distinct()).IsEquivalentTo(["CurrentUser\\" + name]);
                await Assert.That(found.Select(x => x.Source.Kind).Distinct()).IsEquivalentTo(["Store"]);
            } finally {
                found.ForEach(x => x.Certificate.Dispose());
            }
        } finally {
            store.Remove(publicOnly);
        }
    }


    [Test]
    public async Task AddingSources_ListsThemInTheOrderAdded()
    {
        using var held = CreateCertificate("held");
        using var store = new X509Store("Custom", StoreLocation.CurrentUser);
        var custom = new RecordingSource();
        var empty = new CertificateLoader();

        var loader = empty
            .AddStore(store)
            .AddStore("Named", StoreLocation.LocalMachine)
            .AddStore(StoreName.CertificateAuthority, StoreLocation.CurrentUser)
            .AddStores(new X509Store[] { store })
            .AddStores(("First", StoreLocation.CurrentUser), ("Second", StoreLocation.CurrentUser))
            .AddStores((StoreName.My, StoreLocation.CurrentUser))
            .AddDirectory("/one")
            .AddDirectories(["/two"], recurse: true)
            .AddDirectories("/three")
            .AddSource(custom)
            .AddSources(custom)
            .AddCertificates(held);

        await Assert.That(loader.Sources.Select(Describe)).IsEquivalentTo([
            "Store CurrentUser/Custom", "Store LocalMachine/Named", "Store CurrentUser/CA", "Store CurrentUser/Custom",
            "Store CurrentUser/First", "Store CurrentUser/Second", "Store CurrentUser/My",
            "Directory /one False", "Directory /two True", "Directory /three False",
            "Recording", "Recording", "Collection"
        ], CollectionOrdering.Matching);
        await Assert.That(loader.FindCertificates().Sources).IsEquivalentTo(loader.Sources, CollectionOrdering.Matching);
        await Assert.That(empty.Sources).IsEmpty();
    }


    [Test]
    public async Task AddCommonStores_AddsTheSevenOfThem()
    {
        var loader = new CertificateLoader().AddCommonStores();

        await Assert.That(loader.Sources.Select(Describe)).IsEquivalentTo([
            "Store CurrentUser/My", "Store CurrentUser/CA", "Store CurrentUser/Root",
            "Store LocalMachine/My", "Store LocalMachine/CA", "Store LocalMachine/Root", "Store LocalMachine/WebHosting"
        ], CollectionOrdering.Matching);
    }


    [Test]
    public async Task RemovingSources_MatchesByValue_AndLeavesTheOriginalLoaderIntact()
    {
        var my = new CertificateStoreSource("My", StoreLocation.CurrentUser);
        var root = new CertificateStoreSource("Root", StoreLocation.CurrentUser);
        var loader = new CertificateLoader().AddSources(my, root).AddDirectory("/one").AddSource(my);

        var withoutOne = loader.RemoveSource(new CertificateStoreSource("My", StoreLocation.CurrentUser));
        var withoutSet = loader.RemoveSources(my, root);
        var withoutMatching = loader.RemoveSources(x => x.Kind == "Store");
        var cleared = loader.ClearSources();

        await Assert.That(withoutOne.Sources.Select(Describe)).IsEquivalentTo(["Store CurrentUser/Root", "Directory /one False"], CollectionOrdering.Matching);
        await Assert.That(withoutSet.Sources.Select(Describe)).IsEquivalentTo(["Directory /one False"], CollectionOrdering.Matching);
        await Assert.That(withoutMatching.Sources.Select(Describe)).IsEquivalentTo(["Directory /one False"], CollectionOrdering.Matching);
        await Assert.That(cleared.Sources).IsEmpty();
        await Assert.That(loader.Sources.Count).IsEqualTo(4);
    }


    [Test]
    public async Task FindCertificates_ReadsEqualSourcesOnce_InTheOrderAdded()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/one/first.cer"] = new(first.RawData),
            ["/two/second.cer"] = new(second.RawData)
        });

        var loader = new CertificateLoader(files).AddDirectory("/two").AddDirectory("/one").AddDirectory("/two");

        await Assert.That(Read(loader.FindCertificates())).IsEquivalentTo(["CN=second", "CN=first"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task CertificateQuery_HasNoPublicConstructor()
        => await Assert.That(typeof(CertificateQuery).GetConstructors()).IsEmpty();


    private static List<string> Read(CertificateQuery query)
    {
        var subjects = new List<string>();
        foreach (var result in query) {
            subjects.Add(result.Certificate.Subject);
            result.Certificate.Dispose();
        }
        return subjects;
    }


    private static string Describe(AbstractCertificateSource source)
        => source switch {
            CertificateStoreSource x => $"Store {x.Location}/{x.Name}",
            CertificateDirectorySource x => $"Directory {x.Path} {x.Recurse}",
            _ => source.Kind
        };


    /// <summary>A source of the caller's own, recording how it was searched.</summary>
    private sealed record RecordingSource(params X509Certificate2[] Certificates) : AbstractCertificateSource
    {
        public override string Kind => "Recording";

        public List<CertificateFilter> Filters { get; } = [];

        public List<string> Released { get; } = [];

        public bool ReadDescending { get; private set; }

        public override void Release(CertificateFinderResult result)
            => Released.Add(result.Certificate.Subject);

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        {
            Filters.Add(filter);
            return [new CertificateBatch(Certificates, "recorded")];
        }

        protected override IEnumerable<CertificateBatch> EnumerateDescending(CertificateFilter filter)
        {
            ReadDescending = true;
            return Enumerate(filter);
        }
    }


    private static X509Certificate2 CreateCertificate(string commonName)
    {
        using var key = ECDsa.Create();
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }
}
