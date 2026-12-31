using System.Collections;
using System.Formats.Asn1;
using System.IO.Abstractions;
using System.IO.Abstractions.TestingHelpers;
using System.Linq.Expressions;
using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

using TUnit.Assertions.Enums;


namespace FluentCertificates;

public class CertificateFinderTests
{
    [Test]
    public async Task AddStores_WithEmptyArray_AddsNoSources()
    {
        var finder = new CertificateFinder(MockFileSystem);
        var result = finder.AddStores(Array.Empty<X509Store>());

        await Assert.That(result.Sources).IsEmpty();
    }


    [Test]
    public async Task AddDirectories_WithEmptyEnumerable_AddsNoSources()
    {
        var finder = new CertificateFinder(MockFileSystem);
        var result = finder.AddDirectories(Enumerable.Empty<string>());

        await Assert.That(result.Sources).IsEmpty();
    }


    [Test]
    public async Task ClearSources_LeavesTheOriginalFinderIntact()
    {
        var finder = new CertificateFinder(MockFileSystem).AddStore(StoreName.My, StoreLocation.CurrentUser);

        var cleared = finder.ClearSources();

        //Clearing produces a new finder rather than emptying this one, so the original still has its store
        await Assert.That(cleared.Sources).IsEmpty();
        await Assert
            .That(StoresOf(finder))
            .IsEquivalentTo([("My", StoreLocation.CurrentUser)], CollectionOrdering.Matching);
    }


    /// <summary>
    /// Sources are records, so a source equal to one that was added removes it. The caller does not have
    /// to have kept the instance they added.
    /// </summary>
    [Test]
    public async Task RemoveSource_MatchesBySourceValue_AndLeavesTheOriginalFinderIntact()
    {
        var finder = new CertificateFinder(MockFileSystem)
            .AddStore(StoreName.My, StoreLocation.CurrentUser)
            .AddStore(StoreName.Root, StoreLocation.CurrentUser);

        var narrowed = finder.RemoveSource(new CertificateStoreSource("My", StoreLocation.CurrentUser));

        await Assert
            .That(StoresOf(narrowed))
            .IsEquivalentTo([("Root", StoreLocation.CurrentUser)], CollectionOrdering.Matching);

        //Removing produces a new finder rather than editing this one
        await Assert.That(finder.Sources.Count).IsEqualTo(2);
    }


    /// <summary>
    /// A duplicate is searched no differently from the original, so one call takes both off rather than
    /// leaving the caller to count how many times they added it.
    /// </summary>
    [Test]
    public async Task RemoveSource_WithTheSameSourceAddedTwice_RemovesBoth()
    {
        var finder = new CertificateFinder(MockFileSystem).AddDirectory("/certs").AddDirectory("/certs");

        var narrowed = finder.RemoveSource(new CertificateDirectorySource("/certs", false, MockFileSystem));

        await Assert.That(narrowed.Sources).IsEmpty();
    }


    [Test]
    public async Task RemoveSource_WithASourceThatWasNeverAdded_ChangesNothing()
    {
        var finder = new CertificateFinder(MockFileSystem).AddStore(StoreName.My, StoreLocation.CurrentUser);

        var narrowed = finder.RemoveSource(new CertificateStoreSource("Root", StoreLocation.LocalMachine));

        await Assert
            .That(StoresOf(narrowed))
            .IsEquivalentTo([("My", StoreLocation.CurrentUser)], CollectionOrdering.Matching);
    }


    [Test]
    public async Task RemoveSources_WithSeveralSources_RemovesEachOfThem()
    {
        var finder = new CertificateFinder(MockFileSystem)
            .AddStore(StoreName.My, StoreLocation.CurrentUser)
            .AddStore(StoreName.Root, StoreLocation.CurrentUser)
            .AddStore(StoreName.CertificateAuthority, StoreLocation.CurrentUser);

        var narrowed = finder.RemoveSources(
            new CertificateStoreSource("My", StoreLocation.CurrentUser),
            new CertificateStoreSource("CA", StoreLocation.CurrentUser)
        );

        await Assert
            .That(StoresOf(narrowed))
            .IsEquivalentTo([("Root", StoreLocation.CurrentUser)], CollectionOrdering.Matching);
    }


    [Test]
    public async Task RemoveSources_WithAPredicate_RemovesEveryMatch()
    {
        var finder = new CertificateFinder(MockFileSystem)
            .AddStore(StoreName.My, StoreLocation.CurrentUser)
            .AddDirectory("/certs")
            .AddDirectory("/other");

        var narrowed = finder.RemoveSources(x => x.Kind == "Directory");

        await Assert
            .That(StoresOf(narrowed))
            .IsEquivalentTo([("My", StoreLocation.CurrentUser)], CollectionOrdering.Matching);
    }


    /// <summary>
    /// Removing a source stops it being searched, not merely listed.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_AfterRemovingADirectory_SkipsIt()
    {
        using var kept = CreateSelfSignedCertificate("Kept");
        using var dropped = CreateSelfSignedCertificate("Dropped");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/kept/kept.cer", new MockFileData(kept.RawData));
        fs.AddFile("/dropped/dropped.cer", new MockFileData(dropped.RawData));

        var results = new CertificateFinder(fs)
            .AddDirectory("/kept")
            .AddDirectory("/dropped")
            .RemoveSource(new CertificateDirectorySource("/dropped", false, fs))
            .ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([kept.Thumbprint]);
    }


    [Test]
    public async Task AddStore_WithValidX509Store_AddsStoreToFinder()
    {
        var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        var finder = new CertificateFinder(MockFileSystem).AddStore(store);

        await Assert
            .That(StoresOf(finder))
            .IsEquivalentTo([("My", StoreLocation.CurrentUser)], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddStore_WithNameAndLocation_AddsStoreToFinder()
    {
        var finder = new CertificateFinder(MockFileSystem).AddStore(StoreName.My, StoreLocation.LocalMachine);

        await Assert
            .That(StoresOf(finder))
            .IsEquivalentTo([("My", StoreLocation.LocalMachine)], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddStores_WithMultipleStores_AddsAllStores()
    {
        var store1 = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        var store2 = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        var finder = new CertificateFinder(MockFileSystem).AddStores(store1, store2);

        await Assert
            .That(StoresOf(finder))
            .IsEquivalentTo([
                ("My", StoreLocation.CurrentUser),
                ("Root", StoreLocation.LocalMachine)
            ], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddStores_WithNameAndLocationPairs_AddsAllStores()
    {
        (string, StoreLocation)[] expected = [("My", StoreLocation.CurrentUser), ("Root", StoreLocation.LocalMachine)];

        var fromParams = new CertificateFinder(MockFileSystem)
            .AddStores(("My", StoreLocation.CurrentUser), ("Root", StoreLocation.LocalMachine));

        var fromEnumerable = new CertificateFinder(MockFileSystem)
            .AddStores(new List<(string, StoreLocation)> { ("My", StoreLocation.CurrentUser), ("Root", StoreLocation.LocalMachine) });

        await Assert.That(StoresOf(fromParams)).IsEquivalentTo(expected, CollectionOrdering.Matching);
        await Assert.That(StoresOf(fromEnumerable)).IsEquivalentTo(expected, CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddStores_WithStoreNameAndLocationPairs_AddsAllStores()
    {
        (string, StoreLocation)[] expected = [("My", StoreLocation.CurrentUser), ("Root", StoreLocation.LocalMachine)];

        var fromParams = new CertificateFinder(MockFileSystem)
            .AddStores((StoreName.My, StoreLocation.CurrentUser), (StoreName.Root, StoreLocation.LocalMachine));

        var fromEnumerable = new CertificateFinder(MockFileSystem)
            .AddStores(new List<(StoreName, StoreLocation)> { (StoreName.My, StoreLocation.CurrentUser), (StoreName.Root, StoreLocation.LocalMachine) });

        await Assert.That(StoresOf(fromParams)).IsEquivalentTo(expected, CollectionOrdering.Matching);
        await Assert.That(StoresOf(fromEnumerable)).IsEquivalentTo(expected, CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddDirectory_WithValidPath_AddsDirectorySource()
    {
        var finder = new CertificateFinder(MockFileSystem).AddDirectory("/certs");

        await Assert
            .That(DirectoryPathsOf(finder))
            .IsEquivalentTo(["/certs"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddDirectory_WithNonExistentPath_DoesNotThrow()
    {
        var finder = new CertificateFinder(MockFileSystem);

        await Assert.That(() => finder.AddDirectory("/nonexistent")).ThrowsNothing();
    }


    [Test]
    public async Task AddDirectories_WithMultiplePaths_AddsAllDirectories()
    {
        var dirs = new[] { "/certs", "/backup/certs" };
        var finder = new CertificateFinder(MockFileSystem).AddDirectories(dirs);

        await Assert.That(DirectoryPathsOf(finder)).IsEquivalentTo(dirs, CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddCommonStores_AddsExpectedStores()
    {
        var finder = new CertificateFinder(MockFileSystem).AddCommonStores();

        await Assert
            .That(StoresOf(finder))
            .IsEquivalentTo([
                ("My", StoreLocation.CurrentUser),
                ("CA", StoreLocation.CurrentUser),
                ("Root", StoreLocation.CurrentUser),
                ("My", StoreLocation.LocalMachine),
                ("CA", StoreLocation.LocalMachine),
                ("Root", StoreLocation.LocalMachine),
                ("WebHosting", StoreLocation.LocalMachine)
            ], CollectionOrdering.Matching);
    }


    [Test]
    public async Task EnumerateCertificates_WithValidPath_ReturnsExpectedResults()
    {
        using var expectedNoKey = TestTools.LoadCertificateResource("ecdsa-no-key.pem");
        using var expectedWithKey = TestTools.LoadCertificateResource("ecdsa-with-key.pem");

        var finder = new CertificateFinder(MockFileSystem).AddDirectory("/certs");
        var results = finder.ToList();

        //Both files in the directory, identified rather than merely counted
        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([expectedNoKey.Thumbprint, expectedWithKey.Thumbprint], CollectionOrdering.Any);

        //The result records where it came from, so the source has to be the directory searched
        await Assert
            .That(results.Select(r => ((CertificateDirectorySource)r.Source).Path).Distinct())
            .IsEquivalentTo(["/certs"]);
    }


    [Test]
    public async Task EnumerateCertificates_WithTheSameDirectoryAddedTwice_ReturnsEachCertificateOnce()
    {
        using var expectedNoKey = TestTools.LoadCertificateResource("ecdsa-no-key.pem");
        using var expectedWithKey = TestTools.LoadCertificateResource("ecdsa-with-key.pem");

        var finder = new CertificateFinder(MockFileSystem).AddDirectory("/certs").AddDirectory("/certs");

        //Both additions are kept, so the caller still sees what they asked for
        await Assert.That(finder.Sources.Count).IsEqualTo(2);

        //...but the sources compare equal, so the directory is read once
        await Assert
            .That(ThumbprintsOf(finder.ToList()))
            .IsEquivalentTo([expectedNoKey.Thumbprint, expectedWithKey.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>
    /// Results are not deduplicated, so a file two sources both reach is reported by each of them. Where a
    /// certificate was found is part of the answer, and the caller who wants them collapsed can say so
    /// with <c>DistinctBy</c>.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_OverlappingDirectoryRoots_ReportTheSharedFileOncePerSource()
    {
        var fs = CreateEmptyMockFileSystem();
        using var top = CreateSelfSignedCertificate("Top");
        using var nested = CreateSelfSignedCertificate("Nested");
        fs.AddFile("/tree/top.cer", new MockFileData(top.RawData));
        fs.AddFile("/tree/sub/nested.cer", new MockFileData(nested.RawData));

        //Same path, different recursion: two distinct sources, and /tree/top.cer is found by both
        var finder = new CertificateFinder(fs).AddDirectory("/tree").AddDirectory("/tree", recurse: true);
        var results = finder.ToList();

        await Assert.That(finder.Sources.Count).IsEqualTo(2);
        await Assert
            .That(results.Select(r => r.Certificate.Thumbprint))
            .IsEquivalentTo([top.Thumbprint, top.Thumbprint, nested.Thumbprint], CollectionOrdering.Any);

        //Both copies name the same file, which is what a caller would deduplicate on
        await Assert
            .That(results.Where(r => r.Certificate.Thumbprint == top.Thumbprint).Select(r => r.Location).Distinct())
            .HasSingleItem();

        foreach (var result in results) {
            result.Certificate.Dispose();
        }
    }


    /// <summary>
    /// <see cref="CertificateFinder.Last"/> searches sources newest-first and stops at the first holding a
    /// match, so it must agree with reading everything forwards and taking the final result. This is the
    /// test that keeps the short-circuit honest.
    /// </summary>
    [Test]
    public async Task Last_AgreesWithEnumeratingForwards()
    {
        using var a = CreateSelfSignedCertificate("A");
        using var b = CreateSelfSignedCertificate("B");
        using var c = CreateSelfSignedCertificate("C");
        var first = new StubSource("Stub", "one", a, b) { Descending = true };
        var second = new StubSource("Stub", "two", c) { Descending = true };
        var finder = new CertificateFinder().AddSources(first, second);

        //Matching everything: the last result overall
        await Assert
            .That(finder.Last(x => true).Certificate.Thumbprint)
            .IsEqualTo(finder.Where(x => true).ToList().Last().Certificate.Thumbprint);

        //A predicate the newest source cannot satisfy, so it has to fall back to the older one
        Expression<Func<CertificateFinderResult, bool>> notC = x => x.Certificate.Subject != "CN=C";
        await Assert
            .That(finder.Last(notC).Certificate.Thumbprint)
            .IsEqualTo(finder.Where(notC).ToList().Last().Certificate.Thumbprint);
        await Assert.That(finder.Last(notC).Certificate.Thumbprint).IsEqualTo(b.Thumbprint);
    }


    [Test]
    public async Task Last_StopsAtTheNewestSourceHoldingAMatch()
    {
        using var a = CreateSelfSignedCertificate("A");
        using var c = CreateSelfSignedCertificate("C");
        var first = new StubSource("Stub", "one", a) { Descending = true };
        var second = new StubSource("Stub", "two", c) { Descending = true };

        var found = new CertificateFinder().AddSources(first, second).Last(x => true);

        await Assert.That(found.Certificate.Thumbprint).IsEqualTo(c.Thumbprint);
        await Assert.That(second.Calls).IsEquivalentTo(["descending"], CollectionOrdering.Matching);

        //The older source was never touched, which is the whole point of searching backwards
        await Assert.That(first.Calls).IsEmpty();
    }


    /// <summary>
    /// A source that cannot go backwards is read forwards and the last match kept, which is cheaper than
    /// making it buffer its whole output to reverse itself.
    /// </summary>
    [Test]
    public async Task Last_ForwardOnlySource_IsReadForwards()
    {
        using var a = CreateSelfSignedCertificate("A");
        using var b = CreateSelfSignedCertificate("B");
        var source = new StubSource("Stub", "one", a, b) { Descending = false };

        var found = new CertificateFinder().AddSource(source).Last(x => true);

        await Assert.That(found.Certificate.Thumbprint).IsEqualTo(b.Thumbprint);
        await Assert.That(source.Calls).IsEquivalentTo(["forward"], CollectionOrdering.Matching);
    }


    /// <summary>
    /// A source implementing <c>EnumerateDescending</c> must yield the
    /// true reverse of its forward pass, or <see cref="CertificateFinder.Last"/> silently disagrees with
    /// enumerating the finder. Asserted for the two sources that read from outside the process.
    /// </summary>
    /// <remarks>
    /// The last file holds two certificates, since a source reversing only the order it produces its
    /// batches in still passes when every batch holds one.
    /// </remarks>
    [Test]
    public async Task FindDescending_YieldsTheExactReverseOfFind()
    {
        var fs = CreateEmptyMockFileSystem();
        using var one = CreateSelfSignedCertificate("One");
        using var two = CreateSelfSignedCertificate("Two");
        using var three = CreateSelfSignedCertificate("Three");
        using var four = CreateSelfSignedCertificate("Four");
        fs.AddFile("/rev/a.cer", new MockFileData(one.RawData));
        fs.AddFile("/rev/b.cer", new MockFileData(two.RawData));
        fs.AddFile("/rev/c.pem", new MockFileData(PemBundle(three, four)));

        var directory = new CertificateDirectorySource("/rev", false, fs);
        var forwards = ThumbprintsOf(directory.Find(CertificateFilter.Empty));
        var backwards = ThumbprintsOf(directory.FindDescending(CertificateFilter.Empty)!);

        await Assert.That(forwards.Count).IsEqualTo(4);
        await Assert.That(backwards).IsEquivalentTo(Enumerable.Reverse(forwards), CollectionOrdering.Matching);

        var custom = new CertificateCollectionSource([one, two, three]);
        await Assert
            .That(custom.FindDescending(CertificateFilter.Empty)!.Select(x => x.Certificate.Thumbprint))
            .IsEquivalentTo([three.Thumbprint, two.Thumbprint, one.Thumbprint], CollectionOrdering.Matching);
    }


    /// <summary>
    /// What a source reversing only its batches and not their contents looks like from outside: the
    /// certificate <see cref="CertificateFinder.LastOrDefault"/> answers with is the one enumerating the
    /// finder ends on, whether or not the last file holds more than one.
    /// </summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LastOrDefault_OverADirectoryEndingInABundle_AgreesWithEnumeratingForwards(bool asynchronous)
    {
        var fs = CreateEmptyMockFileSystem();
        using var alone = CreateSelfSignedCertificate("Alone");
        using var bundledOne = CreateSelfSignedCertificate("Bundled One");
        using var bundledTwo = CreateSelfSignedCertificate("Bundled Two");
        fs.AddFile("/last/a.pem", new MockFileData(alone.ExportCertificatePem()));
        fs.AddFile(
            "/last/b.pem",
            new MockFileData(PemBundle(bundledOne, bundledTwo))
        );

        var finder = new CertificateFinder(fs).AddDirectory("/last");

        var forwards = finder.ToList();
        var expected = forwards[^1].Certificate.Thumbprint;
        foreach (var result in forwards) {
            result.Certificate.Dispose();
        }

        //Pinned, so the test cannot pass by the last file happening to hold one certificate
        await Assert.That(forwards.Count).IsEqualTo(3);
        await Assert.That(expected).IsEqualTo(bundledTwo.Thumbprint);

        var found = asynchronous
            ? await finder.LastOrDefaultAsync(x => true)
            : finder.LastOrDefault(x => true);

        await Assert.That(found!.Certificate.Thumbprint).IsEqualTo(expected);
        found.Certificate.Dispose();
    }


    [Test]
    public async Task FindDescending_OnASourceThatCannot_ReturnsNull()
    {
        using var a = CreateSelfSignedCertificate("A");
        var source = new StubSource("Stub", "one", a) { Descending = false };

        await Assert.That(source.FindDescending(CertificateFilter.Empty)).IsNull();
    }


    /// <summary>
    /// A source inherits "cannot go backwards" and a throwing <c>EnumerateDescending</c>, so an
    /// implementer opts in rather than having to opt out.
    /// </summary>
    [Test]
    public async Task AbstractCertificateSource_DefaultsToForwardOnly()
    {
        using var a = CreateSelfSignedCertificate("A");
        var source = new MinimalSource(a);

        await Assert.That(source.FindDescending(CertificateFilter.Empty)).IsNull();

        //Reached through the finder it is simply read forwards instead
        await Assert
            .That(new CertificateFinder().AddSource(source).Last(x => true).Certificate.Thumbprint)
            .IsEqualTo(a.Thumbprint);

        //...and it inherits ownership, so a result its filter rejects is disposed. Asserted last, since
        //it destroys the certificate this source hands out
        await Assert.That(source.Find(CertificateFilter.Empty.Add(x => false)).ToList()).IsEmpty();
        await Assert.That(() => a.Subject).ThrowsExactly<CryptographicException>();
    }


    /// <summary>
    /// Reading a real store: the only place the store source's own output is exercised, so it covers both
    /// the <see cref="CertificateFinderResult.Location"/> format and that descending is the exact reverse.
    /// Skipped rather than silently passing when the store holds nothing.
    /// </summary>
    [Test]
    public async Task CertificateStoreSource_ReadsARealStore()
    {
        var store = new CertificateStoreSource(StoreName.Root, StoreLocation.CurrentUser);
        var forwards = store.Find(CertificateFilter.Empty).ToList();
        try {
            Skip.Unless(forwards.Count > 0, "CurrentUser\\Root holds no certificates on this machine");

            await Assert.That(store.Kind).IsEqualTo("Store");
            await Assert.That(forwards.Select(x => x.Location).Distinct()).IsEquivalentTo(["CurrentUser\\Root"]);
            await Assert.That(forwards.All(x => ReferenceEquals(x.Source, store))).IsTrue();

            //A store is already materialised, so it can be read backwards
            var backwards = store.FindDescending(CertificateFilter.Empty)!.ToList();
            try {
                await Assert
                    .That(backwards.Select(x => x.Certificate.Thumbprint))
                    .IsEquivalentTo(Enumerable.Reverse(forwards.Select(x => x.Certificate.Thumbprint).ToList()),
                        CollectionOrdering.Matching);
            } finally {
                backwards.ForEach(x => x.Certificate.Dispose());
            }
        } finally {
            forwards.ForEach(x => x.Certificate.Dispose());
        }
    }


    /// <summary>
    /// Reading a forward-only source for its last match materialises every earlier match too. Those are
    /// unreachable the moment the next one supersedes them, so an owning source's copies are released.
    /// </summary>
    [Test]
    [NotInParallel]
    public async Task Last_ForwardOnlyOwningSource_DisposesTheMatchesItPassesOver()
    {
        //Deliberately not disposed by the test: the point is that Last does it
        var first = CreateSelfSignedCertificate("First");
        var second = CreateSelfSignedCertificate("Second");
        var source = new StubSource("Stub", "one", first, second) { Descending = false, Owns = true };

        var found = new CertificateFinder().AddSource(source).Last(x => true);

        await Assert.That(found.Certificate.Thumbprint).IsEqualTo(second.Thumbprint);
        await Assert.That(() => first.Subject).ThrowsExactly<CryptographicException>();
        await Assert.That(() => second.Subject).ThrowsNothing();

        second.Dispose();
    }


    [Test]
    public async Task CertificateFilter_TracksWhetherItHasPredicates()
    {
        await Assert.That(CertificateFilter.Empty.IsEmpty).IsTrue();
        await Assert.That(CertificateFilter.Empty.Predicates).IsEmpty();

        var one = CertificateFilter.Empty.Add(x => x.Location == "a");

        await Assert.That(one.IsEmpty).IsFalse();
        await Assert.That(one.Predicates.Length).IsEqualTo(1);

        //Immutable, so adding leaves the original alone
        await Assert.That(CertificateFilter.Empty.IsEmpty).IsTrue();
    }


    [Test]
    public async Task CertificateFinderPredicate_CarriesBothTheTreeAndTheCompiledForm()
    {
        Expression<Func<CertificateFinderResult, bool>> expression = x => x.Location == "a";
        var predicate = new CertificateFinderPredicate(expression);

        await Assert.That(predicate.Expression).IsSameReferenceAs(expression);

        using var cert = CreateSelfSignedCertificate("Predicate");
        var source = new StubSource("Stub", "a", cert);
        var matching = new CertificateFinderResult { Source = source, Location = "a", Certificate = cert };
        var other = matching with { Location = "b" };

        await Assert.That(predicate.Compiled(matching)).IsTrue();
        await Assert.That(predicate.Compiled(other)).IsFalse();
    }


    [Test]
    public async Task CertificateFilter_AcceptsAnAlreadyCompiledPredicate()
    {
        var predicate = new CertificateFinderPredicate(x => x.Location == "a");
        var filter = CertificateFilter.Empty.Add(predicate);

        //Added as-is, so the delegate the caller paid to compile is the one the filter runs
        await Assert.That(filter.Predicates.Single()).IsSameReferenceAs(predicate);

        using var cert = CreateSelfSignedCertificate("Compiled");
        var source = new StubSource("Stub", "a", cert);

        await Assert.That(filter.Matches(new CertificateFinderResult { Source = source, Location = "a", Certificate = cert })).IsTrue();
        await Assert.That(filter.Matches(new CertificateFinderResult { Source = source, Location = "b", Certificate = cert })).IsFalse();
    }


    [Test]
    public async Task CertificateCollectionSource_ReportsItsKindAndLeavesTheCallersCertificates()
    {
        using var cert = CreateSelfSignedCertificate("Custom");
        var source = new CertificateCollectionSource([cert]);

        await Assert.That(source.Kind).IsEqualTo("Collection");
        await Assert.That(source.FindDescending(CertificateFilter.Empty)).IsNotNull();

        //A supplied certificate has no location of its own, so its thumbprint stands in
        await Assert
            .That(source.Find(CertificateFilter.Empty).Single().Location)
            .IsEqualTo(cert.Thumbprint);
    }


    [Test]
    public async Task NullArguments_AreRejected()
    {
        using var cert = CreateSelfSignedCertificate("Null");
        var source = new StubSource("Stub", "one", cert);

        await Assert.That(() => new CertificateFinder().Where(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => new CertificateFinder().All(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => new CertificateFinder().WhereSubjectMatches(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => new CertificateFinder().WhereIssuerMatches(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => CertificateFilter.Empty.Add((Expression<Func<CertificateFinderResult, bool>>)null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => CertificateFilter.Empty.Add((CertificateFinderPredicate)null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => new CertificateFinderPredicate(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => source.Find(null!)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => source.FindDescending(null!)).ThrowsExactly<ArgumentNullException>();
    }


    /// <summary>
    /// The default comparer disregards how the characters were encoded, which matters here: the certificate
    /// carries whatever its request produced, while <see cref="X500DistinguishedName"/>'s string constructor
    /// picks PrintableString.
    /// </summary>
    [Test]
    public async Task WhereSubjectMatches_SameName_Matches()
    {
        using var cert = CreateSelfSignedCertificate("Example");

        var results = new CertificateFinder(MockFileSystem)
            .AddCertificates(cert)
            .WhereSubjectMatches(new X500DistinguishedName("CN=Example"))
            .ToList();

        await Assert.That(results).HasSingleItem();
    }


    [Test]
    public async Task WhereSubjectMatches_DifferentName_DoesNotMatch()
    {
        using var cert = CreateSelfSignedCertificate("Example");

        var results = new CertificateFinder(MockFileSystem)
            .AddCertificates(cert)
            .WhereSubjectMatches(new X500DistinguishedName("CN=Other"))
            .ToList();

        await Assert.That(results).IsEmpty();
    }


    /// <summary>The default is <see cref="X500NameComparer.Values"/>, so a difference the folding comparer
    /// would disregard still has to exclude the certificate here.</summary>
    [Test]
    public async Task WhereSubjectMatches_DefaultsToValues_NotFolded()
    {
        using var cert = CreateSelfSignedCertificate("Exam  ple");
        var searched = new X500DistinguishedName("CN=Exam ple");

        var byDefault = new CertificateFinder(MockFileSystem).AddCertificates(cert).WhereSubjectMatches(searched).ToList();
        var folded = new CertificateFinder(MockFileSystem)
            .AddCertificates(cert)
            .WhereSubjectMatches(searched, X500NameComparer.Folded)
            .ToList();

        await Assert.That(byDefault).IsEmpty();
        await Assert.That(folded).HasSingleItem();
    }


    /// <summary>A comparer that is not an <see cref="X500NameComparer"/> takes the overload that requires one.</summary>
    [Test]
    public async Task WhereSubjectMatchesAndWhereIssuerMatches_WithAnyOtherComparer_UseIt()
    {
        using var cert = CreateSelfSignedCertificate("Example");
        var anyName = EqualityComparer<X500DistinguishedName>.Create((_, _) => true, _ => 0);
        var other = new X500DistinguishedName("CN=Other");

        var bySubject = new CertificateFinder(MockFileSystem).AddCertificates(cert).WhereSubjectMatches(other, anyName).ToList();
        var byIssuer = new CertificateFinder(MockFileSystem).AddCertificates(cert).WhereIssuerMatches(other, anyName).ToList();

        await Assert.That(bySubject).HasSingleItem();
        await Assert.That(byIssuer).HasSingleItem();
    }


    [Test]
    public async Task WhereSubjectMatchesAndWhereIssuerMatches_WithNullInterfaceComparer_Throw()
    {
        var name = new X500DistinguishedName("CN=Example");
        IEqualityComparer<X500DistinguishedName> none = null!;

        await Assert.That(() => new CertificateFinder().WhereSubjectMatches(name, none)).ThrowsExactly<ArgumentNullException>();
        await Assert.That(() => new CertificateFinder().WhereIssuerMatches(name, none)).ThrowsExactly<ArgumentNullException>();
    }


    [Test]
    public async Task WhereIssuerMatches_SameName_Matches()
    {
        using var cert = CreateIssuedCertificate("Leaf", "Example");

        var results = new CertificateFinder(MockFileSystem)
            .AddCertificates(cert)
            .WhereIssuerMatches(new X500DistinguishedName("CN=Example"))
            .ToList();

        await Assert.That(results).HasSingleItem();
    }


    [Test]
    public async Task WhereIssuerMatches_DifferentName_DoesNotMatch()
    {
        using var cert = CreateIssuedCertificate("Leaf", "Example");

        var results = new CertificateFinder(MockFileSystem)
            .AddCertificates(cert)
            .WhereIssuerMatches(new X500DistinguishedName("CN=Other"))
            .ToList();

        await Assert.That(results).IsEmpty();
    }


    [Test]
    public async Task WhereSubjectMatches_WithASuppliedComparer_UsesIt()
    {
        using var cert = CreateSelfSignedCertificate("Example");

        var results = new CertificateFinder(MockFileSystem)
            .AddCertificates(cert)
            .WhereSubjectMatches(new X500DistinguishedName("CN=EXAMPLE"), X500NameComparer.Folded)
            .ToList();

        await Assert.That(results).HasSingleItem();
    }


    [Test]
    public async Task NonGenericEnumeration_YieldsTheSameResults()
    {
        using var cert = CreateSelfSignedCertificate("NonGeneric");
        IEnumerable finder = new CertificateFinder().AddCertificates(cert);

        //Taken off the interface directly: Cast<T> would notice the generic interface and short-circuit
        var enumerator = finder.GetEnumerator();
        var results = new List<CertificateFinderResult>();
        try {
            while (enumerator.MoveNext()) {
                results.Add((CertificateFinderResult)enumerator.Current!);
            }
        } finally {
            //IEnumerator carries no Dispose, but the iterator behind it does
            (enumerator as IDisposable)?.Dispose();
        }

        await Assert.That(results).HasSingleItem();
        await Assert.That(results[0].Certificate.Thumbprint).IsEqualTo(cert.Thumbprint);
    }


    /// <summary>
    /// A source that cannot go backwards is read forwards for its last match, rather than the finder
    /// giving up. One member decides it, so a source cannot claim the capability without implementing it.
    /// </summary>
    [Test]
    public async Task FindLast_FallsBackToAForwardScan()
    {
        using var first = CreateSelfSignedCertificate("First");
        using var second = CreateSelfSignedCertificate("Second");
        var source = new StubSource("Stub", "one", first, second) { Descending = false };

        await Assert.That(source.FindLast(CertificateFilter.Empty)!.Certificate.Thumbprint).IsEqualTo(second.Thumbprint);
        await Assert.That(source.Calls).IsEquivalentTo(["forward"], CollectionOrdering.Matching);

        await Assert.That(source.FindLast(CertificateFilter.Empty.Add(x => false))).IsNull();
    }


    /// <summary>
    /// The counterpart to the directory case: the same certificate in two different stores is two results,
    /// because where a certificate lives is part of what the caller asked.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_SameCertificateInTwoStores_IsReportedTwice()
    {
        using var cert = CreateSelfSignedCertificate("InBoth");
        var finder = new CertificateFinder()
            .AddSource(new StubSource("Store", "CurrentUser\\My", cert))
            .AddSource(new StubSource("Store", "LocalMachine\\My", cert));

        var results = finder.ToList();

        await Assert.That(results.Count).IsEqualTo(2);
        await Assert
            .That(results.Select(r => r.Location))
            .IsEquivalentTo(["CurrentUser\\My", "LocalMachine\\My"], CollectionOrdering.Any);
    }


    [Test]
    public async Task EnumerateCertificates_FromEmptyFinder_ReturnsEmpty()
    {
        var finder = new CertificateFinder(MockFileSystem);
        var results = finder.ToList();

        await Assert.That(results).IsEmpty();
    }


    [Test]
    public async Task AddCertificates_SearchesTheSuppliedCertificates()
    {
        using var first = CreateSelfSignedCertificate("First");
        using var second = CreateSelfSignedCertificate("Second");

        var finder = new CertificateFinder(MockFileSystem).AddCertificates(first, second);

        await Assert.That(finder.Sources).HasSingleItem();
        await Assert
            .That(finder.Select(x => x.Certificate.Thumbprint))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Matching);
    }


    /// <summary>
    /// A custom source holds the caller's own certificates, so one the filter rejects must survive: the
    /// finder never disposes something it did not create.
    /// </summary>
    [Test]
    public async Task AddCertificates_RejectedCertificate_IsNotDisposed()
    {
        using var match = CreateSelfSignedCertificate("Keep");
        using var reject = CreateSelfSignedCertificate("Reject");

        var results = new CertificateFinder(MockFileSystem)
            .AddCertificates(match, reject)
            .Where(x => x.Certificate.Subject == "CN=Keep")
            .ToList();

        await Assert.That(results).HasSingleItem();
        await Assert.That(() => reject.Subject).ThrowsNothing();
    }


    /// <summary>
    /// <c>Where</c> is an instance method taking an expression tree, so it wins over
    /// <see cref="Enumerable.Where{T}(IEnumerable{T},Func{T,bool})"/> and the predicate reaches the source
    /// rather than being applied after collation.
    /// </summary>
    [Test]
    public async Task Where_HandsThePredicateToEverySource()
    {
        using var cert = CreateSelfSignedCertificate("Spy");
        var a = new StubSource("Stub", "a", cert);
        var b = new StubSource("Stub", "b", cert);

        _ = new CertificateFinder().AddSources(a, b).Where(x => x.Location == "a").ToList();

        await Assert.That(a.ReceivedPredicateCounts).IsEquivalentTo([1], CollectionOrdering.Matching);
        await Assert.That(b.ReceivedPredicateCounts).IsEquivalentTo([1], CollectionOrdering.Matching);
    }


    [Test]
    public async Task Where_CalledTwice_CombinesBothPredicates()
    {
        using var cert = CreateSelfSignedCertificate("Chained");
        var source = new StubSource("Stub", "a", cert);

        var results = new CertificateFinder()
            .AddSource(source)
            .Where(x => x.Location == "a")
            .Where(x => x.Certificate.Subject == "CN=Nope")
            .ToList();

        await Assert.That(source.ReceivedPredicateCounts).IsEquivalentTo([2], CollectionOrdering.Matching);
        await Assert.That(results).IsEmpty();
    }


    /// <summary>
    /// Query syntax lowers to the same instance method, so it pushes the predicate down too.
    /// </summary>
    [Test]
    public async Task Where_InQuerySyntax_AlsoReachesTheSource()
    {
        using var cert = CreateSelfSignedCertificate("Query");
        var source = new StubSource("Stub", "a", cert);
        var finder = new CertificateFinder().AddSource(source);

        var results = (from x in finder where x.Location == "a" select x.Certificate.Thumbprint).ToList();

        await Assert.That(source.ReceivedPredicateCounts).IsEquivalentTo([1], CollectionOrdering.Matching);
        await Assert.That(results).IsEquivalentTo([cert.Thumbprint], CollectionOrdering.Matching);
    }


    /// <summary>
    /// The predicate-taking terminals shadow their <see cref="Enumerable"/> counterparts for the same
    /// reason <see cref="CertificateFinder.Where"/> does, so the predicate reaches the source instead of
    /// filtering after collation. A stub receiving zero predicates would mean the extension method won.
    /// </summary>
    [Test]
    public async Task PredicateOverloads_HandThePredicateToTheSource()
    {
        using var cert = CreateSelfSignedCertificate("Overloads");

        await AssertPushesDown(cert, f => f.Any(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.All(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.First(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.FirstOrDefault(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.Last(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.LastOrDefault(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.Single(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.SingleOrDefault(x => x.Location == "a"));
        await AssertPushesDown(cert, f => f.Count(x => x.Location == "a"));
    }


    [Test]
    public async Task PredicateOverloads_ReturnTheSameAnswersAsLinq()
    {
        using var match = CreateSelfSignedCertificate("Match");
        using var other = CreateSelfSignedCertificate("Other");

        var finder = new CertificateFinder(MockFileSystem).AddCertificates(match, other);
        var matches = (Expression<Func<CertificateFinderResult, bool>>)(x => x.Certificate.Subject == "CN=Match");
        Expression<Func<CertificateFinderResult, bool>> nothing = x => x.Certificate.Subject == "CN=Absent";

        await Assert.That(finder.Any(matches)).IsTrue();
        await Assert.That(finder.Any(nothing)).IsFalse();
        await Assert.That(finder.All(matches)).IsFalse();
        await Assert.That(finder.All(x => x.Certificate.Subject.StartsWith("CN="))).IsTrue();
        await Assert.That(finder.Count(matches)).IsEqualTo(1);
        await Assert.That(finder.Count(nothing)).IsEqualTo(0);
        await Assert.That(finder.First(matches).Certificate.Thumbprint).IsEqualTo(match.Thumbprint);
        await Assert.That(finder.FirstOrDefault(nothing)).IsNull();
        await Assert.That(finder.Last(matches).Certificate.Thumbprint).IsEqualTo(match.Thumbprint);
        await Assert.That(finder.LastOrDefault(nothing)).IsNull();
        await Assert.That(finder.Single(matches).Certificate.Thumbprint).IsEqualTo(match.Thumbprint);
        await Assert.That(finder.SingleOrDefault(nothing)).IsNull();

        await Assert.That(() => finder.First(nothing)).ThrowsExactly<InvalidOperationException>();
        await Assert.That(() => finder.Single(x => true)).ThrowsExactly<InvalidOperationException>();
    }


    /// <summary>
    /// <see cref="CertificateFinder.All"/> hands the sources the negation of the caller's predicate, since
    /// a counter-example is what a source can look for and stop at. Answering with the predicate as written
    /// inverts the result whenever every certificate matches.
    /// </summary>
    [Test]
    public async Task All_AsksTheSourcesForACounterExample()
    {
        using var every = CreateSelfSignedCertificate("Every");
        using var odd = CreateSelfSignedCertificate("Odd");

        var finder = new CertificateFinder().AddCertificates(every, odd);

        await Assert.That(finder.All(x => x.Certificate.Subject.StartsWith("CN="))).IsTrue();
        await Assert.That(finder.All(x => x.Certificate.Subject == "CN=Every")).IsFalse();

        //Vacuously true over no certificates, as Enumerable.All is over an empty sequence
        await Assert.That(new CertificateFinder().All(x => false)).IsTrue();
    }


    [Test]
    public async Task Where_FiltersToMatchingCertificates()
    {
        using var match = CreateSelfSignedCertificate("Match");
        using var other1 = CreateSelfSignedCertificate("Other1");
        using var other2 = CreateSelfSignedCertificate("Other2");

        var finder = new CertificateFinder(MockFileSystem).AddCertificates(other1, match, other2);

        var results = finder.Where(r => r.Certificate.Subject.Contains("CN=Match")).ToList();

        await Assert.That(results.Count).IsEqualTo(1);
        await Assert.That(results[0].Certificate.Thumbprint).IsEqualTo(match.Thumbprint);
    }


    /// <summary>
    /// A source that materialised a certificate and then rejected it must release it: nothing else can,
    /// since the caller never sees it. Captured through the predicate, which is the only place every
    /// candidate is visible from outside.
    /// </summary>
    [Test]
    [NotInParallel]
    public async Task Where_RejectedCertificatesFromAnOwningSource_AreDisposed()
    {
        using var keep = CreateSelfSignedCertificate("Keep");
        using var drop = CreateSelfSignedCertificate("Drop");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/own/keep.cer", new MockFileData(keep.RawData));
        fs.AddFile("/own/drop.cer", new MockFileData(drop.RawData));

        Captured.Clear();
        var results = new CertificateFinder(fs)
            .AddDirectory("/own")
            .Where(x => Capture(x.Certificate).Subject == "CN=Keep")
            .ToList();

        await Assert.That(results).HasSingleItem();
        await Assert.That(Captured.Count).IsEqualTo(2);

        //Identified by reference, not by thumbprint: reading a property off the disposed one is the assertion
        var rejected = Captured.Single(x => !ReferenceEquals(x, results[0].Certificate));
        await Assert.That(() => rejected.Subject).ThrowsExactly<CryptographicException>();

        //...and the one that matched is still usable
        await Assert.That(() => results[0].Certificate.Subject).ThrowsNothing();
    }


    [Test]
    public async Task EnumerateCertificates_DirectoryWithMixedFiles_ReturnsOnlyCertificates()
    {
        using var cert = CreateSelfSignedCertificate("Mixed");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/mixed/notes.txt", new MockFileData("this is not a certificate"));
        fs.AddFile("/mixed/image.png", new MockFileData([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]));
        fs.AddFile("/mixed/cert.pem", new MockFileData(cert.ExportCertificatePem()));

        var finder = new CertificateFinder(fs).AddDirectory("/mixed");

        await Assert.That(ThumbprintsOf(finder.ToList())).IsEquivalentTo([cert.Thumbprint]);
    }


    [Test]
    public async Task EnumerateCertificates_MalformedPemFile_IsSkippedWithoutThrowing()
    {
        using var cert = CreateSelfSignedCertificate("Valid");
        var fs = CreateEmptyMockFileSystem();
        const string truncatedPem = """
            -----BEGIN CERTIFICATE-----
            MIIBwTCCASKgAwIBAgISTVgI
            """;
        fs.AddFile("/malformed/truncated.pem", new MockFileData(truncatedPem));
        fs.AddFile("/malformed/garbage.pem", new MockFileData("not base64 at all"));
        fs.AddFile("/malformed/empty.pem", new MockFileData(String.Empty));
        //A malformed PEM block is simply not found, whereas a binary format has to fail while parsing
        fs.AddFile("/malformed/garbage.der", new MockFileData([0x30, 0x82, 0x01, 0x02, 0xFF, 0xFF, 0xFF]));
        fs.AddFile("/malformed/valid.pem", new MockFileData(cert.ExportCertificatePem()));

        var finder = new CertificateFinder(fs).AddDirectory("/malformed");

        //Unreadable certificate files are skipped rather than throwing, so a bad file
        //in a directory does not hide the good ones alongside it
        await Assert.That(() => ThumbprintsOf(finder.ToList())).ThrowsNothing();

        await Assert.That(ThumbprintsOf(finder.ToList())).IsEquivalentTo([cert.Thumbprint]);
    }


    [Test]
    [Arguments("cert.PEM")]
    [Arguments("cert.Pem")]
    [Arguments("cert.pem")]
    public async Task EnumerateCertificates_ExtensionCaseIsIgnored(string fileName)
    {
        using var cert = CreateSelfSignedCertificate("AnyCase");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/case/{fileName}", new MockFileData(cert.ExportCertificatePem()));

        var finder = new CertificateFinder(fs).AddDirectory("/case");

        await Assert.That(ThumbprintsOf(finder.ToList())).IsEquivalentTo([cert.Thumbprint]);
    }


    [Test]
    public async Task EnumerateCertificates_UnsupportedExtension_IsStillSkipped()
    {
        using var cert = CreateSelfSignedCertificate("Unsupported");
        var fs = CreateEmptyMockFileSystem();

        //Valid certificate content, but an extension the finder does not claim to support
        fs.AddFile("/unsupported/cert.txt", new MockFileData(cert.ExportCertificatePem()));
        fs.AddFile("/unsupported/cert.PEMX", new MockFileData(cert.ExportCertificatePem()));

        var finder = new CertificateFinder(fs).AddDirectory("/unsupported");

        await Assert.That(finder.ToList()).IsEmpty();
    }


    [Test]
    public async Task ClearSources_AfterAddCommonStores_IsEmpty()
    {
        var finder = new CertificateFinder(MockFileSystem).AddCommonStores();
        await Assert.That(finder.Sources).IsNotEmpty();

        var cleared = finder.ClearSources();

        await Assert.That(cleared.Sources).IsEmpty();
        await Assert.That(cleared.ToList()).IsEmpty();
    }


    /// <summary>
    /// Deduplication of sources rests on them comparing by value, so a store named twice is one source
    /// however it was named, and a different store or location is a different one.
    /// </summary>
    [Test]
    public async Task StoreSources_CompareByTheStoreTheyName()
    {
        var byName = new CertificateStoreSource("My", StoreLocation.CurrentUser);
        var byEnum = new CertificateStoreSource(StoreName.My, StoreLocation.CurrentUser);
        var elsewhere = new CertificateStoreSource(StoreName.My, StoreLocation.LocalMachine);
        var other = new CertificateStoreSource(StoreName.Root, StoreLocation.CurrentUser);

        await Assert.That(byName).IsEqualTo(byEnum);
        await Assert.That(byName).IsNotEqualTo(elsewhere);
        await Assert.That(byName).IsNotEqualTo(other);
    }


    /// <summary>
    /// The same, for directories: the path and the recursion setting both count, since searching a tree is
    /// not the same search as searching its top level.
    /// </summary>
    [Test]
    public async Task DirectorySources_CompareByPathAndRecursion()
    {
        var fs = CreateEmptyMockFileSystem();
        var top = new CertificateDirectorySource("/certs", false, fs);
        var same = new CertificateDirectorySource("/certs", false, fs);
        var deep = new CertificateDirectorySource("/certs", true, fs);
        var other = new CertificateDirectorySource("/elsewhere", false, fs);

        await Assert.That(top).IsEqualTo(same);
        await Assert.That(top).IsNotEqualTo(deep);
        await Assert.That(top).IsNotEqualTo(other);
    }


    /// <summary>
    /// A store and a directory are never the same source, whatever else they carry.
    /// </summary>
    [Test]
    public async Task SourcesOfDifferentKinds_AreNeverEqual()
    {
        AbstractCertificateSource store = new CertificateStoreSource("My", StoreLocation.CurrentUser);
        AbstractCertificateSource dir = new CertificateDirectorySource("/certs", false, CreateEmptyMockFileSystem());

        await Assert.That(store).IsNotEqualTo(dir);
        await Assert.That(store.Kind).IsEqualTo("Store");
        await Assert.That(dir.Kind).IsEqualTo("Directory");
    }


    /// <summary>
    /// A directory that is not there yields no results rather than throwing, so a source that is missing
    /// fails the same way whether it is a directory or a store. Throwing would be worse than empty here:
    /// it happens part-way through enumeration, after earlier sources have already yielded.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_DirectoryDoesNotExist_ReturnsEmptyAndDoesNotHideOtherSources()
    {
        using var cert = CreateSelfSignedCertificate("Present");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/present/cert.cer", new MockFileData(cert.RawData));

        var finder = new CertificateFinder(fs).AddDirectory("/present").AddDirectory("/nonexistent");

        await Assert.That(ThumbprintsOf(finder.ToList())).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// A recursive scan skips a subdirectory it cannot open rather than abandoning the whole scan. The
    /// <see cref="SearchOption"/> overload of <c>EnumerateFiles</c> does abandon it, which is why this
    /// source asks for <c>IgnoreInaccessible</c> instead.
    /// </summary>
    [Test]
    [SupportedOSPlatform("windows")]
    public async Task EnumerateCertificates_UnreadableSubdirectory_IsSkippedAndTheRestAreReturned()
    {
        using var cert = CreateSelfSignedCertificate("Readable");
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(dir.Path, "readable.pem"), cert.ExportCertificatePem());

        var locked = Path.Combine(dir.Path, "locked");
        Directory.CreateDirectory(locked);
        using var unlock = DenyDirectoryAccess(locked);

        var results = new CertificateFinder().AddDirectory(dir.Path, recurse: true).ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// Skipping a file that will not parse is the right behaviour, but a search that skipped forty of them
    /// otherwise looks like one that found nothing. The handler is what makes the difference visible.
    /// </summary>
    [Test]
    public async Task OnLoadFailure_ReportsEveryFileTheSourceSkipped()
    {
        using var cert = CreateSelfSignedCertificate("Good");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/reported/good.pem", new MockFileData(cert.ExportCertificatePem()));
        fs.AddFile("/reported/bad.der", new MockFileData([0x30, 0x82, 0x01, 0x02, 0xFF, 0xFF, 0xFF]));
        fs.AddFile("/reported/worse.p7b", new MockFileData("not a PKCS#7 blob at all"));

        var skipped = new List<(string Path, Exception Exception)>();
        var results = new CertificateFinder(fs)
            .AddSource(new CertificateDirectorySource("/reported", false, fs) {
                OnLoadFailure = (path, ex) => skipped.Add((path, ex))
            })
            .ToList();

        //The good file is still returned: reporting a failure does not stop the search
        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);

        await Assert
            .That(skipped.Select(x => fs.Path.GetFileName(x.Path)))
            .IsEquivalentTo(["bad.der", "worse.p7b"], CollectionOrdering.Any);
        await Assert.That(skipped.All(x => x.Exception is not null)).IsTrue();
    }


    /// <summary>
    /// A directory that is not there is skipped like an unreadable file is, and is reported the same way,
    /// so making it silent does not make it invisible.
    /// </summary>
    [Test]
    public async Task OnLoadFailure_ReportsADirectoryThatIsNotThere()
    {
        var fs = CreateEmptyMockFileSystem();
        var skipped = new List<(string Path, Exception Exception)>();

        var results = new CertificateFinder(fs)
            .AddSource(new CertificateDirectorySource("/nonexistent", false, fs) {
                OnLoadFailure = (path, ex) => skipped.Add((path, ex))
            })
            .ToList();

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped.Select(x => x.Path)).IsEquivalentTo(["/nonexistent"]);
        await Assert.That(skipped[0].Exception).IsTypeOf<DirectoryNotFoundException>();
    }


    /// <summary>
    /// A directory the process cannot open is treated like one that is not there, rather than throwing
    /// part-way through the search. <c>IgnoreInaccessible</c> covers the root of a scan as well as the
    /// subdirectories below it.
    /// </summary>
    [Test]
    [SupportedOSPlatform("windows")]
    public async Task EnumerateCertificates_UnreadableDirectory_ReturnsEmpty()
    {
        using var cert = CreateSelfSignedCertificate("Unreachable");
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(dir.Path, "cert.pem"), cert.ExportCertificatePem());
        using var unlock = DenyDirectoryAccess(dir.Path);

        var finder = new CertificateFinder().AddDirectory(dir.Path);

        await Assert.That(finder.ToList()).IsEmpty();
    }


    /// <summary>
    /// A store that does not exist yields no results rather than throwing, and is not created by being
    /// searched: the source opens read-only and existing-only.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_StoreDoesNotExist_ReturnsEmpty()
    {
        var name = "FluentCertificatesMissing" + Guid.NewGuid().ToString("N")[..8];

        var results = new CertificateFinder().AddStore(name, StoreLocation.CurrentUser).ToList();

        await Assert.That(results).IsEmpty();
    }


    /// <summary>
    /// Recursion is opt-in: the default enumerates the top directory alone, so a certificate one level down
    /// is found only when the caller asks for it.
    /// </summary>
    [Test]
    [Arguments(false, 1)]
    [Arguments(true, 2)]
    public async Task EnumerateCertificates_Recurse_ControlsWhetherSubdirectoriesAreSearched(bool recurse, int expected)
    {
        using var top = CreateSelfSignedCertificate("Top");
        using var nested = CreateSelfSignedCertificate("Nested");
        using var dir = new TempDirectory();
        var sub = Path.Combine(dir.Path, "sub");
        Directory.CreateDirectory(sub);
        File.WriteAllText(Path.Combine(dir.Path, "top.pem"), top.ExportCertificatePem());
        File.WriteAllText(Path.Combine(sub, "nested.pem"), nested.ExportCertificatePem());

        var thumbprints = ThumbprintsOf(new CertificateFinder().AddDirectory(dir.Path, recurse));

        await Assert.That(thumbprints.Count).IsEqualTo(expected);
        await Assert.That(thumbprints).Contains(top.Thumbprint);
    }


    /// <summary>
    /// The params overload of <see cref="CertificateFinder.AddDirectories(string[])"/> does not recurse,
    /// which is why the recursing form is a separate overload.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_AddDirectoriesParams_DoesNotRecurse()
    {
        using var top = CreateSelfSignedCertificate("Top");
        using var nested = CreateSelfSignedCertificate("Nested");
        using var dir = new TempDirectory();
        var sub = Path.Combine(dir.Path, "sub");
        Directory.CreateDirectory(sub);
        File.WriteAllText(Path.Combine(dir.Path, "top.pem"), top.ExportCertificatePem());
        File.WriteAllText(Path.Combine(sub, "nested.pem"), nested.ExportCertificatePem());

        await Assert
            .That(ThumbprintsOf(new CertificateFinder().AddDirectories(dir.Path)))
            .IsEquivalentTo([top.Thumbprint]);
    }


    /// <summary>
    /// The enumeration pattern matches every file and filters by extension afterwards, so a certificate whose
    /// name has no extension-like prefix is still seen.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_FindsFilesWhateverTheirName()
    {
        using var cert = CreateSelfSignedCertificate("Odd");
        using var dir = new TempDirectory();
        File.WriteAllText(Path.Combine(dir.Path, ".hidden.pem"), cert.ExportCertificatePem());

        var results = new CertificateFinder().AddDirectory(dir.Path).ToList();

        await Assert.That(results.Count).IsEqualTo(1);
    }


    [Test]
    [MethodDataSource(nameof(SupportedFormats))]
    public async Task EnumerateCertificates_EachSupportedExtension_IsLoaded(string fileName, string format)
    {
        using var cert = CreateSelfSignedCertificate("Formats");
        using var dir = new TempDirectory();
        File.WriteAllBytes(Path.Combine(dir.Path, fileName), CertificateFileBytes(cert, format));

        await Assert
            .That(ThumbprintsOf(new CertificateFinder().AddDirectory(dir.Path)))
            .IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// Every format has to be read through the <see cref="IFileSystem"/> the source was given. A loader
    /// taking a path goes to the real disk whatever that file system is, so on any other one it finds
    /// nothing, and the loader's catch turns the resulting <see cref="FileNotFoundException"/> into a
    /// silently skipped file rather than an error. The real-directory test above cannot see that, because
    /// there the two file systems are the same one.
    /// </summary>
    [Test]
    [MethodDataSource(nameof(SupportedFormats))]
    public async Task EnumerateCertificates_EachSupportedExtension_IsReadThroughTheGivenFileSystem(
        string fileName, string format)
    {
        using var cert = CreateSelfSignedCertificate("MockFormats");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/formats/{fileName}", new MockFileData(CertificateFileBytes(cert, format)));

        await Assert
            .That(ThumbprintsOf(new CertificateFinder(fs).AddDirectory("/formats")))
            .IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// A PKCS#7 bundle is written as PEM as well as DER: <c>openssl crl2pkcs7</c> writes PEM, and
    /// <c>certutil -encode</c> converts a DER file to it with CRLF line endings, where a producer
    /// anywhere else writes LF. Two certificates, so a reader stopping at the first is caught.
    /// <c>.p7c</c> shares the branch this reads, and <see cref="SupportedFormats"/> covers both
    /// extensions in DER.
    /// </summary>
    [Test]
    [Arguments("\n")]
    [Arguments("\r\n")]
    public async Task EnumerateCertificates_Pkcs7WrittenAsPem_IsLoaded(string newline)
    {
        using var first = CreateSelfSignedCertificate("Pem Pkcs7 One");
        using var second = CreateSelfSignedCertificate("Pem Pkcs7 Two");
        var pem = PemEncoding.WriteString("PKCS7", BuildPkcs7(first, second)).ReplaceLineEndings(newline);

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/pkcs7/bundle.p7b", new MockFileData(pem));

        var results = new CertificateFinder(fs).AddDirectory("/pkcs7").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>
    /// A DER file's bytes decode to text that can spell out anything at all, a PEM block included, and
    /// that block is no part of the encoding. Unwrapping what a DER bundle appears to hold loses it.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_DerPkcs7WhoseContentSpellsOutPem_IsLoaded()
    {
        using var cert = CreateSelfSignedCertificate("Der Not Pem");
        var content = Encoding.ASCII.GetBytes("\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/pkcs7/bundle.p7b", new MockFileData(BuildPkcs7WithContent(content, cert)));

        var results = new CertificateFinder(fs).AddDirectory("/pkcs7").ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// The extension says which payload to expect, not which one is there, so a PKCS#7 block is read
    /// under any label a producer writes it with, and under either extension. <c>certutil -encode</c> is
    /// what puts one under a <c>CERTIFICATE</c> label, and the label need not be one any RFC names; the
    /// <c>.p7b</c> and <c>PKCS7</c> pairing is <see cref="EnumerateCertificates_Pkcs7WrittenAsPem_IsLoaded"/>.
    /// </summary>
    [Test]
    [Arguments("bundle.pem", "PKCS7")]
    [Arguments("bundle.pem", "CMS")]
    [Arguments("bundle.pem", "CERTIFICATE")]
    [Arguments("bundle.pem", "PKCS7 SIGNED DATA")]
    [Arguments("bundle.p7b", "CERTIFICATE")]
    public async Task EnumerateCertificates_PemPkcs7UnderEitherExtensionAndLabel_IsLoaded(string fileName, string label)
    {
        using var first = CreateSelfSignedCertificate("Labelled Pkcs7 One");
        using var second = CreateSelfSignedCertificate("Labelled Pkcs7 Two");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/labelled/{fileName}", new MockFileData(PemEncoding.WriteString(label, BuildPkcs7(first, second))));

        var results = new CertificateFinder(fs).AddDirectory("/labelled").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>
    /// The other half of the same mismatch: certificate blocks written under an extension naming some
    /// other format. Two of them, so a reader stopping at the first is caught. Under <c>.pem</c> this is
    /// <see cref="EnumerateCertificates_PemHoldingSeveralCertificates_ReturnsEachOfThem"/>.
    /// </summary>
    [Test]
    [Arguments("bundle.p7b")]
    [Arguments("bundle.crt")]
    public async Task EnumerateCertificates_CertificateBlocksUnderAnotherExtension_AreLoaded(string fileName)
    {
        using var first = CreateSelfSignedCertificate("Labelled Cert One");
        using var second = CreateSelfSignedCertificate("Labelled Cert Two");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/labelled/{fileName}", new MockFileData(PemBundle(first, second)));

        var results = new CertificateFinder(fs).AddDirectory("/labelled").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>
    /// A DER PKCS#7 bundle under an extension naming something else. <c>.pem</c> gets used as a generic
    /// extension for certificate files, and Windows writes bundles into <c>.cer</c>; passing either over
    /// would report nothing, since yielding no certificates is also what an empty PEM file does. Two
    /// certificates, so reading only the first is caught.
    /// </summary>
    [Test]
    [Arguments("chain.pem")]
    [Arguments("chain.ca-bundle")]
    [Arguments("chain.cer")]
    public async Task EnumerateCertificates_DerPkcs7UnderAnotherExtension_IsLoaded(string fileName)
    {
        using var first = CreateSelfSignedCertificate("Der Under Pem One");
        using var second = CreateSelfSignedCertificate("Der Under Pem Two");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/misnamed/{fileName}", new MockFileData(BuildPkcs7(first, second)));

        var results = new CertificateFinder(fs).AddDirectory("/misnamed").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>The other binary payload that lands under <c>.pem</c>: a lone DER certificate.</summary>
    [Test]
    public async Task EnumerateCertificates_DerCertificateUnderAPemExtension_IsLoaded()
    {
        using var cert = CreateSelfSignedCertificate("Der Certificate Under Pem");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/misnamed/cert.pem", new MockFileData(cert.RawData));

        var results = new CertificateFinder(fs).AddDirectory("/misnamed").ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// A <c>PKCS7</c> or <c>CMS</c> label also covers content types holding no certificates, and one of
    /// those beside the certificates must not cost the whole file.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_PemHoldingAContentTypeWithNoCertificates_ReadsTheRest()
    {
        using var cert = CreateSelfSignedCertificate("Beside Enveloped");

        //A ContentInfo naming enveloped-data, whose content this source has no way to read
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence()) {
            writer.WriteObjectIdentifier(Oids.Pkcs7Enveloped);
        }

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/enveloped/bundle.pem", new MockFileData(
            PemEncoding.WriteString("CMS", writer.Encode()) + "\n" + cert.ExportCertificatePem()
        ));

        var results = new CertificateFinder(fs).AddDirectory("/enveloped").ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// A malformed block costs the file, not just itself: the batch never reaches the caller, so the
    /// certificates read before it are released rather than returned.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_PemWhoseLastBlockIsMalformed_ReportsTheFile()
    {
        using var first = CreateSelfSignedCertificate("Before The Bad One");
        using var second = CreateSelfSignedCertificate("Also Before It");
        var skipped = new List<string>();

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/malformed/bundle.pem", new MockFileData(String.Join("\n", [
            first.ExportCertificatePem(),
            second.ExportCertificatePem(),
            PemEncoding.WriteString("CERTIFICATE", "not a certificate"u8.ToArray())
        ])));

        var source = new CertificateDirectorySource("/malformed", fileSystem: fs) {
            OnLoadFailure = (path, _) => skipped.Add(fs.Path.GetFileName(path))
        };
        var results = new CertificateFinder().AddSource(source).ToList();

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped).IsEquivalentTo(["bundle.pem"]);
    }


    /// <summary>
    /// The digit <c>0</c> is byte <c>0x30</c>, the same tag a DER SEQUENCE opens with, so a bundle whose
    /// text happens to start with one must not be taken for binary. Doing so reads only its first
    /// certificate and loses the rest without reporting anything.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_PemTextStartingWithZero_IsLoaded()
    {
        using var first = CreateSelfSignedCertificate("Leading Zero One");
        using var second = CreateSelfSignedCertificate("Leading Zero Two");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/zero/bundle.pem", new MockFileData(
            "0\n" + PemBundle(first, second)
        ));

        var results = new CertificateFinder(fs).AddDirectory("/zero").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>
    /// A block holding no certificates never costs the file, whichever extension names it. A private key
    /// under <c>.p7b</c> is the case worth naming: the extension promises a bundle, so an earlier reading
    /// took the key for part of it and discarded the certificate beside it. An encrypted key is the other:
    /// its DER opens with a SEQUENCE just as a certificate's does, so only the label separates the two.
    /// </summary>
    [Test]
    [Arguments("bundle.p7b")]
    [Arguments("bundle.pem")]
    public async Task EnumerateCertificates_KeysBesideACertificateUnderEitherExtension_ReadTheCertificate(string fileName)
    {
        using var key = ECDsa.Create();
        using var cert = CreateSelfSignedCertificate("Beside A Key");
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/keyed/{fileName}", new MockFileData(String.Join("\n", [
            key.ExportPkcs8PrivateKeyPem(),
            key.ExportEncryptedPkcs8PrivateKeyPem("password", pbe),
            cert.ExportCertificatePem()
        ])));

        var results = new CertificateFinder(fs).AddDirectory("/keyed").ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// An extension naming one definite format promised certificates, so a file holding PEM blocks but
    /// none of them is reported rather than read as empty. Only <c>.pem</c> and <c>.ca-bundle</c> can
    /// legitimately hold none.
    /// </summary>
    [Test]
    [Arguments("only.crt", true)]
    [Arguments("only.p7b", true)]
    [Arguments("only.pem", false)]
    public async Task EnumerateCertificates_PemHoldingOnlyAKey_IsReportedUnlessNamedPem(string fileName, bool reported)
    {
        using var key = ECDsa.Create();
        var skipped = new List<string>();

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/keyonly/{fileName}", new MockFileData(key.ExportPkcs8PrivateKeyPem()));

        var source = new CertificateDirectorySource("/keyonly", fileSystem: fs) {
            OnLoadFailure = (path, _) => skipped.Add(fs.Path.GetFileName(path))
        };
        var results = new CertificateFinder().AddSource(source).ToList();

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped).IsEquivalentTo(reported ? [fileName] : Array.Empty<string>());
    }


    /// <summary>
    /// A byte order mark names the file's encoding, as it does for <c>File.ReadAllText</c>. Decoding
    /// every file as UTF-8 turns a PEM file written in anything else into text no parser recognises,
    /// and the finder reports that as a directory holding no certificates.
    /// </summary>
    [Test]
    [MethodDataSource(nameof(TextEncodings))]
    public async Task EnumerateCertificates_PemInAMarkedEncoding_IsLoaded(string name, Encoding encoding)
    {
        using var cert = CreateSelfSignedCertificate($"Encoded {name}");
        var text = cert.ExportCertificatePem();

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/encoded/cert.pem", new MockFileData([..encoding.GetPreamble(), ..encoding.GetBytes(text)]));

        var results = new CertificateFinder(fs).AddDirectory("/encoded").ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// Holds the two hand-kept lists together, so every extension the source recognises is one the
    /// tests above read end to end in the format it really holds.
    /// </summary>
    [Test]
    public async Task SupportedFormats_NamesEveryRecognisedExtension()
        => await Assert
            .That(SupportedFormats().Select(x => Path.GetExtension(x.FileName)).Distinct())
            .IsEquivalentTo(CertificateDirectorySource.FileFormats.Keys, CollectionOrdering.Any);


    [Test]
    [MethodDataSource(nameof(StoreNames))]
    public async Task AddStore_MapsStoreNameToStoreString(StoreName name, string expected)
    {
        //CertificateAuthority maps to "CA": the enum name and the store name deliberately differ
        var finder = new CertificateFinder(MockFileSystem).AddStore(name, StoreLocation.CurrentUser);

        await Assert
            .That(StoresOf(finder))
            .IsEquivalentTo([(expected, StoreLocation.CurrentUser)], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddStore_UnsupportedStoreName_Throws()
    {
        var ex = await Assert
            .That(() => new CertificateFinder(MockFileSystem).AddStore((StoreName)999, StoreLocation.CurrentUser))
            .ThrowsExactly<ArgumentException>();

        await Assert.That(ex!.Message).Contains("Unsupported StoreName value: 999");
        await Assert.That(ex.ParamName).IsEqualTo("name");
    }


    [Test]
    [MethodDataSource(nameof(StoreNames))]
    public async Task CertificateStoreSource_MapsStoreNameToItsSystemName(StoreName name, string expected)
    {
        //CertificateAuthority is the one whose system name differs from its enum name
        var store = new CertificateStoreSource(name, StoreLocation.CurrentUser);

        await Assert.That(store.Name).IsEqualTo(expected);
        await Assert.That(store.Location).IsEqualTo(StoreLocation.CurrentUser);
    }


    /// <summary>
    /// Runs <paramref name="use"/> against a finder holding one stub source, and asserts the stub was
    /// handed exactly one predicate.
    /// </summary>
    private static async Task AssertPushesDown(X509Certificate2 cert, Func<CertificateFinder, object?> use)
    {
        var source = new StubSource("Stub", "a", cert);

        _ = use(new CertificateFinder().AddSource(source));

        await Assert.That(source.ReceivedPredicateCounts).IsEquivalentTo([1], CollectionOrdering.Matching);
    }


    /// <summary>
    /// Captures every candidate the filter sees. Used from inside an expression tree, which cannot hold a
    /// statement body, so the capture has to be a method call.
    /// </summary>
    private static X509Certificate2 Capture(X509Certificate2 certificate)
    {
        lock (Captured) {
            Captured.Add(certificate);
        }
        return certificate;
    }


    private static readonly List<X509Certificate2> Captured = [];


    /// <summary>
    /// Overrides nothing but <c>Enumerate</c>, so it exercises what a minimal third-party source inherits.
    /// </summary>
    private sealed record MinimalSource(X509Certificate2 Certificate) : AbstractCertificateSource
    {
        public override string Kind => "Minimal";

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
            => [new CertificateBatch([Certificate], "only")];
    }


    /// <summary>
    /// A source with a fixed kind and location, for exercising collation and predicate hand-off without a
    /// real store or directory behind it.
    /// </summary>
    private sealed record StubSource(string SourceKind, string At, params X509Certificate2[] Certificates)
        : AbstractCertificateSource
    {
        public override string Kind => SourceKind;

        /// <summary>Whether this stub can enumerate backwards.</summary>
        public bool Descending { get; init; }

        /// <summary>
        /// Whether this stub overrides the asynchronous members. Left off, it implements the synchronous
        /// ones alone, which is what a third-party source with nothing to await would do.
        /// </summary>
        public bool Async { get; init; }

        /// <summary>Whether this stub treats the certificates as its own to dispose.</summary>
        public bool Owns { get; init; }

        public List<int> ReceivedPredicateCounts { get; } = [];

        /// <summary>Records which direction the source was read in, and whether it was read at all.</summary>
        public List<string> Calls { get; } = [];

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        {
            ReceivedPredicateCounts.Add(filter.Predicates.Length);
            Calls.Add("forward");
            return [new CertificateBatch(Certificates, At)];
        }

        protected override IEnumerable<CertificateBatch>? EnumerateDescending(CertificateFilter filter)
        {
            if (!Descending) {
                return null;
            }
            ReceivedPredicateCounts.Add(filter.Predicates.Length);
            Calls.Add("descending");
            //One batch, and a batch is read back to front for us: there is no order of batches to reverse
            return [new CertificateBatch(Certificates, At)];
        }

        protected override IAsyncEnumerable<CertificateBatch> EnumerateAsync(
            CertificateFilter filter,
            CancellationToken cancellationToken)
        {
            if (!Async) {
                return base.EnumerateAsync(filter, cancellationToken);
            }
            ReceivedPredicateCounts.Add(filter.Predicates.Length);
            Calls.Add("forward-async");
            return ToAsync([new CertificateBatch(Certificates, At)]);
        }

        protected override IAsyncEnumerable<CertificateBatch>? EnumerateDescendingAsync(
            CertificateFilter filter,
            CancellationToken cancellationToken)
        {
            if (!Async || !Descending) {
                return base.EnumerateDescendingAsync(filter, cancellationToken);
            }
            ReceivedPredicateCounts.Add(filter.Predicates.Length);
            Calls.Add("descending-async");
            return ToAsync([new CertificateBatch(Certificates, At)]);
        }

        //No CancellationToken by design: a source is cancellable without checking one itself, which is
        //half of what AsAsyncEnumerable_WhenCancelled_Throws pins by running against this stub both ways
#pragma warning disable CS1998 //Nothing to await: the stub's certificates are already in memory
        // ReSharper disable once AsyncMethodWithoutAwait
        private static async IAsyncEnumerable<CertificateBatch> ToAsync(IEnumerable<CertificateBatch> batches)
        {
            foreach (var batch in batches) {
                yield return batch;
            }
        }
#pragma warning restore CS1998

        //Defaults to leaving them alone: the certificates belong to the test unless Owns says otherwise
        public override void Release(CertificateFinderResult result)
        {
            if (Owns) {
                base.Release(result);
            }
        }
    }


    /// <summary>
    /// A source that records what it was asked to release rather than disposing it, standing in for one
    /// backed by a cache or a pool.
    /// </summary>
    private sealed record CountingReleaseSource(params X509Certificate2[] Certificates) : AbstractCertificateSource
    {
        public override string Kind => "Counting";

        public List<X509Certificate2> Released { get; } = [];

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
            => [new CertificateBatch(Certificates, "at")];

        public override void Release(CertificateFinderResult result)
            => Released.Add(result.Certificate);
    }


    /// <summary>
    /// A source that yields its first certificate and then gives up, standing in for a search cancelled
    /// after it has already found something.
    /// </summary>
    private sealed record ThrowingSource(params X509Certificate2[] Certificates) : AbstractCertificateSource
    {
        public override string Kind => "Throwing";

        /// <summary>Whether this stub treats the certificates as its own to dispose.</summary>
        public bool Owns { get; init; }

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
        {
            //A batch each, so the certificates it never reaches are never materialised into one
            var yielded = 0;
            foreach (var certificate in Certificates) {
                if (yielded++ == 1) {
                    throw new OperationCanceledException();
                }
                yield return new CertificateBatch([certificate], "at");
            }
        }

        public override void Release(CertificateFinderResult result)
        {
            if (Owns) {
                base.Release(result);
            }
        }
    }


    /// <summary>
    /// The encodings a text file may be written in, each with the byte order mark that names it. UTF-8
    /// is the one that carries no mark, and the one assumed when there is none.
    /// </summary>
    /// <remarks>
    /// Each case is a factory rather than a value: <see cref="Encoding"/> is a mutable reference type,
    /// so handing the same instance to every test would share it across them.
    /// </remarks>
    public static IEnumerable<Func<(string Name, Encoding Encoding)>> TextEncodings()
    {
        yield return () => ("UTF-8", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        yield return () => ("UTF-8 with BOM", new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
        yield return () => ("UTF-16 LE", new UnicodeEncoding(bigEndian: false, byteOrderMark: true));
        yield return () => ("UTF-16 BE", new UnicodeEncoding(bigEndian: true, byteOrderMark: true));
        yield return () => ("UTF-32 LE", new UTF32Encoding(bigEndian: false, byteOrderMark: true));
        yield return () => ("UTF-32 BE", new UTF32Encoding(bigEndian: true, byteOrderMark: true));
    }


    /// <summary>Every file extension the finder claims to support, with the format to write it in.</summary>
    public static IEnumerable<(string FileName, string Format)> SupportedFormats()
    {
        yield return ("cert.pem", "pem");
        yield return ("cert.ca-bundle", "pem");
        yield return ("cert.crt", "der");
        yield return ("cert.cer", "der");
        yield return ("cert.der", "der");
        yield return ("cert.pfx", "pkcs12");
        yield return ("cert.p12", "pkcs12");
        yield return ("cert.pkcs12", "pkcs12");
        yield return ("cert.p7b", "pkcs7");
        yield return ("cert.p7c", "pkcs7");
    }


    /// <summary>Every <see cref="StoreName"/>, with the system store name it maps to.</summary>
    public static IEnumerable<(StoreName Name, string Expected)> StoreNames()
    {
        yield return (StoreName.AddressBook, "AddressBook");
        yield return (StoreName.AuthRoot, "AuthRoot");
        yield return (StoreName.CertificateAuthority, "CA");
        yield return (StoreName.Disallowed, "Disallowed");
        yield return (StoreName.My, "My");
        yield return (StoreName.Root, "Root");
        yield return (StoreName.TrustedPeople, "TrustedPeople");
        yield return (StoreName.TrustedPublisher, "TrustedPublisher");
    }


    private static byte[] CertificateFileBytes(X509Certificate2 cert, string format)
        => format switch {
            "pem" => Encoding.ASCII.GetBytes(cert.ExportCertificatePem()),
            "der" => cert.RawData,
            "pkcs12" => cert.Export(X509ContentType.Pkcs12)!,
            "pkcs7" => BuildPkcs7(cert),
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, null)
        };


    /// <summary>PEM text holding one <c>CERTIFICATE</c> block per certificate, in the order given.</summary>
    private static string PemBundle(params X509Certificate2[] certificates)
        => String.Join("\n", certificates.Select(x => x.ExportCertificatePem()));


    /// <summary>A PKCS#7 bundle signed by <paramref name="signer"/>, carrying the others alongside it.</summary>
    private static byte[] BuildPkcs7(X509Certificate2 signer, params X509Certificate2[] others)
        => BuildPkcs7WithContent([0], signer, others);


    /// <summary>The same over content the caller chose, for asserting what those bytes do not affect.</summary>
    private static byte[] BuildPkcs7WithContent(byte[] content, X509Certificate2 signer, params X509Certificate2[] others)
    {
        var cms = new SignedCms(new ContentInfo(content), false);
        cms.ComputeSignature(new CmsSigner(signer));
        foreach (var cert in others) {
            cms.AddCertificate(cert);
        }
        return cms.Encode();
    }


    /// <summary>
    /// A PEM file holds any number of certificates, and a `.ca-bundle` is a bundle by definition, so
    /// reading only the first silently loses the rest.
    /// </summary>
    [Test]
    [Arguments(".pem")]
    [Arguments(".ca-bundle")]
    public async Task EnumerateCertificates_PemHoldingSeveralCertificates_ReturnsEachOfThem(string extension)
    {
        using var first = CreateSelfSignedCertificate("Bundled One");
        using var second = CreateSelfSignedCertificate("Bundled Two");

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/bundle/chain{extension}", new MockFileData(PemBundle(first, second)));

        var results = new CertificateFinder(fs).AddDirectory("/bundle").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([first.Thumbprint, second.Thumbprint], CollectionOrdering.Any);
    }


    /// <summary>
    /// A leaf-plus-issuer PKCS#12 is the common case. Loading a single certificate from it also made the
    /// answer depend on export order, since the loader picked whichever the file happened to lead with.
    /// </summary>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task EnumerateCertificates_Pkcs12HoldingAChain_ReturnsEachCertificate(bool issuerFirst)
    {
        using var issuer = CreateSelfSignedCertificate("Pkcs12 Issuer");
        using var leaf = CreateSelfSignedCertificate("Pkcs12 Leaf");
        X509Certificate2[] ordered = issuerFirst ? [issuer, leaf] : [leaf, issuer];
        var pkcs12 = new X509Certificate2Collection(ordered).Export(X509ContentType.Pkcs12)!;

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/p12/chain.pfx", new MockFileData(pkcs12));

        var results = new CertificateFinder(fs).AddDirectory("/p12").ToList();

        await Assert
            .That(ThumbprintsOf(results))
            .IsEquivalentTo([issuer.Thumbprint, leaf.Thumbprint], CollectionOrdering.Any);
    }


    [Test]
    public async Task EnumerateCertificates_SearchPattern_ReadsOnlyTheFilesThatMatch()
    {
        using var root = CreateSelfSignedCertificate("Root");
        using var server = CreateSelfSignedCertificate("Server");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/pki/ca-root.pem", new MockFileData(root.ExportCertificatePem()));
        fs.AddFile("/pki/server.pem", new MockFileData(server.ExportCertificatePem()));

        var results = new CertificateFinder(fs).AddDirectory("/pki", searchPattern: "ca-*.pem").ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([root.Thumbprint]);
    }


    /// <summary>
    /// The pattern decides what is read, not what is kept: a file it excludes is never opened or parsed,
    /// which is the whole point of filtering on the name. An unparseable file proves it, since reading one
    /// would report through <see cref="CertificateDirectorySource.OnLoadFailure"/>.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_SearchPattern_SkipsExcludedFilesWithoutParsingThem()
    {
        using var cert = CreateSelfSignedCertificate("Wanted");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/pki/ca-root.pem", new MockFileData(cert.ExportCertificatePem()));
        fs.AddFile("/pki/junk.der", new MockFileData([0x30, 0x82, 0x01, 0x02, 0xFF, 0xFF, 0xFF]));

        var skipped = new List<string>();
        var results = new CertificateFinder(fs)
            .AddSource(new CertificateDirectorySource("/pki", false, fs) {
                SearchPattern = "ca-*",
                OnLoadFailure = (path, _) => skipped.Add(path)
            })
            .ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
        await Assert.That(skipped).IsEmpty();
    }


    [Test]
    [Arguments("cert.pfx")]
    [Arguments("cert.p12")]
    public async Task EnumerateCertificates_PasswordProtectedPkcs12_IsReadWithTheDirectoryPassword(string fileName)
    {
        const string password = "correct horse battery staple";
        using var cert = CreateSelfSignedCertificate("Protected");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/protected/{fileName}", new MockFileData(cert.Export(X509ContentType.Pkcs12, password)));

        var results = new CertificateFinder(fs).AddDirectory("/protected", password: password).ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    [Test]
    [Arguments("cert.crt")]
    [Arguments("cert.cer")]
    [Arguments("cert.der")]
    [Arguments("cert.p7b")]
    [Arguments("cert.p7c")]
    [Arguments("cert.pem")]
    [Arguments("cert.ca-bundle")]
    public async Task EnumerateCertificates_Pkcs12UnderAnotherExtension_IsReadWithTheDirectoryPassword(string fileName)
    {
        const string password = "correct horse battery staple";
        using var cert = CreateSelfSignedCertificate("Mislabelled");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile($"/mislabelled/{fileName}", new MockFileData(cert.Export(X509ContentType.Pkcs12, password)));

        var results = new CertificateFinder(fs).AddDirectory("/mislabelled", password: password).ToList();

        await Assert.That(results.Single().Certificate.HasPrivateKey).IsTrue();
        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary><c>certutil -encode</c> labels a PFX <c>CERTIFICATE</c>, as it does whatever it converts.</summary>
    [Test]
    [Arguments("CERTIFICATE")]
    [Arguments("PKCS12")]
    public async Task EnumerateCertificates_Pkcs12WrittenAsPem_IsLoaded(string label)
    {
        const string password = "correct horse battery staple";
        using var cert = CreateSelfSignedCertificate("Pem Pkcs12");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/pempfx/cert.pem", new MockFileData(
            PemEncoding.WriteString(label, cert.Export(X509ContentType.Pkcs12, password))
        ));

        var results = new CertificateFinder(fs).AddDirectory("/pempfx", password: password).ToList();

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
    }


    [Test]
    [Arguments(null)]
    [Arguments("wrong password")]
    public async Task EnumerateCertificates_Pkcs12UnderAnotherExtension_WithTheWrongPassword_IsSkippedAndReported(string? password)
    {
        using var cert = CreateSelfSignedCertificate("Mislabelled");
        var pfx = cert.Export(X509ContentType.Pkcs12, "the real one");

        var (results, skipped) = ReadReportingFailures(password, ("cert.crt", pfx), ("cert.pem", pfx));

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped).IsEquivalentTo(["cert.crt", "cert.pem"], CollectionOrdering.Any);
    }


    [Test]
    public async Task EnumerateCertificates_Pkcs12HoldingOnlyAKeyUnderAnotherExtension_IsReported()
    {
        using var key = ECDsa.Create();
        var safe = new Pkcs12SafeContents();
        safe.AddKeyUnencrypted(key);
        var builder = new Pkcs12Builder();
        builder.AddSafeContentsUnencrypted(safe);
        builder.SealWithMac("password", HashAlgorithmName.SHA256, 1000);
        var pfx = builder.Encode();

        var (results, skipped) = ReadReportingFailures("password", ("key.crt", pfx), ("key.pem", pfx));

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped).IsEquivalentTo(["key.crt", "key.pem"], CollectionOrdering.Any);
    }


    /// <summary>
    /// OpenSSL's old key encryption writes headers into the block, so it is no longer base64. Such a key is
    /// passed over like any other.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_LegacyEncryptedKey_IsPassedOver()
    {
        const string key = """
            -----BEGIN RSA PRIVATE KEY-----
            Proc-Type: 4,ENCRYPTED
            DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF

            AAAA
            -----END RSA PRIVATE KEY-----

            """;
        using var cert = CreateSelfSignedCertificate("Beside A Legacy Key");

        var (results, skipped) = ReadReportingFailures(
            null,
            ("both.crt", Encoding.UTF8.GetBytes(key + cert.ExportCertificatePem())),
            ("only.crt", Encoding.UTF8.GetBytes(key)),
            ("only.pem", Encoding.UTF8.GetBytes(key))
        );

        await Assert.That(ThumbprintsOf(results)).IsEquivalentTo([cert.Thumbprint]);
        await Assert.That(skipped).IsEquivalentTo(["only.crt"]);
    }


    /// <summary>A damaged certificate costs the whole file, so that a bundle missing one is never taken for complete.</summary>
    [Test]
    public async Task EnumerateCertificates_CertificateBlockThatIsNotBase64_ReportsTheFile()
    {
        const string damaged = "-----BEGIN CERTIFICATE-----\nM!I\n-----END CERTIFICATE-----\n";
        using var cert = CreateSelfSignedCertificate("Beside A Damaged Block");

        var (results, skipped) = ReadReportingFailures(
            null,
            ("both.crt", Encoding.UTF8.GetBytes(damaged + cert.ExportCertificatePem())),
            ("only.crt", Encoding.UTF8.GetBytes(damaged)),
            ("only.pem", Encoding.UTF8.GetBytes(damaged))
        );

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped).IsEquivalentTo(["both.crt", "only.crt", "only.pem"], CollectionOrdering.Any);
    }


    /// <summary>In a long bundle, the file name alone does not lead anyone to the certificate at fault.</summary>
    [Test]
    public async Task OnLoadFailure_ForADamagedBlock_SaysWhichLineItIsOn()
    {
        using var cert = CreateSelfSignedCertificate("Before The Damage");
        var good = cert.ExportCertificatePem() + "\n";
        var line = good.Split('\n').Length;
        //The version, whose tag still makes this look like a certificate
        var misread = cert.RawData;
        misread[misread.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xA0, 0x03, 0x02, 0x01]) + 2] = 0x04;

        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/lines/cut-short.pem", new MockFileData(good + "-----BEGIN CERTIFICATE-----\nMIIB"));
        fs.AddFile("/lines/misread.pem", new MockFileData(good + PemEncoding.WriteString("CERTIFICATE", misread)));
        var messages = new Dictionary<string, string>();
        var source = new CertificateDirectorySource("/lines", fileSystem: fs) {
            OnLoadFailure = (path, ex) => messages.Add(fs.Path.GetFileName(path), ex.Message)
        };

        await Assert.That(new CertificateFinder().AddSource(source).ToList()).IsEmpty();
        await Assert.That(messages["cut-short.pem"]).IsEqualTo($"The CERTIFICATE block on line {line} is damaged or not in a format that can be read.");
        await Assert.That(messages["misread.pem"]).StartsWith($"Could not read the CERTIFICATE block on line {line}: ");
    }


    private static (List<CertificateFinderResult> Results, List<string> Skipped) ReadReportingFailures(
        string? password, params (string Name, byte[] Data)[] files)
    {
        var fs = CreateEmptyMockFileSystem();
        foreach (var (name, data) in files) {
            fs.AddFile($"/reporting/{name}", new MockFileData(data));
        }

        var skipped = new List<string>();
        var results = new CertificateFinder()
            .AddSource(new CertificateDirectorySource("/reporting", fileSystem: fs) {
                Password = password,
                OnLoadFailure = (path, _) => skipped.Add(fs.Path.GetFileName(path))
            })
            .ToList();
        return (results, skipped);
    }


    /// <summary>
    /// A wrong or absent password must not look the same as a directory holding no certificates, which is
    /// what the handler is for.
    /// </summary>
    [Test]
    [Arguments(null)]
    [Arguments("wrong password")]
    public async Task EnumerateCertificates_PasswordProtectedPkcs12_WithTheWrongPassword_IsSkippedAndReported(string? password)
    {
        using var cert = CreateSelfSignedCertificate("Protected");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/protected/cert.pfx", new MockFileData(cert.Export(X509ContentType.Pkcs12, "the real one")));

        var skipped = new List<string>();
        var results = new CertificateFinder(fs)
            .AddSource(new CertificateDirectorySource("/protected", false, fs) {
                Password = password,
                OnLoadFailure = (path, _) => skipped.Add(path)
            })
            .ToList();

        await Assert.That(results).IsEmpty();
        await Assert.That(skipped.Select(x => fs.Path.GetFileName(x)!)).IsEquivalentTo(["cert.pfx"]);
    }


    /// <summary>
    /// The platform refuses this pair of flags on every OS, so a report of that refusal shows the source's
    /// flags reach the loader, which loading a key anywhere but Windows would not.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_Pkcs12_IsLoadedWithTheSourcesKeyStorageFlags()
    {
        using var cert = CreateSelfSignedCertificate("Flagged");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/flagged/cert.pfx", new MockFileData(cert.Export(X509ContentType.Pkcs12)));

        var failures = new List<Exception>();
        var results = new CertificateFinder(fs)
            .AddSource(new CertificateDirectorySource("/flagged", false, fs) {
                KeyStorageFlags = X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.PersistKeySet,
                OnLoadFailure = (_, ex) => failures.Add(ex)
            })
            .ToList();

        await Assert.That(results).IsEmpty();
        await Assert.That(failures.Single()).IsTypeOf<ArgumentException>();
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task AddDirectory_WithKeyStorageFlags_LoadsPkcs12WithThem(bool several)
    {
        using var cert = CreateSelfSignedCertificate("Flagged");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/flagged/cert.pfx", new MockFileData(cert.Export(X509ContentType.Pkcs12)));

        //Refused on every OS, so the file is skipped only if the flags arrive
        const X509KeyStorageFlags refused = X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.PersistKeySet;
        var finder = several
            ? new CertificateFinder(fs).AddDirectories(["/flagged"], keyStorageFlags: refused)
            : new CertificateFinder(fs).AddDirectory("/flagged", keyStorageFlags: refused);

        await Assert.That(finder.ToList()).IsEmpty();
    }


    /// <summary>
    /// A <see cref="CertificateFinderResult"/> carries the source it came from, so printing a result would
    /// otherwise print the directory's password with it.
    /// </summary>
    [Test]
    public async Task ToString_OfADirectorySource_RedactsThePassword()
    {
        var fs = CreateEmptyMockFileSystem();
        var source = new CertificateDirectorySource("/protected", false, fs) { Password = "hunter2" };

        var printed = source.ToString();

        await Assert.That(printed).DoesNotContain("hunter2");
        await Assert.That(printed).Contains("Password = ***");
        await Assert.That(printed).Contains("Path = /protected");
        await Assert.That(printed).Contains("SearchPattern = *");
        await Assert.That(printed).Contains("KeyStorageFlags = DefaultKeySet");

        //A source with no password says so rather than hiding that too
        await Assert.That((source with { Password = null }).ToString()).Contains("Password = null");
    }


    /// <summary>
    /// A terminal answering with a bool or a count never hands the caller the certificates it matched, so
    /// nothing else can release them. <see cref="CertificateFinder.First"/> and friends are excluded: the
    /// match they stop on becomes the caller's.
    /// </summary>
    [Test]
    public async Task PredicateOverloads_ReleaseTheMatchesTheyDoNotReturn()
    {
        await AssertReleasesMatches(f => f.Any(x => true));
        await AssertReleasesMatches(f => f.All(x => false));
        await AssertReleasesMatches(f => f.Count(x => true));
        await AssertReleasesMatches(f => {
            try {
                return f.Single(x => true);
            } catch (InvalidOperationException) {
                return null;
            }
        });
    }


    /// <summary>
    /// A source materialises a whole batch before the first certificate in it reaches the caller, so a
    /// caller that stops part way through leaves the rest of it loaded and unreachable. Those are released
    /// where they are, without touching the batches the source has not produced yet.
    /// </summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ACallerStoppingPartWayThroughABatch_ReleasesTheRestOfIt(bool asynchronous)
    {
        var certificates = new[] { "One", "Two", "Three" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new CountingReleaseSource(certificates);
        var finder = new CertificateFinder().AddSource(source);

        var taken = asynchronous
            ? await finder.FirstAsync(x => true)
            : finder.First(x => true);

        await Assert.That(taken.Certificate.Thumbprint).IsEqualTo(certificates[0].Thumbprint);

        //The one taken is the caller's now, and the two behind it are neither returned nor abandoned
        await Assert.That(source.Released.Select(x => x.Thumbprint))
            .IsEquivalentTo([certificates[1].Thumbprint, certificates[2].Thumbprint]);

        foreach (var certificate in certificates) {
            certificate.Dispose();
        }
    }


    /// <summary>
    /// The other half of <see cref="ACallerStoppingPartWayThroughABatch_ReleasesTheRestOfIt"/>: a caller
    /// that reads a batch to the end is handed every certificate in it, so none of them may be released.
    /// </summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task ACallerReadingAWholeBatch_HasNothingReleasedBehindIt(bool asynchronous)
    {
        var certificates = new[] { "One", "Two", "Three" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new CountingReleaseSource(certificates);
        var finder = new CertificateFinder().AddSource(source);

        var found = new List<CertificateFinderResult>();
        if (asynchronous) {
            await foreach (var result in finder.AsAsyncEnumerable()) {
                found.Add(result);
            }
        } else {
            found.AddRange(finder);
        }

        await Assert.That(found.Count).IsEqualTo(3);
        await Assert.That(source.Released).IsEmpty();

        foreach (var certificate in certificates) {
            certificate.Dispose();
        }
    }


    /// <summary>
    /// A predicate that throws leaves the certificate it threw on materialised and unreturned, along with
    /// the rest of its batch. The source built them, so it releases them.
    /// </summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task WhenAPredicateThrowsPartWayThroughABatch_TheRestOfItIsReleased(bool asynchronous)
    {
        var certificates = new[] { "One", "Two", "Three" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new CountingReleaseSource(certificates);
        var finder = new CertificateFinder().AddSource(source).Where(x => ThrowsOnTwo(x));

        await Assert
            .That(async () => {
                if (asynchronous) {
                    await foreach (var _ in finder.AsAsyncEnumerable()) { }
                } else {
                    finder.ToList();
                }
            })
            .ThrowsExactly<InvalidOperationException>();

        //The first was handed over before the predicate threw, so it is the caller's to lose
        await Assert.That(source.Released.Select(x => x.Thumbprint))
            .IsEquivalentTo([certificates[1].Thumbprint, certificates[2].Thumbprint]);

        foreach (var certificate in certificates) {
            certificate.Dispose();
        }
    }


    /// <summary>Matches anything but the certificate named "Two", which it throws on.</summary>
    private static bool ThrowsOnTwo(CertificateFinderResult result)
        => result.Certificate.Subject == "CN=Two"
            ? throw new InvalidOperationException("The predicate threw")
            : true;


    /// <summary>
    /// The two ways of searching answer the same question, so they return the same results in the same
    /// order. Mixed sources, since collation across them is where an order could diverge.
    /// </summary>
    [Test]
    public async Task AsAsyncEnumerable_ReturnsWhatEnumeratingReturns_InTheSameOrder()
    {
        using var onDisk = CreateSelfSignedCertificate("OnDisk");
        using var alsoOnDisk = CreateSelfSignedCertificate("AlsoOnDisk");
        using var inMemory = CreateSelfSignedCertificate("InMemory");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/both/a.cer", new MockFileData(onDisk.RawData));
        fs.AddFile("/both/b.cer", new MockFileData(alsoOnDisk.RawData));

        var finder = new CertificateFinder(fs).AddDirectory("/both").AddCertificates(inMemory);

        //Releasing per source is what lets the asynchronous pass read the same certificates again: the
        //directory's are its own to close, where AddCertificates passes through the ones this test holds
        var synchronous = ThumbprintsOf(finder);

        var asynchronous = new List<string>();
        await foreach (var result in finder.AsAsyncEnumerable()) {
            asynchronous.Add(result.Certificate.Thumbprint);
            result.Source.Release(result);
        }

        await Assert.That(asynchronous).IsEquivalentTo(synchronous, CollectionOrdering.Matching);
        await Assert.That(asynchronous.Count).IsEqualTo(3);
    }


    /// <summary>
    /// A source that has asynchronous work of its own is reached through its asynchronous member, not
    /// through the synchronous one wrapped in a task.
    /// </summary>
    [Test]
    public async Task AsAsyncEnumerable_WithASourceThatOverridesTheAsyncMember_CallsIt()
    {
        using var cert = CreateSelfSignedCertificate("Async");
        var source = new StubSource("Stub", "at", cert) { Async = true };

        await foreach (var _ in new CertificateFinder().AddSource(source).AsAsyncEnumerable()) { }

        await Assert.That(source.Calls).IsEquivalentTo(["forward-async"]);
    }


    /// <summary>
    /// A source implementing only the synchronous members is still enumerable asynchronously: the base
    /// wraps it. That is what keeps the extension point from breaking every source that already exists.
    /// </summary>
    [Test]
    public async Task AsAsyncEnumerable_WithASynchronousOnlySource_WrapsIt()
    {
        using var cert = CreateSelfSignedCertificate("SyncOnly");
        var source = new StubSource("Stub", "at", cert);

        var found = new List<string>();
        await foreach (var result in new CertificateFinder().AddSource(source).AsAsyncEnumerable()) {
            found.Add(result.Certificate.Thumbprint);
        }

        await Assert.That(found).IsEquivalentTo([cert.Thumbprint]);
        await Assert.That(source.Calls).IsEquivalentTo(["forward"]);
    }


    /// <summary>
    /// Cancellation reaches a source that never awaits anything: a store read is one blocking call and
    /// would otherwise run to completion regardless of the token. Run against a source that overrides the
    /// asynchronous members and one that does not, since neither checks the token itself and the single
    /// check as the results are handed out has to cover both.
    /// </summary>
    [Test]
    [Arguments(true)]
    [Arguments(false)]
    public async Task AsAsyncEnumerable_WhenCancelled_Throws(bool sourceIsAsync)
    {
        using var cert = CreateSelfSignedCertificate("Cancelled");
        var source = new StubSource("Stub", "at", cert) { Async = sourceIsAsync };
        var finder = new CertificateFinder().AddSource(source);

        using var cancellation = new CancellationTokenSource();
        await cancellation.CancelAsync();

        await Assert
            .That(async () => {
                await foreach (var _ in finder.AsAsyncEnumerable(cancellation.Token)) { }
            })
            .Throws<OperationCanceledException>();
    }


    /// <summary>
    /// A directory search is cancellable between files, so a scan over a large tree can be abandoned.
    /// </summary>
    [Test]
    public async Task AsAsyncEnumerable_OverADirectory_StopsWhenCancelled()
    {
        var fs = CreateEmptyMockFileSystem();
        foreach (var name in new[] { "a", "b", "c" }) {
            using var cert = CreateSelfSignedCertificate(name);
            fs.AddFile($"/many/{name}.cer", new MockFileData(cert.RawData));
        }

        var finder = new CertificateFinder(fs).AddDirectory("/many");
        using var cancellation = new CancellationTokenSource();
        var seen = 0;

        await Assert
            .That(async () => {
                await foreach (var result in finder.AsAsyncEnumerable(cancellation.Token)) {
                    result.Certificate.Dispose();
                    seen++;
                    await cancellation.CancelAsync();
                }
            })
            .Throws<OperationCanceledException>();

        //Stopped at the first file rather than reading the other two
        await Assert.That(seen).IsEqualTo(1);
    }


    /// <summary>
    /// Every asynchronous terminal answers what its synchronous counterpart answers. Run over one finder
    /// so a difference can only come from the terminal itself.
    /// </summary>
    [Test]
    public async Task AsyncTerminals_AgreeWithTheirSynchronousCounterparts()
    {
        using var one = CreateSelfSignedCertificate("One");
        using var two = CreateSelfSignedCertificate("Two");
        var finder = new CertificateFinder().AddCertificates(one, two);

        await Assert.That(await finder.AnyAsync(x => x.Certificate.Subject == "CN=One"))
            .IsEqualTo(finder.Any(x => x.Certificate.Subject == "CN=One"));
        await Assert.That(await finder.AnyAsync(x => x.Certificate.Subject == "CN=Nothing"))
            .IsEqualTo(finder.Any(x => x.Certificate.Subject == "CN=Nothing"));
        await Assert.That(await finder.AllAsync(x => x.Certificate.HasPrivateKey))
            .IsEqualTo(finder.All(x => x.Certificate.HasPrivateKey));
        await Assert.That(await finder.AllAsync(x => x.Certificate.Subject == "CN=One"))
            .IsEqualTo(finder.All(x => x.Certificate.Subject == "CN=One"));
        await Assert.That(await finder.CountAsync(x => true)).IsEqualTo(finder.Count(x => true));

        await Assert.That((await finder.FirstAsync(x => true)).Certificate.Thumbprint)
            .IsEqualTo(finder.First(x => true).Certificate.Thumbprint);
        await Assert.That((await finder.LastAsync(x => true)).Certificate.Thumbprint)
            .IsEqualTo(finder.Last(x => true).Certificate.Thumbprint);
        await Assert.That((await finder.SingleAsync(x => x.Certificate.Subject == "CN=Two")).Certificate.Thumbprint)
            .IsEqualTo(finder.Single(x => x.Certificate.Subject == "CN=Two").Certificate.Thumbprint);

        await Assert.That(await finder.FirstOrDefaultAsync(x => false)).IsNull();
        await Assert.That(await finder.LastOrDefaultAsync(x => false)).IsNull();
        await Assert.That(await finder.SingleOrDefaultAsync(x => false)).IsNull();
    }


    [Test]
    public async Task FirstAsync_LastAsync_AndSingleAsync_ThrowWhenNothingMatches()
    {
        using var cert = CreateSelfSignedCertificate("Only");
        var finder = new CertificateFinder().AddCertificates(cert);

        await Assert.That(async () => await finder.FirstAsync(x => false)).ThrowsExactly<InvalidOperationException>();
        await Assert.That(async () => await finder.LastAsync(x => false)).ThrowsExactly<InvalidOperationException>();
        await Assert.That(async () => await finder.SingleAsync(x => false)).ThrowsExactly<InvalidOperationException>();
    }


    /// <summary>
    /// A second match ends the search, and both it and the first are released, since throwing returns
    /// neither to the caller.
    /// </summary>
    [Test]
    public async Task SingleOrDefaultAsync_WithTwoMatches_ThrowsAndReleasesBoth()
    {
        var certificates = new[] { "First", "Second" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new StubSource("Stub", "at", certificates) { Owns = true };
        var finder = new CertificateFinder().AddSource(source);

        await Assert
            .That(async () => await finder.SingleOrDefaultAsync(x => true))
            .ThrowsExactly<InvalidOperationException>();

        foreach (var certificate in certificates) {
            await Assert.That(() => certificate.Subject).ThrowsExactly<CryptographicException>();
        }
    }


    /// <summary>
    /// The asynchronous <see cref="CertificateFinder.All"/> hands the sources the negation, so it stops at
    /// the first counter-example rather than reading everything.
    /// </summary>
    [Test]
    public async Task AllAsync_AsksTheSourcesForACounterExample()
    {
        using var match = CreateSelfSignedCertificate("Match");
        using var other = CreateSelfSignedCertificate("Other");
        var finder = new CertificateFinder().AddCertificates(match, other);

        await Assert.That(await finder.AllAsync(x => x.Certificate.Subject == "CN=Match")).IsFalse();
        await Assert.That(await finder.AllAsync(x => x.Certificate.Subject.StartsWith("CN="))).IsTrue();

        //Vacuously true over nothing, matching Enumerable.All
        await Assert.That(await new CertificateFinder().AllAsync(x => false)).IsTrue();
    }


    /// <summary>
    /// A source that can go backwards is asked to, so the last match is found without reading past it.
    /// </summary>
    [Test]
    public async Task LastOrDefaultAsync_UsesBackwardsEnumerationWhereTheSourceHasIt()
    {
        using var a = CreateSelfSignedCertificate("A");
        using var b = CreateSelfSignedCertificate("B");
        var descending = new StubSource("Stub", "at", a, b) { Descending = true, Async = true };

        var found = await new CertificateFinder().AddSource(descending).LastOrDefaultAsync(x => true);

        await Assert.That(found!.Certificate.Thumbprint).IsEqualTo(b.Thumbprint);
        await Assert.That(descending.Calls).IsEquivalentTo(["descending-async"]);
    }


    /// <summary>
    /// The asynchronous counterpart of
    /// <see cref="PredicateOverloads_ReleaseTheMatchesTheyDoNotReturn"/>. A terminal answering with a bool
    /// or a count never hands the caller the certificates it matched, so nothing else can release them.
    /// </summary>
    [Test]
    public async Task AsyncPredicateOverloads_ReleaseTheMatchesTheyDoNotReturn()
    {
        await AssertReleasesMatchesAsync(async f => await f.AnyAsync(x => true));
        await AssertReleasesMatchesAsync(async f => await f.AllAsync(x => false));
        await AssertReleasesMatchesAsync(async f => await f.CountAsync(x => true));
    }


    /// <summary>
    /// A terminal that holds one match while it looks for the next one has to release it if the search
    /// then fails, since it never reaches the caller. Cancelling is the ordinary way that happens, which
    /// is why the asynchronous forms make this worth pinning.
    /// </summary>
    [Test]
    [MethodDataSource(nameof(HoldingTerminals))]
    public async Task ATerminalHoldingAMatch_ReleasesIt_WhenTheSearchThenFails(
        string name,
        Func<CertificateFinder, Task> use)
    {
        _ = name;
        var certificates = new[] { "First", "Second" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new ThrowingSource(certificates) { Owns = true };

        await Assert.That(async () => await use(new CertificateFinder().AddSource(source)))
            .Throws<OperationCanceledException>();

        //The one it was holding when the source gave up is disposed rather than abandoned
        await Assert.That(() => certificates[0].Subject).ThrowsExactly<CryptographicException>();
        certificates[1].Dispose();
    }


    /// <summary>
    /// A result is released once, never twice. A source releasing into a cache or a pool rather than
    /// disposing cannot tell the difference between two calls and one.
    /// </summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task SingleOrDefault_WithTwoMatches_ReleasesEachResultExactlyOnce(bool asynchronous)
    {
        var certificates = new[] { "First", "Second" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new CountingReleaseSource(certificates);
        var finder = new CertificateFinder().AddSource(source);

        await Assert
            .That(async () => {
                if (asynchronous) {
                    await finder.SingleOrDefaultAsync(x => true);
                } else {
                    finder.SingleOrDefault(x => true);
                }
            })
            .ThrowsExactly<InvalidOperationException>();

        await Assert.That(source.Released.Count).IsEqualTo(2);
        await Assert.That(source.Released.Distinct().Count()).IsEqualTo(2);

        foreach (var certificate in certificates) {
            certificate.Dispose();
        }
    }


    public static IEnumerable<(string Name, Func<CertificateFinder, Task>)> HoldingTerminals()
    {
        yield return ("SingleOrDefault", f => Task.Run(() => { _ = f.SingleOrDefault(x => true); }));
        yield return ("SingleOrDefaultAsync", async f => await f.SingleOrDefaultAsync(x => true));
        yield return ("LastOrDefault", f => Task.Run(() => { _ = f.LastOrDefault(x => true); }));
        yield return ("LastOrDefaultAsync", async f => await f.LastOrDefaultAsync(x => true));
    }


    /// <summary>
    /// A directory can go backwards asynchronously as well, so looking for the last match reads from the
    /// end of the listing rather than parsing the whole directory.
    /// </summary>
    [Test]
    public async Task LastOrDefaultAsync_OverADirectory_AgreesWithTheSynchronousLast()
    {
        using var first = CreateSelfSignedCertificate("First");
        using var second = CreateSelfSignedCertificate("Second");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/rev/a.cer", new MockFileData(first.RawData));
        fs.AddFile("/rev/b.cer", new MockFileData(second.RawData));

        var finder = new CertificateFinder(fs).AddDirectory("/rev");

        using var asynchronous = (await finder.LastOrDefaultAsync(x => true))!.Certificate;
        using var synchronous = finder.Last(x => true).Certificate;
        await Assert.That(asynchronous.Thumbprint).IsEqualTo(synchronous.Thumbprint);
    }


    /// <summary>
    /// A source that cannot go backwards is read forwards, and every match the next one supersedes is
    /// released, since only the final one is ever returned.
    /// </summary>
    [Test]
    public async Task LastOrDefaultAsync_WithASourceThatCannotGoBackwards_ReleasesTheMatchesItPassesOver()
    {
        var certificates = new[] { "One", "Two", "Three" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new StubSource("Stub", "at", certificates) { Descending = false, Owns = true };

        var found = await new CertificateFinder().AddSource(source).LastOrDefaultAsync(x => true);

        await Assert.That(found!.Certificate.Thumbprint).IsEqualTo(certificates[2].Thumbprint);
        await Assert.That(source.Calls).IsEquivalentTo(["forward"]);

        //The two it passed over are disposed; the one it returned is still usable
        await Assert.That(() => certificates[0].Subject).ThrowsExactly<CryptographicException>();
        await Assert.That(() => certificates[1].Subject).ThrowsExactly<CryptographicException>();
        await Assert.That(() => certificates[2].Subject).ThrowsNothing();
        certificates[2].Dispose();
    }


    /// <summary>
    /// A file that will not parse is skipped and reported on the asynchronous path too, rather than ending
    /// the search.
    /// </summary>
    [Test]
    public async Task AsAsyncEnumerable_SkipsAndReportsAFileThatWillNotParse()
    {
        using var cert = CreateSelfSignedCertificate("Good");
        var fs = CreateEmptyMockFileSystem();
        fs.AddFile("/mixed/good.cer", new MockFileData(cert.RawData));
        fs.AddFile("/mixed/bad.der", new MockFileData([0x30, 0x82, 0x01, 0x02, 0xFF, 0xFF, 0xFF]));

        var skipped = new List<string>();
        var finder = new CertificateFinder(fs)
            .AddSource(new CertificateDirectorySource("/mixed", false, fs) {
                OnLoadFailure = (path, _) => skipped.Add(path)
            });

        var found = new List<string>();
        await foreach (var result in finder.AsAsyncEnumerable()) {
            found.Add(result.Certificate.Thumbprint);
            result.Certificate.Dispose();
        }

        await Assert.That(found).IsEquivalentTo([cert.Thumbprint]);
        await Assert.That(skipped.Select(x => fs.Path.GetFileName(x)!)).IsEquivalentTo(["bad.der"]);
    }


    /// <summary>
    /// The point of the asynchronous path is that the file reads are asynchronous. Enumerating the finder
    /// normally must not reach for the asynchronous API, and enumerating it asynchronously must.
    /// </summary>
    [Test]
    public async Task AsAsyncEnumerable_OverADirectory_ReadsFilesAsynchronously()
    {
        using var cert = CreateSelfSignedCertificate("Counted");
        var fs = new CountingFileSystem();
        fs.AddFile("/counted/a.cer", new MockFileData(cert.RawData));
        fs.AddFile("/counted/b.cer", new MockFileData(cert.RawData));

        var finder = new CertificateFinder(fs).AddDirectory("/counted");

        foreach (var result in finder) {
            result.Certificate.Dispose();
        }
        await Assert.That(fs.AsyncReads).IsEqualTo(0);

        await foreach (var result in finder.AsAsyncEnumerable()) {
            result.Certificate.Dispose();
        }
        await Assert.That(fs.AsyncReads).IsEqualTo(2);
    }


    /// <summary>
    /// Reading the bytes and decoding them here rather than calling <c>ReadAllText</c> is what lets one
    /// parser serve both paths, so a byte order mark still has to be handled.
    /// </summary>
    [Test]
    public async Task EnumerateCertificates_PemWithAByteOrderMark_IsRead()
    {
        using var cert = CreateSelfSignedCertificate("Bom");
        var fs = CreateEmptyMockFileSystem();
        var withBom = new byte[] { 0xEF, 0xBB, 0xBF }
            .Concat(Encoding.UTF8.GetBytes(cert.ExportCertificatePem()))
            .ToArray();
        fs.AddFile("/bom/cert.pem", new MockFileData(withBom));

        var finder = new CertificateFinder(fs).AddDirectory("/bom");

        await Assert.That(ThumbprintsOf(finder)).IsEquivalentTo([cert.Thumbprint]);

        var asynchronous = new List<string>();
        await foreach (var result in finder.AsAsyncEnumerable()) {
            asynchronous.Add(result.Certificate.Thumbprint);
            result.Certificate.Dispose();
        }
        await Assert.That(asynchronous).IsEquivalentTo([cert.Thumbprint]);
    }


    /// <summary>
    /// Runs <paramref name="use"/> against a source that owns three certificates, and asserts every one
    /// of them was disposed rather than abandoned: the terminal releases the match it does not return,
    /// and the source releases the rest of the batch the terminal stopped reading.
    /// </summary>
    private static async Task AssertReleasesMatchesAsync(Func<CertificateFinder, Task> use)
    {
        var certificates = new[] { "One", "Two", "Three" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new StubSource("Stub", "a", certificates) { Owns = true };

        await use(new CertificateFinder().AddSource(source));

        foreach (var certificate in certificates) {
            await Assert.That(() => certificate.Subject).ThrowsExactly<CryptographicException>();
        }
    }


    /// <summary>
    /// Runs <paramref name="use"/> against a source that owns three certificates, and asserts every one
    /// of them was disposed rather than abandoned. See <see cref="AssertReleasesMatchesAsync"/>.
    /// </summary>
    private static async Task AssertReleasesMatches(Func<CertificateFinder, object?> use)
    {
        var certificates = new[] { "One", "Two", "Three" }.Select(CreateSelfSignedCertificate).ToArray();
        var source = new StubSource("Stub", "a", certificates) { Owns = true };

        _ = use(new CertificateFinder().AddSource(source));

        foreach (var certificate in certificates) {
            await Assert.That(() => certificate.Subject).ThrowsExactly<CryptographicException>();
        }
    }


    /// <summary>
    /// Denies the current user access to <paramref name="path"/> until the returned handle is disposed.
    /// A deny rule beats the allow rules the directory inherits, so this works whether or not the test
    /// process is elevated.
    /// </summary>
    [SupportedOSPlatform("windows")]
    private static IDisposable DenyDirectoryAccess(string path)
    {
        var info = new DirectoryInfo(path);
        var rule = new FileSystemAccessRule(
            WindowsIdentity.GetCurrent().User!,
            FileSystemRights.ListDirectory | FileSystemRights.ReadData,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Deny
        );

        var security = info.GetAccessControl();
        security.AddAccessRule(rule);
        info.SetAccessControl(security);

        return new Restore(() => {
            var reverting = info.GetAccessControl();
            reverting.RemoveAccessRule(rule);
            info.SetAccessControl(reverting);
        });
    }


    private sealed class Restore(Action undo) : IDisposable
    {
        public void Dispose()
            => undo();
    }


    /// <summary>
    /// A <see cref="MockFileSystem"/> that counts asynchronous file reads, so a test can tell which of the
    /// two file-reading APIs a search actually used.
    /// </summary>
    private sealed class CountingFileSystem : MockFileSystem
    {
        public int AsyncReads;

        public CountingFileSystem()
            : base(new MockFileSystemOptions { CreateDefaultTempDir = false })
            => _file = new CountingFile(this, () => AsyncReads++);

        public override IFile File => _file;

        private readonly IFile _file;


        private sealed class CountingFile(MockFileSystem fileSystem, Action onAsyncRead) : MockFile(fileSystem)
        {
            public override Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
            {
                onAsyncRead();
                return base.ReadAllBytesAsync(path, cancellationToken);
            }
        }
    }


    /// <summary>A real directory on disk, removed with everything in it when the test scope ends.</summary>
    private sealed class TempDirectory : IDisposable
    {
        public string Path { get; } =
            System.IO.Path.Combine(System.IO.Path.GetTempPath(), "fluentcerts-" + Guid.NewGuid().ToString("N"));

        public TempDirectory()
            => Directory.CreateDirectory(Path);

        public void Dispose()
            => Directory.Delete(Path, true);
    }


    /// <summary>
    /// Reads a batch's thumbprints and releases each result as it goes, so a test comparing only their
    /// identities holds nothing afterwards. Each source decides what releasing means, so this is safe
    /// whether the certificates were created by the search or supplied to it.
    /// </summary>
    private static List<string> ThumbprintsOf(IEnumerable<CertificateFinderResult> results)
    {
        var thumbprints = new List<string>();
        foreach (var result in results) {
            thumbprints.Add(result.Certificate.Thumbprint);
            result.Source.Release(result);
        }
        return thumbprints;
    }


    private static X509Certificate2 CreateSelfSignedCertificate(string commonName)
    {
        using var key = ECDsa.Create();
        var request = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
    }


    /// <summary>A certificate whose issuer field names <paramref name="issuerCommonName"/>, without an
    /// actual issuing certificate: signed with its own key, so it proves nothing about signatures - only
    /// useful for testing name comparisons against the asserted issuer name.</summary>
    private static X509Certificate2 CreateIssuedCertificate(string subjectCommonName, string issuerCommonName)
    {
        using var key = ECDsa.Create();
        var request = new CertificateRequest($"CN={subjectCommonName}", key, HashAlgorithmName.SHA256);
        var generator = X509SignatureGenerator.CreateForECDsa(key);
        return request.Create(
            new X500DistinguishedName($"CN={issuerCommonName}"),
            generator,
            DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1),
            Guid.NewGuid().ToByteArray());
    }


    private static MockFileSystem CreateEmptyMockFileSystem()
        => new(new MockFileSystemOptions { CreateDefaultTempDir = false });


    private static List<(string Name, StoreLocation Location)> StoresOf(CertificateFinder finder)
        => [.. finder.Sources.Cast<CertificateStoreSource>().Select(x => (x.Name, x.Location))];


    private static List<string> DirectoryPathsOf(CertificateFinder finder)
        => [.. finder.Sources.Cast<CertificateDirectorySource>().Select(x => x.Path)];


    private static readonly MockFileSystem MockFileSystem = TestTools.CreateMockFileSystemWithCerts();
}
