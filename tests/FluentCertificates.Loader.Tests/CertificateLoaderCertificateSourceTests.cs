using System.IO.Abstractions.TestingHelpers;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using TUnit.Assertions.Enums;

using static FluentCertificates.SearchTestHelpers;

namespace FluentCertificates;

/// <summary>Loading from the sources that hold certificates only: stores, held certificates and custom sources.</summary>
public class CertificateLoaderCertificateSourceTests
{
    [Test]
    public async Task LoadCertificate_FromHeldCertificates_ReturnsACopyWithItsKey_AndLeavesTheOriginalAlone()
    {
        using var held = CreateSelfSignedCertificate("held");

        using (var loaded = new CertificateLoader().AddCertificates(held).LoadCertificate()) {
            await Assert.That(loaded).IsNotSameReferenceAs(held);
            await Assert.That(loaded.Thumbprint).IsEqualTo(held.Thumbprint);
            await Assert.That(loaded.CanSign()).IsTrue();
        }

        await Assert.That(held.CanSign()).IsTrue();
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoadCertificates_FromHeldCertificates_CopiesEachOne(bool async)
    {
        using var first = CreateSelfSignedCertificate("first");
        using var second = CreateSelfSignedCertificate("second");
        var loader = new CertificateLoader().AddCertificates(first, second);

        var loaded = async ? await loader.LoadCertificatesAsync() : loader.LoadCertificates();

        await Assert.That(Subjects(loaded)).IsEquivalentTo(["CN=first", "CN=second"], CollectionOrdering.Matching);
        await Assert.That(loaded.Any(x => ReferenceEquals(x, first) || ReferenceEquals(x, second))).IsFalse();
        await Assert.That(loaded.All(x => x.CanSign())).IsTrue();
        DisposeAll(loaded);
        await Assert.That(first.CanSign()).IsTrue();
        await Assert.That(second.CanSign()).IsTrue();
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoadCertificate_HandsEveryCertificateOfACustomSourceToItsRelease(bool async)
    {
        using var ca = CreateIssuer("ca");
        using var leaf = CreateLeaf("leaf", ca);
        using var publicCa = WithoutKey(ca);
        using var publicLeaf = WithoutKey(leaf);
        var source = new CountingReleaseSource(publicCa, publicLeaf);
        var loader = new CertificateLoader().AddSource(source);

        using var loaded = async ? await loader.LoadCertificateAsync() : loader.LoadCertificate();

        await Assert.That(loaded.Subject).IsEqualTo("CN=leaf");
        await Assert.That(loaded).IsNotSameReferenceAs(publicLeaf);
        await Assert.That(source.Released).IsEquivalentTo([publicCa, publicLeaf], ReferenceEqualityComparer.Instance);
    }


    /// <summary>A source that owns what it yields disposes the originals, which must not take the copy with them.</summary>
    [Test]
    public async Task LoadCertificate_FromASourceThatDisposesWhatItYields_ReturnsOneThatStillHasItsKey()
    {
        using var cert = CreateSelfSignedCertificate("owned");
        var original = new X509Certificate2(cert);

        using var loaded = new CertificateLoader().AddSource(new MinimalSource(original)).LoadCertificate();

        await Assert.That(original.Handle).IsEqualTo(IntPtr.Zero);
        await Assert.That(loaded.CanSign()).IsTrue();
    }


    [Test]
    public async Task LoadCertificate_PrefersAHeldCertificateWithAPrivateKeyToTheLeaf()
    {
        using var ca = CreateIssuer("ca");
        using var leaf = CreateLeaf("leaf", ca);
        using var publicLeaf = WithoutKey(leaf);
        var loader = new CertificateLoader().AddCertificates(publicLeaf, ca);

        using var one = loader.LoadCertificate();
        using var withKey = loader.LoadCertificateWithPrivateKey();

        await Assert.That(one.Subject).IsEqualTo("CN=ca");
        await Assert.That(withKey.Subject).IsEqualTo("CN=ca");
    }


    [Test]
    public async Task LoadCertificates_PutsTheLeafWithAHeldPrivateKeyFirst()
    {
        using var keyless = CreateSelfSignedCertificate("keyless");
        using var publicOnly = WithoutKey(keyless);
        using var keyed = CreateSelfSignedCertificate("keyed");

        var loaded = new CertificateLoader().AddCertificates(publicOnly, keyed).LoadCertificates();

        await Assert.That(Subjects(loaded)).IsEquivalentTo(["CN=keyed", "CN=keyless"], CollectionOrdering.Matching);
        DisposeAll(loaded);
    }


    [Test]
    public async Task LoadCertificates_KeepsTheOrderTheSourcesWereAddedIn()
    {
        using var first = CreateSelfSignedCertificate("first");
        using var second = CreateSelfSignedCertificate("second");
        using var third = CreateSelfSignedCertificate("third");
        using var publicFirst = WithoutKey(first);
        using var publicThird = WithoutKey(third);

        var loaded = new CertificateLoader()
            .AddCertificates(publicFirst)
            .AddPem(second.ExportCertificatePem())
            .AddSource(new CountingReleaseSource(publicThird))
            .LoadCertificates();

        await Assert.That(Subjects(loaded)).IsEquivalentTo(["CN=first", "CN=second", "CN=third"], CollectionOrdering.Matching);
        DisposeAll(loaded);
    }


    [Test]
    public async Task LoadCertificateWithPrivateKey_WhenNoHeldCertificateHasOne_SaysSo()
    {
        using var cert = CreateSelfSignedCertificate("held");
        using var publicOnly = WithoutKey(cert);

        await Assert.That(() => new CertificateLoader().AddCertificates(publicOnly).LoadCertificateWithPrivateKey())
            .ThrowsExactly<CryptographicException>().WithMessage(
                "Expected a private key, but none could be attached to any certificate supplied: CN=held.");
    }


    [Test]
    public async Task LoadCertificate_AttachesANamedKeyToACopyOfAHeldCertificate()
    {
        using var cert = CreateSelfSignedCertificate("held");
        using var publicOnly = WithoutKey(cert);

        using var loaded = new CertificateLoader().AddCertificates(publicOnly).AddPem(ExportKeyPem(cert)).LoadCertificate();

        await Assert.That(loaded.CanSign()).IsTrue();
        await Assert.That(publicOnly.HasPrivateKey).IsFalse();
    }


    [Test]
    public async Task LoadCertificate_WhenAHeldCopyHasItsKey_KeepsThatKey_AndAppliesNoFlagsToIt()
    {
        using var cert = CreateSelfSignedCertificate("held");
        var pem = cert.ExportCertificatePem() + "\n" + ExportKeyPem(cert);

        //An invalid combination, which would be refused if the flags were applied to any key
        using var loaded = new CertificateLoader()
            .SetKeyStorageFlags(X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.PersistKeySet)
            .AddCertificates(cert)
            .AddPem(pem)
            .LoadCertificate();

        await Assert.That(loaded.CanSign()).IsTrue();
    }


    [Test]
    public async Task LoadCertificate_AttachesADirectoryKeyToAHeldCertificate()
    {
        using var cert = CreateSelfSignedCertificate("held");
        using var publicOnly = WithoutKey(cert);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["/keys/key.pem"] = new(ExportKeyPem(cert)) });

        using var loaded = new CertificateLoader(files).AddCertificates(publicOnly).AddDirectory("/keys").LoadCertificate();

        await Assert.That(loaded.HasPrivateKey).IsTrue();
    }


    /// <summary>The file's copy makes the certificate one a file key can be attached to, whichever was read first.</summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoadCertificates_OfACertificateBothHeldAndInAFile_CountsItOnce_AndAttachesTheFilesKey(bool heldFirst)
    {
        using var cert = CreateSelfSignedCertificate("both");
        using var publicOnly = WithoutKey(cert);
        var source = new CountingReleaseSource(publicOnly);
        var pem = cert.ExportCertificatePem() + "\n" + ExportKeyPem(cert);
        var loader = heldFirst
            ? new CertificateLoader().AddSource(source).AddPem(pem)
            : new CertificateLoader().AddPem(pem).AddSource(source);

        var loaded = loader.LoadCertificates();

        await Assert.That(loaded.Count).IsEqualTo(1);
        await Assert.That(loaded[0].CanSign()).IsTrue();
        await Assert.That(source.Released).IsEquivalentTo([publicOnly], ReferenceEqualityComparer.Instance);
        await Assert.That(publicOnly.HasPrivateKey).IsFalse();
        DisposeAll(loaded);
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoadCertificate_OfACertificateReachedTwice_KeepsTheCopyWithAPrivateKey(bool keyedFirst)
    {
        using var cert = CreateSelfSignedCertificate("both");
        using var publicOnly = WithoutKey(cert);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["cert.pem"] = new(cert.ExportCertificatePem()) });
        var loader = keyedFirst
            ? new CertificateLoader(files).AddCertificates(cert).AddFile("cert.pem")
            : new CertificateLoader(files).AddFile("cert.pem").AddCertificates(publicOnly).AddCertificates(cert);

        using var loaded = loader.LoadCertificateWithPrivateKey();

        await Assert.That(loaded.CanSign()).IsTrue();
        await Assert.That(cert.CanSign()).IsTrue();
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task Load_WhenANamedSourceCannotBeRead_ReleasesWhatTheOtherSourcesGave(bool async)
    {
        using var cert = CreateSelfSignedCertificate("held");
        var source = new CountingReleaseSource(cert);
        var loader = new CertificateLoader(new MockFileSystem()).AddSource(source).AddFile("missing.pem");

        await Assert.That(async () => {
            if (async) {
                await loader.LoadCertificateAsync();
            } else {
                loader.LoadCertificate();
            }
        }).Throws<FileNotFoundException>();

        await Assert.That(source.Released).IsEquivalentTo([cert], ReferenceEqualityComparer.Instance);
    }


    [Test]
    public async Task LoadCertificateAsync_ReadsACustomSourceAsynchronously()
    {
        using var cert = CreateSelfSignedCertificate("held");
        var source = new StubSource("Stub", "at", cert) { Async = true };

        using var loaded = await new CertificateLoader().AddSource(source).LoadCertificateAsync();

        await Assert.That(source.Calls).IsEquivalentTo(["forward-async"]);
    }


    [Test]
    [MethodDataSource(typeof(CertificateLoaderAsyncTests), nameof(CertificateLoaderAsyncTests.GetLoads))]
    public async Task Load_FromASourceAddedTwice_ReadsItOnce(LoadMethodPair load)
    {
        using var cert = CreateSelfSignedCertificate("held");
        var source = new StubSource("Stub", "at", cert);
        var isCertificateLoad = load.Name.StartsWith("LoadCertificate", StringComparison.Ordinal)
            && !load.Name.Contains("Signing", StringComparison.Ordinal)
            && !load.Name.Contains("Revocation", StringComparison.Ordinal);
        var loader = new CertificateLoader().AddSource(source).AddSource(source);

        //The key, signing request and revocation list methods pass the source over, so they find nothing
        if (isCertificateLoad) {
            load.Run(loader);
        } else {
            await Assert.That(() => load.Run(loader)).ThrowsExactly<CryptographicException>()
                .WithMessageMatching("Expected *, but nothing was read.");
        }

        await Assert.That(source.Calls.Count).IsEqualTo(isCertificateLoad ? 1 : 0);
    }


    [Test]
    public async Task LoadKey_WithFilesAndHeldCertificates_SaysOnlyWhatTheFilesHold()
    {
        using var cert = CreateSelfSignedCertificate("held");

        await Assert.That(() => new CertificateLoader().AddCertificates(cert).AddPem(cert.ExportCertificatePem()).LoadKey())
            .ThrowsExactly<CryptographicException>().WithMessage("Expected a key, but the PEM text holds a certificate.");
    }


    [Test]
    [UnsupportedOSPlatform("macos")]
    public async Task LoadMethods_OverAStore_ReturnItsCertificatesWithTheirKeys()
    {
        //One store for each framework, as their test runs share the user's stores and run at once
        var name = $"FluentCertificatesLoadTests{Environment.Version.Major}";
        using var ephemeral = CreateSelfSignedCertificate("stored");
        //A Windows store keeps no key which is held only in memory
        using var cert = OperatingSystem.IsWindows()
            ? Internals.CertTools.ReloadWithFlags(ephemeral, X509KeyStorageFlags.DefaultKeySet)
            : new X509Certificate2(ephemeral);
        using var store = new X509Store(name, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);
        try {
            var loader = new CertificateLoader().AddStore(name, StoreLocation.CurrentUser);

            using var one = loader.LoadCertificate();
            using var withKey = await loader.LoadCertificateWithPrivateKeyAsync();
            var all = loader.LoadCertificates();

            await Assert.That(one.Thumbprint).IsEqualTo(cert.Thumbprint);
            await Assert.That(withKey.CanSign()).IsTrue();
            await Assert.That(all.Select(x => x.Thumbprint)).Contains(cert.Thumbprint);
            await Assert.That(() => loader.LoadKey()).ThrowsExactly<CryptographicException>()
                .WithMessage("Expected a key, but nothing was read.");
            DisposeAll(all);
        } finally {
            store.Remove(cert);
        }
    }


    [Test]
    public async Task LoadCertificate_FromAMissingStore_FindsNothing()
    {
        var loader = new CertificateLoader().AddStore("FluentCertificatesNoSuchStore", StoreLocation.CurrentUser);

        await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a certificate, but nothing was read.");
        await Assert.That(() => loader.LoadCertificates()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a certificate, but nothing was read.");
    }


    /// <summary>
    /// Flags that no platform accepts, so a directory given them skips its PFX. That shows they reached it.
    /// </summary>
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoadCertificates_GiveTheKeyStorageFlagsToACustomSource_AsASearchDoes(bool async)
    {
        using var inPfx = CreateSelfSignedCertificate("pfx");
        using var inDer = CreateSelfSignedCertificate("der");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.pfx"] = new(inPfx.Export(X509ContentType.Pkcs12)!),
            ["/certs/b.der"] = new(inDer.RawData)
        });
        var loader = new CertificateLoader(files)
            .AddSource(new ForwardingSource(new CertificateDirectorySource("/certs", fileSystem: files)))
            .SetKeyStorageFlags(X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.PersistKeySet);

        var loaded = async ? await loader.LoadCertificatesAsync() : loader.LoadCertificates();
        var found = loader.FindCertificates().AsEnumerable().Select(x => x.Certificate).ToList();

        await Assert.That(Subjects(loaded)).IsEquivalentTo(["CN=der"]);
        await Assert.That(found.Select(x => x.Subject)).IsEquivalentTo(["CN=der"]);
        DisposeAll(loaded);
        found.ForEach(x => x.Dispose());
    }


    /// <summary>A custom source that hands on the filter it is searched with.</summary>
    private sealed record ForwardingSource(AbstractCertificateSource Inner) : AbstractCertificateSource
    {
        public override string Kind => "Forwarding";

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
            => Inner.Find(filter).Select(x => new CertificateBatch([x.Certificate], x.Location));
    }


    private static X509Certificate2 CreateIssuer(string name)
        => new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName(name)).Create();


    private static X509Certificate2 CreateLeaf(string name, X509Certificate2 issuer)
        => new CertificateBuilder().SetSubject(x => x.SetCommonName(name)).SetIssuer(issuer).Create();


    private static X509Certificate2 WithoutKey(X509Certificate2 cert)
        => X509Certificate2.CreateFromPem(cert.ExportCertificatePem());


    private static string ExportKeyPem(X509Certificate2 cert)
    {
        using var key = cert.GetPrivateKey();
        return key.ExportPkcs8PrivateKeyPem();
    }


    private static IEnumerable<string> Subjects(X509Certificate2Collection certs)
        => certs.Select(x => x.Subject);


    private static void DisposeAll(X509Certificate2Collection certs)
    {
        foreach (var cert in certs) {
            cert.Dispose();
        }
    }
}
