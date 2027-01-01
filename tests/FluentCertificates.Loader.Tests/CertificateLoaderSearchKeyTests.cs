using System.IO.Abstractions;
using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

using TUnit.Assertions.Enums;

using static FluentCertificates.TestTools;

namespace FluentCertificates;

/// <summary>A search attaches the private keys found in files and directories to the certificates found there.</summary>
public class CertificateLoaderSearchKeyTests
{
    [Test]
    public async Task ASearch_AttachesAKeyFoundInAnyFileOrDirectory()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var certificate = original.ExportCertificatePem();
        var privateKey = key.ExportPkcs8PrivateKeyPem();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/beside/cert.pem"] = new(certificate),
            ["/beside/privkey.pem"] = new(privateKey),
            ["/ssl/certs/cert.pem"] = new(certificate),
            ["/ssl/private/key.pem"] = new(privateKey),
            ["/keyed/cert.crt"] = new(certificate),
            ["/keyed/privkey.key"] = new(privateKey),
            ["both.pem"] = new(certificate + "\n" + privateKey),
            ["named.crt"] = new(certificate),
            ["named.key"] = new(privateKey)
        });
        var loader = new CertificateLoader(files);
        CertificateLoader[] cases = [
            loader.AddDirectory("/beside"),
            loader.AddDirectory("/keyed"),
            loader.AddDirectory("/ssl/certs").AddDirectory("/ssl/private"),
            loader.AddDirectory("/ssl/private").AddDirectory("/ssl/certs"),
            loader.AddFile("both.pem"),
            loader.AddFile("named.crt").AddFile("named.key"),
            loader.AddDirectory("/ssl/certs").AddFile("named.key"),
            loader.AddDirectory("/ssl/private").AddFile("named.crt"),
            loader.AddPem(certificate).AddData(key.ExportPkcs8PrivateKey())
        ];

        foreach (var item in cases) {
            var sources = string.Join(", ", item.Sources);
            var found = Describe(item.FindCertificates());
            var foundAsync = await Describe(item.FindCertificates().AsAsyncEnumerable());

            await Assert.That(found).IsEquivalentTo([(original.Thumbprint, true)]).Because(sources);
            await Assert.That(foundAsync).IsEquivalentTo([(original.Thumbprint, true)]).Because(sources);
        }
    }


    [Test]
    public async Task ASearchAndALoad_AgreeOnWhichCertificatesHaveAKey()
    {
        using var inPfx = CreateCertificate("In PFX");
        using var encrypted = CreateCertificate("Encrypted key");
        using var bare = CreateCertificate("No key");
        using var key = encrypted.GetECDsaPrivateKey()!;
        using var spare = CreateCertificate("Key only in a broken file");
        using var spareKey = spare.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/pfx.pem"] = new(inPfx.ExportCertificatePem()),
            ["/certs/encrypted.pem"] = new(encrypted.ExportCertificatePem()),
            ["/certs/bare.pem"] = new(bare.ExportCertificatePem()),
            ["/certs/spare.pem"] = new(spare.ExportCertificatePem()),
            ["/private/pfx.pfx"] = new(inPfx.Export(X509ContentType.Pkcs12, TestKeys.Password)),
            ["/private/key.pem"] = new(key.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe)),
            ["/private/broken.pem"] = new(spareKey.ExportPkcs8PrivateKeyPem() + "\n-----BEGIN PRIVATE KEY-----\nAAAA\n")
        });
        var loader = new CertificateLoader(files).AddDirectories(["/certs", "/private"], password: TestKeys.Password);
        (string, bool)[] expected = [
            (inPfx.Thumbprint, true), (encrypted.Thumbprint, true), (bare.Thumbprint, false), (spare.Thumbprint, false)
        ];

        var loaded = loader.LoadCertificates().Select(x => (x.Thumbprint, x.HasPrivateKey)).ToList();
        var found = Describe(loader.FindCertificates()).Distinct().ToList();

        await Assert.That(loaded).IsEquivalentTo(expected);
        await Assert.That(found).IsEquivalentTo(expected);
    }


    [Test]
    public async Task ASearch_AttachesAKeyFromAFile_ToAHeldCertificateAndOneFromACustomSource()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        using var bare = new CertificateLoader().AddData(original.RawData).LoadCertificate();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["key.pem"] = new(key.ExportPkcs8PrivateKeyPem())
        });

        var results = new CertificateLoader(files)
            .AddFile("key.pem")
            .AddCertificates(bare)
            .AddSource(new CustomSource(original.ExportCertificatePem()))
            .FindCertificates()
            .ToList();

        await Assert.That(results.Select(x => x.Certificate.HasPrivateKey)).IsEquivalentTo([true, true]);
        await Assert.That(bare.HasPrivateKey).IsFalse();
        results.ForEach(x => x.Certificate.Dispose());
    }


    [Test]
    public async Task ASearch_ReadsANamedSourceOnce_SoThatItsKeyAndCertificateAgree()
    {
        using var first = CreateCertificate("first");
        using var before = CreateCertificate("before");
        using var after = CreateCertificate("after");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["a.pem"] = new(ToPemWithKey(first)),
            ["b.pem"] = new(ToPemWithKey(before))
        });

        var found = new List<string>();
        foreach (var result in new CertificateLoader(files).AddFile("a.pem").AddFile("b.pem").FindCertificates()) {
            found.Add($"{result.Certificate.Subject} {result.Certificate.HasPrivateKey}");
            files.File.WriteAllText("b.pem", ToPemWithKey(after));
        }

        await Assert.That(found).IsEquivalentTo(["CN=first True", "CN=before True"], CollectionOrdering.Matching);

        static string ToPemWithKey(X509Certificate2 cert)
        {
            using var key = cert.GetECDsaPrivateKey()!;
            return cert.ExportCertificatePem() + "\n" + key.ExportPkcs8PrivateKeyPem();
        }
    }


    [Test]
    public async Task ASearch_ReadsNoFileUntilItReachesOne_ThenEveryOneForItsKeys()
    {
        using var held = CreateCertificate("Held");
        using var first = CreateCertificate("First");
        using var second = CreateCertificate("Second");
        var files = new RecordingFileSystem {
            ["/certs/a.pem"] = first.ExportCertificatePem(),
            ["/certs/b.pem"] = second.ExportCertificatePem(),
            ["last.pem"] = second.ExportCertificatePem()
        };
        var query = new CertificateLoader(files).AddCertificates(held).AddDirectory("/certs").AddFile("last.pem").FindCertificates();

        var reads = new List<string>();
        foreach (var result in query) {
            reads.Add($"{result.Certificate.Subject} after {string.Join(" ", files.TakeReads())}");
        }
        await Assert.That(reads).IsEquivalentTo([
            "CN=Held after ",
            $"CN=First after {TestPaths.GetFullPath("/certs/a.pem")} {TestPaths.GetFullPath("/certs/b.pem")} last.pem {TestPaths.GetFullPath("/certs/a.pem")}",
            $"CN=Second after {TestPaths.GetFullPath("/certs/b.pem")}",
            "CN=Second after "
        ], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AnAsynchronousSearch_GathersKeysWithoutASynchronousRead()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new RecordingFileSystem {
            ["/certs/cert.pem"] = original.ExportCertificatePem(),
            ["key.pem"] = key.ExportPkcs8PrivateKeyPem()
        };
        var query = new CertificateLoader(files).AddDirectory("/certs").AddFile("key.pem").FindCertificates();
        files.RefuseSynchronousReads = true;

        var found = await Describe(query.AsAsyncEnumerable());
        using var last = (await query.LastAsync(x => x.Source.Kind == "Directory")).Certificate;

        await Assert.That(found).IsEquivalentTo([(original.Thumbprint, true)]);
        await Assert.That(last.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task EveryTerminal_SeesTheKey()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/private/key.pem"] = new(key.ExportPkcs8PrivateKeyPem())
        });
        var query = new CertificateLoader(files).AddDirectory("/certs").AddDirectory("/private").FindCertificates();

        using var first = query.First(x => x.Certificate.HasPrivateKey).Certificate;
        using var last = query.Last(x => x.Certificate.HasPrivateKey).Certificate;
        using var single = query.Single(x => x.Certificate.HasPrivateKey).Certificate;
        using var lastAsync = (await query.LastAsync(x => x.Certificate.HasPrivateKey)).Certificate;
        using var singleAsync = (await query.SingleAsync(x => x.Certificate.HasPrivateKey)).Certificate;

        await Assert.That(query.Count(x => x.Certificate.HasPrivateKey)).IsEqualTo(1);
        await Assert.That(await query.AnyAsync(x => x.Certificate.HasPrivateKey)).IsTrue();
        await Assert.That(query.All(x => x.Certificate.HasPrivateKey)).IsTrue();
        foreach (var cert in new[] { first, last, single, lastAsync, singleAsync }) {
            await Assert.That(cert.HasPrivateKey).IsTrue();
        }
    }


    [Test]
    public async Task ASourceSearchedAlone_AttachesTheKeysItHolds()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/privkey.pem"] = new(key.ExportPkcs8PrivateKeyPem())
        });
        var source = new CertificateDirectorySource("/certs", false, files);

        await Assert.That(Describe(source.Find(CertificateFilter.Empty))).IsEquivalentTo([(original.Thumbprint, true)]);
        await Assert.That(Describe(source.FindAsync(CertificateFilter.Empty)).Result).IsEquivalentTo([(original.Thumbprint, true)]);
    }


    /// <summary>
    /// The certificate names its key as id-ecDH, which .NET attaches no key to, so a failure reported for the key
    /// shows that attaching it was tried.
    /// </summary>
    [Test]
    public async Task ASearch_ImportsAKeyOnlyForACertificateItIsAboutToYield()
    {
        using var good = CreateCertificate("Good");
        using var pair = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var unattachable = CreateEcdhOnlyCertificate(pair);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bundle.pem"] = new(good.ExportCertificatePem() + "\n" + unattachable.ExportCertificatePem()),
            ["/certs/privkey.pem"] = new(pair.ExportPkcs8PrivateKeyPem())
        });
        var failures = new List<string>();
        var query = new CertificateLoader(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .FindCertificates();

        using var first = query.First(x => true).Certificate;
        await Assert.That(failures).IsEmpty();

        var all = Describe(query);
        await Assert.That(all).IsEquivalentTo([(good.Thumbprint, false), (unattachable.Thumbprint, false)]);
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/certs/privkey.pem")]);
    }


    [Test]
    public async Task ASearch_PassesOverAKeyThatBelongsToNothing_NamedOrDiscovered()
    {
        using var original = CreateCertificate("Example");
        using var unrelated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var another = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/other.pem"] = new(unrelated.ExportPkcs8PrivateKeyPem()),
            ["other.key"] = new(another.ExportPkcs8PrivateKeyPem())
        });
        var failures = new List<string>();

        var found = Describe(new CertificateLoader(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .AddFile("other.key")
            .FindCertificates());

        await Assert.That(found).IsEquivalentTo([(original.Thumbprint, false)]);
        await Assert.That(failures).IsEmpty();
    }


    [Test]
    [Arguments("-----BEGIN PRIVATE KEY-----\nAAAA\n", "The PRIVATE KEY block on line 1 in bad.pem is damaged.")]
    [Arguments("encrypted", "A password is needed to open bad.pem. Give it when adding the input.")]
    [Arguments("-----BEGIN CERTIFICATE-----\nAAAA\n", "The CERTIFICATE block on line 1 in bad.pem is damaged.")]
    [Arguments("Nothing to see here", "Could not read bad.pem, which holds nothing recognisable.")]
    public async Task ASearch_ThrowsForANamedSourceItCannotRead_WhenItReachesTheFiles(string bad, string message)
    {
        using var held = CreateCertificate("Held");
        using var good = CreateCertificate("Good");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["good.pem"] = new(good.ExportCertificatePem()),
            ["bad.pem"] = new(bad == "encrypted" ? key.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe) : bad)
        });
        var query = new CertificateLoader(files).AddCertificates(held).AddFile("good.pem").AddFile("bad.pem").FindCertificates();

        var subjects = new List<string>();
        await Assert.That(() => {
                foreach (var result in query) {
                    subjects.Add(result.Certificate.Subject);
                }
            })
            .Throws<CryptographicException>()
            .WithMessage(message);
        await Assert.That(subjects).IsEquivalentTo(["CN=Held"]);
        await Assert.That(async () => await Describe(query.AsAsyncEnumerable())).Throws<CryptographicException>().WithMessage(message);
    }


    /// <summary>
    /// Each bad file holds the key of the good certificate, or a certificate of its own, to show that none of it is
    /// used.
    /// </summary>
    [Test]
    [Arguments("damaged key")]
    [Arguments("encrypted key")]
    [Arguments("damaged certificate")]
    public async Task ASearch_SkipsAndReportsOnceADirectoryFileItCannotRead_AsALoadDoes(string fault)
    {
        using var good = CreateCertificate("Good");
        using var other = CreateCertificate("Other");
        using var key = good.GetECDsaPrivateKey()!;
        var bad = fault switch {
            "damaged key" => "-----BEGIN PRIVATE KEY-----\nAAAA\n" + other.ExportCertificatePem(),
            "encrypted key" => key.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe) + "\n" + other.ExportCertificatePem(),
            _ => "-----BEGIN CERTIFICATE-----\nAAAA\n" + key.ExportPkcs8PrivateKeyPem()
        };
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/bad.pem"] = new(bad),
            ["/certs/good.pem"] = new(good.ExportCertificatePem())
        });
        var failures = new List<(string Path, string Message)>();
        var loader = new CertificateLoader(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, ex) => failures.Add((path, ex.Message))
        });

        var found = Describe(loader.FindCertificates());
        var searched = failures.ToList();
        failures.Clear();
        using var loaded = loader.LoadCertificate();

        await Assert.That(found).IsEquivalentTo([(good.Thumbprint, false)]);
        await Assert.That(loaded.HasPrivateKey).IsFalse();
        await Assert.That(searched.Select(x => x.Path)).IsEquivalentTo([TestPaths.GetFullPath("/certs/bad.pem")]);
        await Assert.That(searched).IsEquivalentTo(failures);
    }


    [Test]
    public async Task ASearch_UsesTheKeyOfADirectoryFileItReportsAsHoldingNoCertificate()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/certs/key.der"] = new(key.ExportPkcs8PrivateKey())
        });
        var failures = new List<string>();

        var found = Describe(new CertificateLoader(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .FindCertificates());

        await Assert.That(found).IsEquivalentTo([(original.Thumbprint, true)]);
        await Assert.That(failures).IsEquivalentTo([TestPaths.GetFullPath("/certs/key.der")]);
    }


    [Test]
    public async Task ASearch_ReportsAMissingDirectoryOnce()
    {
        var files = new MockFileSystem();
        var failures = new List<string>();

        var found = new CertificateLoader(files)
            .AddSource(new CertificateDirectorySource("/missing", false, files) { OnLoadFailure = (path, _) => failures.Add(path) })
            .FindCertificates()
            .ToList();

        await Assert.That(found).IsEmpty();
        await Assert.That(failures).IsEquivalentTo(["/missing"]);
    }


    /// <summary>
    /// .NET 8 refuses a flag it does not define, which shows on any platform which flags a key was stored with. Later
    /// frameworks do not check them on this path, so the refusals are asserted on .NET 8 alone.
    /// </summary>
    [Test]
    public async Task ASearch_StoresAKeyWithTheFlagsOfTheSourceThatSuppliedIt()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/private/key.pem"] = new(key.ExportPkcs8PrivateKeyPem()),
            ["named.key"] = new(key.ExportPkcs8PrivateKeyPem())
        });
        const X509KeyStorageFlags undefined = (X509KeyStorageFlags)0x4000;
        var loader = new CertificateLoader(files).AddDirectory("/certs");
        var own = loader.SetKeyStorageFlags(undefined).AddDirectory("/private", keyStorageFlags: X509KeyStorageFlags.Exportable);

        await Assert.That(Describe(own.FindCertificates())).IsEquivalentTo([(original.Thumbprint, true)]);

#if !NET9_0_OR_GREATER
        //The loader's flags, where the directory holding the key has none, so the key is refused and reported
        var failures = new List<Exception>();
        var unset = loader.SetKeyStorageFlags(undefined)
            .AddSource(new CertificateDirectorySource("/private", false, files) { OnLoadFailure = (_, ex) => failures.Add(ex) });
        await Assert.That(Describe(unset.FindCertificates())).IsEquivalentTo([(original.Thumbprint, false)]);
        await Assert.That(failures.Single()).IsTypeOf<ArgumentException>();
        //A named key is used ahead of a directory's, so the loader's flags apply and a failure throws
        await Assert.That(() => own.AddFile("named.key").FindCertificates().ToList()).Throws<ArgumentException>();
#endif
    }


    [Test]
    public async Task ASearch_UsesNoKeyOfADirectoryPfxWhoseCertificatesCannotBeRead()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/private/bad.pfx"] = new(CreatePfxWithADamagedCertificate(key))
        });
        var failures = new List<string>();
        var loader = new CertificateLoader(files)
            .AddDirectory("/certs")
            .AddSource(new CertificateDirectorySource("/private", false, files) {
                Password = TestKeys.Password,
                OnLoadFailure = (path, _) => failures.Add(path)
            });

        using var loaded = loader.LoadCertificate();
        failures.Clear();
        var found = Describe(loader.FindCertificates());
        var reported = failures.ToList();
        var foundAsync = await Describe(loader.FindCertificates().AsAsyncEnumerable());

        await Assert.That(loaded.HasPrivateKey).IsFalse();
        await Assert.That(found).IsEquivalentTo([(original.Thumbprint, false)]);
        await Assert.That(foundAsync).IsEquivalentTo([(original.Thumbprint, false)]);
        await Assert.That(reported).IsEquivalentTo([TestPaths.GetFullPath("/private/bad.pfx")]);
    }


    [Test]
    public async Task ASearch_UsesAnotherCopyOfAKey_WhenThePfxHoldingItCannotBeRead()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/cert.pem"] = new(original.ExportCertificatePem()),
            ["/private/key.pem"] = new(key.ExportPkcs8PrivateKeyPem()),
            ["/spare/bad.pfx"] = new(CreatePfxWithADamagedCertificate(key))
        });
        var loader = new CertificateLoader(files).AddDirectories(["/certs", "/private", "/spare"], password: TestKeys.Password);

        await Assert.That(Describe(loader.FindCertificates())).IsEquivalentTo([(original.Thumbprint, true)]);
    }


    [Test]
    public async Task ASearch_ThrowsBeforeUsingTheKeyOfANamedPfxWhoseCertificatesCannotBeRead()
    {
        using var original = CreateCertificate("Example");
        using var key = original.GetECDsaPrivateKey()!;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["cert.pem"] = new(original.ExportCertificatePem()),
            ["bad.pfx"] = new(CreatePfxWithADamagedCertificate(key))
        });
        var loader = new CertificateLoader(files).AddFile("cert.pem").AddFile("bad.pfx", TestKeys.Password);
        var expected = Assert.Throws<CryptographicException>(() => loader.LoadCertificate()).Message;

        await Assert.That(() => loader.FindCertificates().First()).Throws<CryptographicException>().WithMessage(expected);
    }


    /// <summary>A PFX whose key can be taken out of it, but that cannot be loaded.</summary>
    private static byte[] CreatePfxWithADamagedCertificate(ECDsa key)
    {
        var contents = new Pkcs12SafeContents();
        contents.AddShroudedKey(key, TestKeys.Password, TestKeys.Pbe);
        contents.AddSafeBag(new Pkcs12CertBag(new Oid("1.2.840.113549.1.9.22.1"), new byte[] { 0x04, 0x01, 0x00 }));
        var builder = new Pkcs12Builder();
        builder.AddSafeContentsUnencrypted(contents);
        builder.SealWithMac(TestKeys.Password, HashAlgorithmName.SHA256, 1000);
        return builder.Encode();
    }


    private static X509Certificate2 CreateEcdhOnlyCertificate(ECDsa key)
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = new PublicKey(key);
        var request = new CertificateRequest(
            new X500DistinguishedName("CN=Unattachable"),
            new PublicKey(new Oid("1.3.132.1.12"), publicKey.EncodedParameters, publicKey.EncodedKeyValue),
            HashAlgorithmName.SHA256);
        return request.Create(
            new X500DistinguishedName("CN=Issuer"),
            X509SignatureGenerator.CreateForECDsa(signer),
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1),
            [1]);
    }

    private static List<(string Thumbprint, bool HasPrivateKey)> Describe(IEnumerable<CertificateFinderResult> results)
        => results.Select(Describe).ToList();


    private static async Task<List<(string Thumbprint, bool HasPrivateKey)>> Describe(IAsyncEnumerable<CertificateFinderResult> results)
    {
        var described = new List<(string, bool)>();
        await foreach (var result in results) {
            described.Add(Describe(result));
        }
        return described;
    }


    private static (string Thumbprint, bool HasPrivateKey) Describe(CertificateFinderResult result)
    {
        using (result.Certificate) {
            return (result.Certificate.Thumbprint, result.Certificate.HasPrivateKey);
        }
    }


    private sealed record CustomSource(string Pem) : AbstractCertificateSource
    {
        public override string Kind => "Custom";

        protected override IEnumerable<CertificateBatch> Enumerate(CertificateFilter filter)
            => [new([System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(Pem)], "custom")];
    }


    /// <summary>Records which files were read, and can refuse to read one synchronously.</summary>
    private sealed class RecordingFileSystem : MockFileSystem
    {
        public RecordingFileSystem()
            : base(new MockFileSystemOptions { CreateDefaultTempDir = false })
            => File = new RecordingFile(this);

        public override IFile File { get; }

        public bool RefuseSynchronousReads { get; set; }

        private readonly List<string> _reads = [];

        public string this[string path] {
            set => AddFile(path, new(value));
        }

        public List<string> TakeReads()
        {
            var reads = _reads.ToList();
            _reads.Clear();
            return reads;
        }


        private sealed class RecordingFile(RecordingFileSystem files) : MockFile(files)
        {
            public override byte[] ReadAllBytes(string path)
            {
                if (files.RefuseSynchronousReads) {
                    throw new InvalidOperationException("The file was read synchronously.");
                }
                files._reads.Add(path);
                return base.ReadAllBytes(path);
            }


            public override async Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
            {
                await Task.Yield();
                files._reads.Add(path);
                return base.ReadAllBytes(path);
            }
        }
    }
}
