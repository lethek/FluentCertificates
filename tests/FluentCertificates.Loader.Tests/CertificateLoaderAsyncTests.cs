using System.IO.Abstractions;
using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>What the asynchronous load methods share with the synchronous ones, and how they are cancelled.</summary>
public class CertificateLoaderAsyncTests
{
    [Test]
    [Arguments("load")]
    [Arguments("key")]
    [Arguments("search")]
    public async Task ACancelledCall_ListsNoDirectory(string call)
    {
        var reported = 0;
        var loader = new CertificateLoader().AddSource(
            new CertificateDirectorySource("/missing", false, new MockFileSystem()) { OnLoadFailure = (_, _) => reported++ });
        var cancelled = new CancellationToken(canceled: true);

        await Assert.That(async () => {
            if (call == "load") {
                await loader.LoadCertificatesAsync(cancelled);
            } else if (call == "key") {
                await loader.LoadKeyAsync(cancellationToken: cancelled);
            } else {
                await foreach (var _ in loader.FindCertificates().AsAsyncEnumerable(cancelled)) { }
            }
        }).Throws<OperationCanceledException>();
        await Assert.That(reported).IsEqualTo(0);
    }


    [Test]
    public async Task LoadAsync_ReadsFilesAsynchronouslyAndReturnsWhatTheyHold()
    {
        using var ca = CreateCa();
        using var key = ECDsa.Create();
        using var leaf = new CertificateBuilder().SetIssuer(ca).SetSubject(x => x.SetCommonName("Example")).SetKeyPair(key).Create();
        var csr = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).SetUsage(CertificateUsage.Server)
            .SetKeyPair(key).CreateCertificateSigningRequest();
        var crl = new X509CrlBuilder().SetIssuer(ca).SetCrlNumber(3).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).Create();
        var files = new AsyncOnlyFileSystem {
            ["chain.pem"] = ca.ExportCertificatePem() + "\n" + leaf.ExportCertificatePem(),
            ["key.pem"] = key.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe),
            ["public.pem"] = key.ExportSubjectPublicKeyInfoPem(),
            ["request.csr"] = csr.ToPemString(),
            ["ca.crl"] = crl.ToPemString()
        };
        var loader = new CertificateLoader(files).AddFile("chain.pem");
        var keyed = loader.AddFile("key.pem", TestKeys.Password);

        using var bare = await loader.LoadCertificateAsync();
        using var paired = await keyed.LoadCertificateAsync();
        using var insisted = await keyed.LoadCertificateWithPrivateKeyAsync();
        var all = await keyed.LoadCertificatesAsync();
        using var publicKey = await new CertificateLoader(files).AddFile("public.pem").LoadKeyAsync();
        using var privateKey = await keyed.LoadPrivateKeyAsync();
        var requests = new CertificateLoader(files).AddFile("request.csr");
        var request = await requests.LoadCertificateSigningRequestAsync();
        var requestWithExtensions = await requests.LoadCertificateSigningRequestAsync(CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions);
        var list = await new CertificateLoader(files).AddFile("ca.crl").LoadCertificateRevocationListAsync();

        try {
            await Assert.That(bare.Thumbprint).IsEqualTo(leaf.Thumbprint);
            await Assert.That(bare.HasPrivateKey).IsFalse();
            await Assert.That(paired.Thumbprint).IsEqualTo(leaf.Thumbprint);
            await Assert.That(paired.HasPrivateKey).IsTrue();
            await Assert.That(insisted.HasPrivateKey).IsTrue();
            await Assert.That(all.Select(x => (x.Thumbprint, x.HasPrivateKey)).SequenceEqual([(leaf.Thumbprint, true), (ca.Thumbprint, false)])).IsTrue();
            await Assert.That(publicKey.HasPrivateKey).IsFalse();
            await Assert.That(privateKey.HasPrivateKey).IsTrue();
            await Assert.That(privateKey.ExportSubjectPublicKeyInfo().SequenceEqual(key.ExportSubjectPublicKeyInfo())).IsTrue();
            await Assert.That(request.CertificateRequest.CertificateExtensions.Count).IsEqualTo(0);
            await Assert.That(requestWithExtensions.CertificateRequest.CertificateExtensions.Count).IsGreaterThan(0);
            await Assert.That(list.RawData.Span.SequenceEqual(crl.RawData.Span)).IsTrue();
            await Assert.That(list.VerifySignature(ca)).IsTrue();
            await Assert.That(files.Buffers.TrueForAll(x => x.All(b => b == 0))).IsTrue();
        } finally {
            foreach (var cert in all) {
                cert.Dispose();
            }
        }
    }


    /// <summary>The last match has its own path through a source, so it is asked for as well.</summary>
    [Test]
    public async Task AsyncSearch_OverANamedFile_ReadsItAsynchronously_AndClearsWhatItRead()
    {
        using var ca = CreateCa();
        var files = new AsyncOnlyFileSystem { ["ca.pem"] = ca.ExportCertificatePem() };
        var query = new CertificateLoader(files).AddFile("ca.pem").FindCertificates();

        using var first = (await query.FirstAsync(x => true)).Certificate;
        using var last = (await query.LastAsync(x => true)).Certificate;

        await Assert.That(first.Thumbprint).IsEqualTo(ca.Thumbprint);
        await Assert.That(last.Thumbprint).IsEqualTo(ca.Thumbprint);
        //Once for each search
        await Assert.That(files.Buffers.Count).IsEqualTo(2);
        await Assert.That(files.Buffers.TrueForAll(x => x.All(b => b == 0))).IsTrue();
    }


    [Test]
    public async Task AsyncSearch_WhenCancelledWhileANamedFileIsRead_Stops()
    {
        using var cancellation = new CancellationTokenSource();
        var files = new AsyncOnlyFileSystem {
            ["slow.pem"] = "",
            OnRead = async (_, token) => {
                await cancellation.CancelAsync();
                await Task.Delay(TimeSpan.FromSeconds(20), token);
                throw new TimeoutException("The read was not cancelled.");
            }
        };
        var query = new CertificateLoader(files).AddFile("slow.pem").FindCertificates();

        await Assert.That(async () => await query.CountAsync(x => true, cancellation.Token))
            .Throws<OperationCanceledException>();
    }


    [Test]
    public async Task LoadKeyAsync_OfAFamily_PassesOverTheOthers()
    {
        using var ecdsa = ECDsa.Create();
        using var rsa = RSA.Create(2048);
        var loader = new CertificateLoader().AddPem(ecdsa.ExportPkcs8PrivateKeyPem()).AddData(rsa.ExportPkcs8PrivateKey());

        using var key = await loader.LoadKeyAsync(KeyAlgorithmFamily.Rsa);
        using var privateKey = await loader.LoadPrivateKeyAsync(KeyAlgorithmFamily.ECDsa);

        await Assert.That(key.ExportSubjectPublicKeyInfo().SequenceEqual(rsa.ExportSubjectPublicKeyInfo())).IsTrue();
        await Assert.That(privateKey.ExportSubjectPublicKeyInfo().SequenceEqual(ecdsa.ExportSubjectPublicKeyInfo())).IsTrue();
    }


    [Test]
    [MethodDataSource(nameof(GetLoads))]
    public async Task LoadAsync_WhenItFails_GivesTheSynchronousErrorWhenAwaited(LoadMethodPair load)
    {
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["notes.txt"] = new("Nothing to see here") });
        CertificateLoader[] loaders = [
            new(),
            new CertificateLoader(files).AddFile("missing.pem"),
            new CertificateLoader(files).AddFile("notes.txt"),
            new CertificateLoader().AddPem("-----BEGIN PRIVATE KEY-----\nMIIB").AddData([1, 2, 3])
        ];

        foreach (var loader in loaders) {
            var expected = Assert.Throws<Exception>(() => load.Run(loader));
            var task = load.RunAsync(loader, CancellationToken.None);
            var actual = await Assert.ThrowsAsync<Exception>(async () => await task);

            await Assert.That(actual!.GetType()).IsEqualTo(expected.GetType());
            await Assert.That(actual.Message).IsEqualTo(expected.Message);
        }
    }


    [Test]
    [MethodDataSource(nameof(GetLoads))]
    public async Task LoadAsync_WhenAlreadyCancelled_ThrowsWithoutReadingAnything(LoadMethodPair load)
    {
        var files = new AsyncOnlyFileSystem { ["notes.txt"] = "Nothing to see here" };
        var cancelled = new CancellationToken(canceled: true);

        await Assert.That(async () => await load.RunAsync(new CertificateLoader().AddPem("").AddData([]), cancelled))
            .Throws<OperationCanceledException>();
        await Assert.That(async () => await load.RunAsync(new CertificateLoader(files).AddFile("notes.txt"), cancelled))
            .Throws<OperationCanceledException>();
        await Assert.That(files.Buffers).IsEmpty();
    }


    [Test]
    [MethodDataSource(nameof(GetLoads))]
    public async Task LoadAsync_WhenCancelledWhileAFileIsRead_StopsWaitingForIt(LoadMethodPair load)
    {
        using var cancellation = new CancellationTokenSource();
        var files = new AsyncOnlyFileSystem {
            ["slow.pem"] = "",
            OnRead = async (_, token) => {
                await cancellation.CancelAsync();
                await Task.Delay(TimeSpan.FromSeconds(20), token);
                throw new TimeoutException("The read was not cancelled.");
            }
        };

        await Assert.That(async () => await load.RunAsync(new CertificateLoader(files).AddFile("slow.pem"), cancellation.Token))
            .Throws<OperationCanceledException>();
    }


    /// <summary>The read that cancels still succeeds, so only the loader's own checks can stop the load.</summary>
    [Test]
    [Arguments("first.pem")]
    [Arguments("last.pem")]
    public async Task LoadAsync_WhenCancelledBetweenInputs_StopsAndClearsWhatItRead(string cancelAt)
    {
        using var ecdsa = ECDsa.Create();
        using var cancellation = new CancellationTokenSource();
        var files = new AsyncOnlyFileSystem {
            ["first.pem"] = ecdsa.ExportPkcs8PrivateKeyPem(),
            ["last.pem"] = ecdsa.ExportPkcs8PrivateKeyPem(),
            OnRead = (path, _) => path == cancelAt ? cancellation.CancelAsync() : Task.CompletedTask
        };
        var loader = new CertificateLoader(files).AddFile("first.pem").AddFile("last.pem");

        await Assert.That(async () => await loader.LoadKeyAsync(cancellationToken: cancellation.Token))
            .Throws<OperationCanceledException>();
        await Assert.That(files.Buffers.Count).IsEqualTo(cancelAt == "first.pem" ? 1 : 2);
        await Assert.That(files.Buffers.TrueForAll(x => x.All(b => b == 0))).IsTrue();
    }


    [Test]
    [MethodDataSource(nameof(GetLoads))]
    public async Task LoadAsync_ReadsDirectoryFilesAsynchronously_SkippingThoseThatCannotBeRead(LoadMethodPair load)
    {
        using var ca = CreateCa();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).SetIssuer(ca).SetKeyPair(key).Create();
        var request = new CertificateBuilder().SetSubject(x => x.SetCommonName("Example")).SetKeyPair(key).CreateCertificateSigningRequest();
        var crl = new X509CrlBuilder().SetIssuer(ca).SetCrlNumber(1).SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1)).Create();
        var files = new AsyncOnlyFileSystem {
            ["/certs/cert.pem"] = cert.ExportCertificatePem(),
            ["/certs/key.pem"] = key.ExportPkcs8PrivateKeyPem(),
            ["/certs/request.pem"] = request.ToPemString(),
            ["/certs/revoked.pem"] = crl.ToPemString(),
            ["/certs/unreadable.pem"] = "",
            OnRead = (path, _) => path.EndsWith("unreadable.pem", StringComparison.Ordinal)
                ? throw new IOException("Unreadable")
                : Task.CompletedTask
        };
        var failures = new List<string>();
        var loader = new CertificateLoader(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, _) => failures.Add(Path.GetFileName(path))
        });

        await load.RunAsync(loader, CancellationToken.None);

        await Assert.That(failures).IsEquivalentTo(["unreadable.pem"]);
        await Assert.That(files.Buffers.Count).IsEqualTo(4);
        await Assert.That(files.Buffers.TrueForAll(x => x.All(b => b == 0))).IsTrue();
    }


    [Test]
    [MethodDataSource(nameof(GetLoads))]
    public async Task LoadAsync_WhenCancelledWhileADirectoryFileIsRead_DoesNotReportItAsUnreadable(LoadMethodPair load)
    {
        using var cancellation = new CancellationTokenSource();
        var files = new AsyncOnlyFileSystem {
            ["/certs/slow.pem"] = "",
            OnRead = async (_, token) => {
                await cancellation.CancelAsync();
                token.ThrowIfCancellationRequested();
            }
        };
        var failures = new List<string>();
        var loader = new CertificateLoader(files).AddSource(new CertificateDirectorySource("/certs", false, files) {
            OnLoadFailure = (path, _) => failures.Add(path)
        });

        await Assert.That(async () => await load.RunAsync(loader, cancellation.Token))
            .Throws<OperationCanceledException>();
        await Assert.That(failures).IsEmpty();
    }


    public static IEnumerable<Func<LoadMethodPair>> GetLoads()
    {
        yield return () => new("LoadCertificate", x => x.LoadCertificate(), async (x, token) => await x.LoadCertificateAsync(token));
        yield return () => new("LoadCertificateWithPrivateKey", x => x.LoadCertificateWithPrivateKey(), async (x, token) => await x.LoadCertificateWithPrivateKeyAsync(token));
        yield return () => new("LoadCertificates", x => x.LoadCertificates(), async (x, token) => await x.LoadCertificatesAsync(token));
        yield return () => new("LoadKey", x => x.LoadKey(), async (x, token) => await x.LoadKeyAsync(cancellationToken: token));
        yield return () => new("LoadPrivateKey", x => x.LoadPrivateKey(), async (x, token) => await x.LoadPrivateKeyAsync(cancellationToken: token));
        yield return () => new("LoadCertificateSigningRequest", x => x.LoadCertificateSigningRequest(), async (x, token) => await x.LoadCertificateSigningRequestAsync(cancellationToken: token));
        yield return () => new("LoadCertificateRevocationList", x => x.LoadCertificateRevocationList(), async (x, token) => await x.LoadCertificateRevocationListAsync(token));
    }


    private static X509Certificate2 CreateCa()
        => new CertificateBuilder().SetUsage(CertificateUsage.CA).SetSubject(x => x.SetCommonName("Example CA")).Create();


    /// <summary>
    /// Refuses synchronous reads, and keeps every array it hands out so that a test can tell whether it was cleared.
    /// </summary>
    private sealed class AsyncOnlyFileSystem : MockFileSystem
    {
        public AsyncOnlyFileSystem()
            => File = new AsyncOnlyFile(this);

        public override IFile File { get; }

        public List<byte[]> Buffers { get; } = [];

        public Func<string, CancellationToken, Task> OnRead { get; init; } = (_, _) => Task.CompletedTask;

        public string this[string path] {
            set => AddFile(path, new(value));
        }


        private sealed class AsyncOnlyFile(AsyncOnlyFileSystem files) : MockFile(files)
        {
            public override byte[] ReadAllBytes(string path)
                => throw new InvalidOperationException("The file was read synchronously.");


            public override async Task<byte[]> ReadAllBytesAsync(string path, CancellationToken cancellationToken = default)
            {
                await Task.Yield();
                await files.OnRead(path, cancellationToken);
                var data = base.ReadAllBytes(path);
                files.Buffers.Add(data);
                return data;
            }
        }
    }
}
