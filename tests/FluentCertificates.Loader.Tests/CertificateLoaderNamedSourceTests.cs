using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

/// <summary>Searching the files, PEM text and bytes a loader was given.</summary>
public class CertificateLoaderNamedSourceTests
{
    [Test]
    public async Task FindCertificates_OverANamedFile_YieldsItsCertificate_AtTheLocationADirectoryReports()
    {
        using var cert = CreateCertificate("filed");
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["/certs/filed.pem"] = new(cert.ExportCertificatePem()) });
        var loader = new CertificateLoader(files).AddFile("/certs/sub/../filed.pem");

        var named = loader.FindCertificates().Single(x => true);
        var discovered = loader.ClearSources().AddDirectory("/certs").FindCertificates().Single(x => true);

        using (named.Certificate)
        using (discovered.Certificate) {
            await Assert.That(named.Certificate.Thumbprint).IsEqualTo(cert.Thumbprint);
            await Assert.That(named.Location).IsEqualTo(files.Path.GetFullPath("/certs/filed.pem"));
            await Assert.That(named.Location).IsEqualTo(discovered.Location);
            await Assert.That(named.Source.Kind).IsEqualTo("File");
            await Assert.That(named.Source).IsSameReferenceAs(loader.Sources.Single());
        }
    }


    [Test]
    [Arguments("certificate")]
    [Arguments("PEM bundle")]
    [Arguments("PKCS#7")]
    [Arguments("PFX")]
    public async Task FindCertificates_OverEachKindOfNamedSource_YieldsEveryCertificateItHolds(string content)
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        var held = new X509Certificate2Collection { first, second };
        var (data, expected) = content switch {
            "certificate" => (Encoding.ASCII.GetBytes(first.ExportCertificatePem()), new[] { "CN=first" }),
            "PEM bundle" => (Encoding.ASCII.GetBytes(first.ExportCertificatePem() + "\n" + second.ExportCertificatePem()), ["CN=first", "CN=second"]),
            "PKCS#7" => (held.Export(X509ContentType.Pkcs7)!, ["CN=first", "CN=second"]),
            _ => (held.Export(X509ContentType.Pkcs12, TestKeys.Password)!, ["CN=first", "CN=second"])
        };
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["/certs/bundle.bin"] = new(data) });
        var loader = new CertificateLoader(files);
        List<CertificateLoader> loaders = [loader.AddFile("/certs/bundle.bin", TestKeys.Password), loader.AddData(data, TestKeys.Password)];
        if (content is "certificate" or "PEM bundle") {
            loaders.Add(loader.AddPem(Encoding.ASCII.GetString(data)));
        }

        foreach (var each in loaders) {
            var query = each.FindCertificates();

            await Assert.That(Read(query)).IsEquivalentTo(expected);
            await Assert.That(await ReadAsync(query)).IsEquivalentTo(expected);
        }
    }


    /// <summary>A PFX holds the order its certificates are listed in, so this is asked of PEM, which does not reorder them.</summary>
    [Test]
    public async Task Last_OverANamedSource_IsTheLastCertificateItHolds()
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        var query = new CertificateLoader().AddPem(first.ExportCertificatePem() + "\n" + second.ExportCertificatePem()).FindCertificates();

        using var last = query.Last(x => true).Certificate;
        using var lastAsync = (await query.LastAsync(x => true)).Certificate;

        await Assert.That(last.Subject).IsEqualTo("CN=second");
        await Assert.That(lastAsync.Subject).IsEqualTo("CN=second");
    }


    [Test]
    public async Task FindCertificates_OverPemTextAndData_ReportsTheNameErrorsUse()
    {
        using var cert = CreateCertificate("named");
        var pem = cert.ExportCertificatePem();
        var loader = new CertificateLoader()
            .AddPem(pem)
            .AddData(cert.RawData)
            .AddPem(pem + "\n")
            .AddData(cert.Export(X509ContentType.Cert));

        var found = loader.FindCertificates().ToList();
        found.ForEach(x => x.Certificate.Dispose());

        await Assert.That(found.Select(x => x.Location))
            .IsEquivalentTo(["the PEM text", "the data", "the PEM text #2", "the data #2"], CollectionOrdering.Matching);
        await Assert.That(found.Select(x => x.Source.Kind)).IsEquivalentTo(["Pem", "Data", "Pem", "Data"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task NamedSources_AreListedInTheOrderAdded_AndAreRemovedAsAnyOtherSource()
    {
        var files = new MockFileSystem();
        var loader = new CertificateLoader(files).AddFile("a.pem").AddDirectory("/certs").AddPem("text").AddData([1]);

        var file = (CertificateFileSource)loader.Sources[0];
        var pem = (CertificatePemSource)loader.Sources[2];
        var data = (CertificateDataSource)loader.Sources[3];

        await Assert.That(loader.Sources.Select(x => x.Kind)).IsEquivalentTo(["File", "Directory", "Pem", "Data"], CollectionOrdering.Matching);
        await Assert.That((file.Path, pem.Name, data.Name)).IsEqualTo(("a.pem", "the PEM text", "the data"));
        await Assert.That(loader.RemoveSource(pem).Sources.Select(x => x.Kind)).IsEquivalentTo(["File", "Directory", "Data"], CollectionOrdering.Matching);
        await Assert.That(loader.RemoveSources(file, data).Sources.Select(x => x.Kind)).IsEquivalentTo(["Directory", "Pem"], CollectionOrdering.Matching);
        await Assert.That(loader.RemoveSources(x => x.Kind != "Directory").Sources.Single().Kind).IsEqualTo("Directory");
        await Assert.That(loader.ClearSources().Sources).IsEmpty();
        await Assert.That(() => loader.ClearSources().LoadCertificate()).ThrowsExactly<InvalidOperationException>();
    }


    [Test]
    public async Task AddingASourceAfterOneWasRemoved_DoesNotReuseAName()
    {
        using var cert = CreateCertificate("kept");
        var pem = cert.ExportCertificatePem();
        var loader = new CertificateLoader().AddPem(pem).AddPem(pem + "\n").AddData(cert.RawData).AddData([1]);

        var renamed = loader
            .RemoveSources(x => x is CertificatePemSource { Name: "the PEM text" } or CertificateDataSource { Name: "the data" })
            .AddPem(pem + "\n\n")
            .AddData([2]);

        await Assert.That(renamed.Sources.OfType<CertificatePemSource>().Select(x => x.Name))
            .IsEquivalentTo(["the PEM text #2", "the PEM text #3"], CollectionOrdering.Matching);
        await Assert.That(renamed.Sources.OfType<CertificateDataSource>().Select(x => x.Name))
            .IsEquivalentTo(["the data #2", "the data #3"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task AddData_HoldsTheCallersArrayWithoutCopyingIt()
    {
        using var first = CreateCertificate("first");
        var data = first.RawData;
        var loader = new CertificateLoader().AddData(data);

        data[^1] ^= 0xFF;
        using var found = loader.FindCertificates().Single(x => true).Certificate;

        //The last byte belongs to the signature, so the certificate still reads
        await Assert.That(found.RawData.AsSpan().SequenceEqual(data)).IsTrue();
    }


    [Test]
    public async Task ASourceAddedTwice_IsReadOnce()
    {
        using var cert = CreateCertificate("once");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=once", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var pem = cert.ExportCertificatePem();
        var data = cert.RawData;
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["cert.pem"] = new(pem), ["csr.pem"] = new(csr) });
        var loader = new CertificateLoader(files)
            .AddFile("cert.pem").AddFile("cert.pem")
            .AddPem(pem).AddPem(pem)
            .AddData(data).AddData(data);

        var found = loader.FindCertificates().ToList();
        found.ForEach(x => x.Certificate.Dispose());
        var requests = new CertificateLoader(files).AddFile("csr.pem").AddFile("csr.pem");

        await Assert.That(found.Select(x => x.Location))
            .IsEquivalentTo([files.Path.GetFullPath("cert.pem"), "the PEM text", "the data"], CollectionOrdering.Matching);
        await Assert.That(requests.LoadCertificateSigningRequest().CertificateRequest.SubjectName.Name).IsEqualTo("CN=once");
    }


    [Test]
    public async Task SourcesThatDifferInPasswordOrArray_AreEachRead()
    {
        using var cert = CreateCertificate("twice");
        var pem = cert.ExportCertificatePem();
        var loader = new CertificateLoader()
            .AddPem(pem).AddPem(pem, TestKeys.Password)
            .AddData(cert.RawData).AddData(cert.RawData);

        await Assert.That(Read(loader.FindCertificates()).Count).IsEqualTo(4);
    }


    [Test]
    public async Task PrintingANamedSource_OrItsResults_ShowsNeitherThePasswordNorWhatItHolds()
    {
        const string password = "correct-horse";
        using var cert = CreateCertificate("printed");
        var pem = cert.ExportCertificatePem();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["cert.pem"] = new(pem) });
        var loader = new CertificateLoader(files).AddFile("cert.pem", password).AddPem(pem, password).AddData(cert.RawData, password);

        var found = loader.FindCertificates().ToList();
        var printed = loader.Sources.Select(x => x.ToString()!).ToList();

        await Assert.That(printed).IsEquivalentTo([
            "CertificateFileSource { Kind = File, Path = cert.pem, Password = *** }",
            "CertificatePemSource { Kind = Pem, Name = the PEM text, Password = *** }",
            "CertificateDataSource { Kind = Data, Name = the data, Password = *** }"
        ], CollectionOrdering.Matching);
        foreach (var result in found) {
            using (result.Certificate) {
                await Assert.That(result.ToString()).DoesNotContain(password);
                await Assert.That(result.ToString()).DoesNotContain("BEGIN CERTIFICATE");
            }
        }
    }


    [Test]
    [Arguments("password missing", "A password is needed to open the data. Give it when adding the input.")]
    [Arguments("password wrong", "Could not open the data with the password given.")]
    [Arguments("encrypted key, no password", "A password is needed to open the data. Give it when adding the input.")]
    [Arguments("damaged certificate block", "The CERTIFICATE block on line {0} in the data is damaged.")]
    [Arguments("unrecognised certificate block", "The CERTIFICATE block on line {0} in the data is not in a format that can be read.")]
    [Arguments("damaged key block", "The PRIVATE KEY block on line {0} in the data is damaged.")]
    public async Task FindCertificates_OverANamedSourceALoadRefuses_ThrowsAsTheLoadDoes(string fault, string message)
    {
        using var cert = CreateCertificate("good");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pem = cert.ExportCertificatePem() + "\n";
        var lineAfterCertificate = pem.Count(x => x == '\n') + 1;
        var (data, password) = fault switch {
            "password missing" => (cert.Export(X509ContentType.Pkcs12, TestKeys.Password), null),
            "password wrong" => (cert.Export(X509ContentType.Pkcs12, TestKeys.Password), "another"),
            "encrypted key, no password" => (Encoding.ASCII.GetBytes(pem + key.ExportEncryptedPkcs8PrivateKeyPem(TestKeys.Password, TestKeys.Pbe)), null),
            "damaged certificate block" => (Encoding.ASCII.GetBytes(pem + "-----BEGIN CERTIFICATE-----\nM!I\n-----END CERTIFICATE-----\n"), null),
            "unrecognised certificate block" => (Encoding.ASCII.GetBytes(pem + PemEncoding.WriteString("CERTIFICATE", [1, 2, 3])), null),
            _ => (Encoding.ASCII.GetBytes(pem + "-----BEGIN PRIVATE KEY-----\nM!I\n-----END PRIVATE KEY-----\n"), (string?)null)
        };
        var loader = new CertificateLoader().AddData(data, password);
        var query = loader.FindCertificates();

        var expected = Assert.Throws<CryptographicException>(() => loader.LoadCertificates());
        var found = Assert.Throws<CryptographicException>(() => Read(query));
        var foundAsync = await Assert.ThrowsAsync<CryptographicException>(async () => await ReadAsync(query));

        await Assert.That(expected.Message).StartsWith(string.Format(message, lineAfterCertificate));
        await Assert.That(found.Message).IsEqualTo(expected.Message);
        await Assert.That(foundAsync!.Message).IsEqualTo(expected.Message);
    }


    [Test]
    public async Task FindCertificates_OverAFileThatIsNotThere_ThrowsAsTheLoadDoes()
    {
        var loader = new CertificateLoader(new MockFileSystem()).AddFile("/certs/missing.pem");
        var query = loader.FindCertificates();

        var expected = Assert.Throws<FileNotFoundException>(() => loader.LoadCertificates());
        var found = Assert.Throws<FileNotFoundException>(() => Read(query));
        var foundAsync = await Assert.ThrowsAsync<FileNotFoundException>(async () => await ReadAsync(query));

        await Assert.That(found.Message).IsEqualTo(expected.Message);
        await Assert.That(foundAsync!.Message).IsEqualTo(expected.Message);
    }


    /// <summary>A search does not require a certificate, so it cannot say that one was expected.</summary>
    [Test]
    [Arguments("", "nothing recognisable")]
    [Arguments("not a certificate at all", "nothing recognisable")]
    public async Task FindCertificates_OverANamedSourceHoldingNothingRecognised_Throws(string text, string holds)
    {
        var query = new CertificateLoader().AddPem(text).FindCertificates();

        var found = Assert.Throws<CryptographicException>(() => Read(query));
        var foundAsync = await Assert.ThrowsAsync<CryptographicException>(async () => await ReadAsync(query));

        await Assert.That(found.Message).IsEqualTo($"Could not read the PEM text, which holds {holds}.");
        await Assert.That(foundAsync!.Message).IsEqualTo(found.Message);
    }


    [Test]
    public async Task FindCertificates_OverANamedSourceHoldingNoCertificate_YieldsNothing()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var csr = new CertificateRequest("CN=none", key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
        var query = new CertificateLoader().AddPem(key.ExportPkcs8PrivateKeyPem()).AddPem(csr).FindCertificates();

        await Assert.That(Read(query)).IsEmpty();
    }


    [Test]
    public async Task ASearch_ReadsANamedSourceOnlyWhenItReachesIt()
    {
        using var held = CreateCertificate("held");
        var query = new CertificateLoader(new MockFileSystem()).AddCertificates(held).AddFile("/certs/missing.pem").FindCertificates();

        await Assert.That(query.First(x => true).Certificate).IsSameReferenceAs(held);
        await Assert.That((await query.FirstAsync(x => true)).Certificate).IsSameReferenceAs(held);
        await Assert.That(() => query.Count(x => true)).ThrowsExactly<FileNotFoundException>();
    }


    /// <summary>No platform accepts a key that is both kept in memory and persisted, which shows that the flags arrive.</summary>
    [Test]
    public async Task SetKeyStorageFlags_CoversASearchOverANamedPfx()
    {
        using var cert = CreateCertificate("flagged");
        var pfx = cert.Export(X509ContentType.Pkcs12, TestKeys.Password);
        var loader = new CertificateLoader()
            .AddData(pfx, TestKeys.Password)
            .SetKeyStorageFlags(X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.PersistKeySet);
        var query = loader.FindCertificates().Where(x => x.Certificate.HasPrivateKey);

        await Assert.That(() => loader.LoadCertificate()).Throws<ArgumentException>();
        await Assert.That(() => Read(query)).Throws<ArgumentException>();
        await Assert.That(async () => await ReadAsync(query)).Throws<ArgumentException>();
    }


    private static List<string> Read(CertificateQuery query)
        => query.AsEnumerable().Select(x => {
            using (x.Certificate) {
                return x.Certificate.Subject;
            }
        }).ToList();


    private static async Task<List<string>> ReadAsync(CertificateQuery query)
    {
        var subjects = new List<string>();
        await foreach (var result in query.AsAsyncEnumerable()) {
            using (result.Certificate) {
                subjects.Add(result.Certificate.Subject);
            }
        }
        return subjects;
    }


    private static X509Certificate2 CreateCertificate(string commonName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }
}
