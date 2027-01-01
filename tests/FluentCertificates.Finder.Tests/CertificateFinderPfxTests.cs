using System.IO.Abstractions.TestingHelpers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

/// <summary>The PKCS#12 files whose keys the finder reads itself, without the platform's loader.</summary>
public class CertificateFinderPfxTests
{
    /// <summary>The limits of the platform's Pkcs12LoaderLimits.Defaults. The total does not count the MAC.</summary>
    private const int Individual = 300_000;
    private const int Total = 1_000_000;


    public static IEnumerable<Func<(string What, int Mac, int Safe, int[] Keys)>> GetPfxsOverALimit()
    {
        yield return () => ("MAC", Individual + 1, 0, [1]);
        yield return () => ("encrypted part", 1, Individual + 1, [1]);
        yield return () => ("key", 1, 0, [Individual + 1]);
        yield return () => ("total", 1, Individual, [Individual, Individual, Total - 3 * Individual + 1]);
    }


    [Test]
    [MethodDataSource(nameof(GetPfxsOverALimit))]
    public async Task Load_WithAPfxOverAnIterationLimit_RefusesIt(string what, int mac, int safe, int[] keys)
    {
        using var rsa = RSA.Create(2048);
        var pfx = CreatePfx(rsa, "pw", mac, safe, keys);
        //The MAC is what checks the password, so a wrong one goes unnoticed only if its limit stops that work too
        var password = what == "MAC" ? "wrong" : "pw";

        var finder = new CertificateFinder().AddData(pfx, password);

        foreach (var load in new Action[] { () => finder.LoadPrivateKey(), () => finder.LoadCertificate(), () => finder.FindCertificates().ToList() }) {
            await Assert.That(load).ThrowsExactly<CryptographicException>().WithMessageContaining("iteration");
        }
        await Assert.That(async () => await finder.LoadPrivateKeyAsync()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("iteration");
#if NET9_0_OR_GREATER
        await Assert.That(() => X509CertificateLoader.LoadPkcs12(pfx, "pw")).Throws<Pkcs12LoadLimitExceededException>();
#endif
    }


    [Test]
    public async Task Load_WithAMacLessPfxOverAnIterationLimit_DoesNotBlameThePassword()
    {
        using var rsa = RSA.Create(2048);
        var finder = new CertificateFinder().AddData(CreatePfx(rsa, "pw", null, 0, [Individual + 1]), "pw");

        await Assert.That(() => finder.LoadPrivateKey()).ThrowsExactly<CryptographicException>().WithMessageContaining("iteration");
    }


    [Test]
    public async Task Load_WithAPfxAtEveryIterationLimit_LoadsIt()
    {
        using var rsa = RSA.Create(2048);
        var pfx = CreatePfx(rsa, "pw", Individual, Individual, [Individual, Individual, Total - 3 * Individual]);

        using var key = new CertificateFinder().AddData(pfx, "pw").LoadPrivateKey();

        await Assert.That(key.HasPrivateKey).IsTrue();
#if NET9_0_OR_GREATER
        using var platform = X509CertificateLoader.LoadPkcs12(pfx, "pw");
        await Assert.That(platform.HasPrivateKey).IsTrue();
#endif
    }


    [Test]
    public async Task Load_WithADirectoryPfxOverAnIterationLimit_ReportsItAndReadsTheRest()
    {
        using var rsa = RSA.Create(2048);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["/certs/a.key"] = new(rsa.ExportPkcs8PrivateKeyPem()),
            ["/certs/b.pfx"] = new(CreatePfx(rsa, "pw", Individual + 1, 0, [1]))
        });
        var failures = new List<Exception>();
        var finder = new CertificateFinder(files)
            .AddSource(new CertificateDirectorySource("/certs", false, files) { Password = "pw", OnLoadFailure = (_, ex) => failures.Add(ex) });

        using var key = finder.LoadPrivateKey();

        await Assert.That(failures).HasSingleItem();
        await Assert.That(failures[0].Message).Contains("iteration");
    }


    [Test]
    [Arguments(null, null)]
    [Arguments(null, "")]
    [Arguments("", null)]
    [Arguments("", "")]
    public async Task Load_WithAMacLessPfxMadeWithoutAPassword_TakesEitherFormOfNone(string? madeWith, string? given)
    {
        using var rsa = RSA.Create(2048);
        //Only the older PKCS#12 derivation tells the two forms of no password apart
        var pfx = CreatePfx(rsa, madeWith, null, 1000, [1000], PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> { ["/certs/a.pfx"] = new(pfx) });

        using var key = new CertificateFinder().AddData(pfx, given).LoadPrivateKey();
        using var cert = new CertificateFinder().AddData(pfx, given).LoadCertificateWithPrivateKey();
        var named = new CertificateFinder(files).AddFile("/certs/a.pfx", given).FindCertificates().ToList();
        var discovered = new CertificateFinder(files).AddDirectory("/certs", password: given).FindCertificates().ToList();

        await Assert.That(key.HasPrivateKey).IsTrue();
        await Assert.That(cert.HasPrivateKey).IsTrue();
        await Assert.That(named).HasSingleItem();
        await Assert.That(discovered).HasSingleItem();
    }


    /// <summary>A PFX with a certificate, a part for the keys, and an iteration count for each step.</summary>
    /// <param name="key">The key of the certificate, which every key bag holds.</param>
    /// <param name="password">What protects the file.</param>
    /// <param name="mac">The count for the MAC, or null to have none.</param>
    /// <param name="safe">The count for encrypting the certificate's part, or zero to leave it unencrypted.</param>
    /// <param name="keys">The count for each shrouded key bag.</param>
    /// <param name="algorithm">What encrypts the parts and keys.</param>
    /// <param name="hash">The hash of the key derivation that goes with it.</param>
    private static byte[] CreatePfx(
        RSA key,
        string? password,
        int? mac,
        int safe,
        int[] keys,
        PbeEncryptionAlgorithm algorithm = PbeEncryptionAlgorithm.Aes256Cbc,
        HashAlgorithmName? hash = null)
    {
        PbeParameters CreatePbe(int iterations)
            => new(algorithm, hash ?? HashAlgorithmName.SHA256, iterations);

        using var cert = new CertificateRequest("CN=Example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var id = new Pkcs9LocalKeyId([1]);
        var certs = new Pkcs12SafeContents();
        certs.AddCertificate(cert).Attributes.Add(id);
        var bags = new Pkcs12SafeContents();
        foreach (var count in keys) {
            bags.AddShroudedKey(key, password, CreatePbe(count)).Attributes.Add(id);
        }

        var builder = new Pkcs12Builder();
        if (safe > 0) {
            builder.AddSafeContentsEncrypted(certs, password, CreatePbe(safe));
        } else {
            builder.AddSafeContentsUnencrypted(certs);
        }
        builder.AddSafeContentsUnencrypted(bags);
        if (mac is { } iterations) {
            builder.SealWithMac(password, HashAlgorithmName.SHA256, iterations);
        } else {
            builder.SealWithoutIntegrity();
        }
        return builder.Encode();
    }
}
