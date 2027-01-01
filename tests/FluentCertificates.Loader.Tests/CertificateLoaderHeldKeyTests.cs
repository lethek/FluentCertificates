using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.Versioning;

namespace FluentCertificates;

/// <summary>Keys the caller holds, and public keys held as raw bytes, as sources of a loader.</summary>
public class CertificateLoaderHeldKeyTests
{
    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task LoadKey_OfAHeldKey_ReturnsANewInstanceAndLeavesTheHeldOneUsable(KeyAlgorithmFamily family)
    {
        using var held = TestKeys.CreateKey(family);
        var loader = new CertificateLoader().AddKeys(held);

        using (var loaded = loader.LoadPrivateKey()) {
            await Assert.That(loaded).IsNotSameReferenceAs(held);
            await Assert.That(loaded.Family).IsEqualTo(family);
            await Assert.That(loaded.ExportPkcs8PrivateKey().Length).IsGreaterThan(0);
        }
        using var again = loader.LoadKey();

        await Assert.That(again.HasPrivateKey).IsTrue();
        await Assert.That(held.ExportPkcs8PrivateKey().Length).IsGreaterThan(0);
    }


    [Test]
    public async Task LoadKey_OfAHeldPublicKey_ReturnsThePublicKeyInItsFamily()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var held = KeyAlgorithm.ECDiffieHellman(ECCurve.NamedCurves.nistP256).ImportRawPublicKey(RawPoint(ecdh.ExportParameters(false)));
        var loader = new CertificateLoader().AddKeys(held);

        using var loaded = loader.LoadKey();

        await Assert.That(loaded.HasPrivateKey).IsFalse();
        await Assert.That(loaded.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
        await Assert.That(() => loader.LoadPrivateKey()).Throws<CryptographicException>();
    }


    [Test]
    public async Task LoadKey_OfARawPublicKey_ReturnsItInTheNamedFamily()
    {
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var point = RawPoint(ecdh.ExportParameters(false));

        using var loaded = new CertificateLoader()
            .AddRawPublicKey(point, KeyAlgorithm.ECDiffieHellman(ECCurve.NamedCurves.nistP256))
            .LoadKey();

        await Assert.That(loaded.HasPrivateKey).IsFalse();
        await Assert.That(loaded.Family).IsEqualTo(KeyAlgorithmFamily.ECDiffieHellman);
        await Assert.That(loaded.ExportRawPublicKey().SequenceEqual(point)).IsTrue();
    }


    [Test]
    public async Task ARawPublicKey_IsCheckedAgainstAPrivateKeyInAnotherSource()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var algorithm = KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256);
        var loader = new CertificateLoader().AddPem(ecdsa.ExportPkcs8PrivateKeyPem());

        using var matched = loader.AddRawPublicKey(RawPoint(ecdsa.ExportParameters(false)), algorithm).LoadPrivateKey();

        await Assert.That(matched.HasPrivateKey).IsTrue();
        await Assert.That(() => loader.AddRawPublicKey(RawPoint(other.ExportParameters(false)), algorithm).LoadPrivateKey())
            .Throws<CryptographicException>().WithMessageMatching("*do not belong together*");
    }


    [Test]
    public async Task ABadRawPublicKey_IsRefused()
    {
        await Assert.That(() => new CertificateLoader().AddRawPublicKey([4, 1, 2], KeyAlgorithm.ECDsa()).LoadKey())
            .Throws<CryptographicException>().WithMessageMatching("*raw public key*");
        await Assert.That(() => new CertificateLoader().AddRawPublicKey([1], KeyAlgorithm.RSA())).Throws<NotSupportedException>();
    }


    [Test]
    public async Task LoadCertificate_PassesOverPublicKeys()
    {
        using var cert = CreateCertificate("Example");
        using var publicKey = cert.GetECDsaPublicKey()!;
        using var held = new CertificateKey(ECDsa.Create(publicKey.ExportParameters(false)));

        using var loaded = new CertificateLoader()
            .AddData(cert.RawData)
            .AddKeys(held)
            .AddRawPublicKey(RawPoint(publicKey.ExportParameters(false)), KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP384))
            .LoadCertificate();

        await Assert.That(loaded.HasPrivateKey).IsFalse();
    }


#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // Exercising the experimental post-quantum surface is the point here
    [Test]
    public async Task AnMLDsaKey_HeldOrRaw_LoadsAndPairs()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLDsa87);
        using var held = new CertificateKey(MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87));
        using var cert = new CertificateBuilder().SetSubject(x => x.SetCommonName("pqc")).SetKeyPair(held).Create();
        using var bare = WithoutKey(cert);
        var raw = held.ExportRawPublicKey();

        using var loaded = new CertificateLoader().AddKeys(held).AddCertificates(bare).LoadCertificateWithPrivateKey();
        using var key = new CertificateLoader().AddKeys(held).AddRawPublicKey(raw, KeyAlgorithm.MLDsa87).LoadPrivateKey();

        await Assert.That(loaded.HasPrivateKey).IsTrue();
        await Assert.That(key.ExportRawPublicKey().SequenceEqual(raw)).IsTrue();
    }
#pragma warning restore FLUENTCERT001, SYSLIB5006
#endif


    public static IEnumerable<string> GetKeySources()
    {
        yield return "held";
        yield return "file";
    }


    [Test]
    [MethodDataSource(nameof(GetKeySources))]
    public async Task APrivateKey_AttachesToHeldAndCustomSourceCertificates_LeavingThemAsTheyWere(string keySource)
    {
        using var first = CreateCertificate("first");
        using var second = CreateCertificate("second");
        using var bareFirst = WithoutKey(first);
        using var bareSecond = WithoutKey(second);
        using var firstKey = new CertificateKey(first.GetECDsaPrivateKey()!);
        using var secondKey = new CertificateKey(second.GetECDsaPrivateKey()!);
        var custom = new CountingReleaseSource(bareSecond);
        var loader = AddKeys(new CertificateLoader(), keySource, firstKey, secondKey)
            .AddCertificates(bareFirst)
            .AddSource(custom);

        var loaded = loader.LoadCertificates().Cast<X509Certificate2>().ToList();
        var found = loader.FindCertificates().Select(x => x.Certificate).ToList();
        var foundAsync = new List<X509Certificate2>();
        await foreach (var result in loader.FindCertificates().AsAsyncEnumerable()) {
            foundAsync.Add(result.Certificate);
        }

        foreach (var certs in new[] { loaded, found, foundAsync }) {
            await Assert.That(certs.Select(x => (x.Subject, x.HasPrivateKey)))
                .IsEquivalentTo([("CN=first", true), ("CN=second", true)]);
            certs.ForEach(x => x.Dispose());
        }
        //Once for each of the three reads, and never a copy
        await Assert.That(custom.Released).IsEquivalentTo([bareSecond, bareSecond, bareSecond], ReferenceEqualityComparer.Instance);
        await Assert.That(bareFirst.HasPrivateKey).IsFalse();
        await Assert.That(bareFirst.Thumbprint).IsEqualTo(first.Thumbprint);
        await Assert.That(firstKey.ExportPkcs8PrivateKey().Length).IsGreaterThan(0);
    }


    [Test]
    [MethodDataSource(nameof(GetKeySources))]
    [UnsupportedOSPlatform("macos")]
    public async Task APrivateKey_AttachesToAStoreCertificate_LeavingTheStoreAsItWas(string keySource)
    {
        var name = $"FluentCertificatesHeldKey{keySource}{Environment.Version.Major}";
        using var cert = CreateCertificate("stored");
        using var bare = WithoutKey(cert);
        using var key = new CertificateKey(cert.GetECDsaPrivateKey()!);
        using var store = new X509Store(name, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Add(bare);
        try {
            var loader = AddKeys(new CertificateLoader(), keySource, key).AddStore(name, StoreLocation.CurrentUser);

            using var loaded = loader.LoadCertificateWithPrivateKey();
            using var found = loader.FindCertificates().First(x => x.Certificate.HasPrivateKey).Certificate;
            using var stored = new CertificateLoader().AddStore(name, StoreLocation.CurrentUser).LoadCertificate();

            await Assert.That(loaded.CanSign()).IsTrue();
            await Assert.That(found.CanSign()).IsTrue();
            await Assert.That(stored.HasPrivateKey).IsFalse();
        } finally {
            store.Remove(bare);
        }
    }


    [Test]
    public async Task ASearch_DisposesTheCopiesItDiscards_AndNeverTheCallersCertificate()
    {
        using var cert = CreateCertificate("held");
        using var bare = WithoutKey(cert);
        using var key = new CertificateKey(cert.GetECDsaPrivateKey()!);
        var query = new CertificateLoader().AddKeys(key).AddCertificates(bare).FindCertificates();
        var copies = new List<X509Certificate2>();

        var count = query.Count(x => Remember(copies, x.Certificate));
        var any = query.Any(x => Remember(copies, x.Certificate));
        var rejected = query.Where(x => Remember(copies, x.Certificate) && false).ToList();
        var last = query.Where(x => Remember(copies, x.Certificate)).LastOrDefault(x => false);

        await Assert.That(count).IsEqualTo(1);
        await Assert.That(any).IsTrue();
        await Assert.That(rejected).IsEmpty();
        await Assert.That(last).IsNull();
        await Assert.That(copies.Count).IsEqualTo(4);
        await Assert.That(copies.TrueForAll(x => x.Handle == IntPtr.Zero)).IsTrue();
        await Assert.That(bare.Handle).IsNotEqualTo(IntPtr.Zero);
    }


    private static bool Remember(List<X509Certificate2> seen, X509Certificate2 copy)
    {
        seen.Add(copy);
        return copy.HasPrivateKey;
    }


    [Test]
    public async Task ASearch_YieldsTheCallersOwnInstance_WhereNoKeyIsAttached()
    {
        using var cert = CreateCertificate("keyed");
        using var other = CreateCertificate("other");
        using var bare = WithoutKey(other);
        using var key = new CertificateKey(cert.GetECDsaPrivateKey()!);

        var found = new CertificateLoader().AddKeys(key).AddCertificates(cert, bare).FindCertificates()
            .Select(x => x.Certificate).ToList();

        await Assert.That(found).IsEquivalentTo([cert, bare], ReferenceEqualityComparer.Instance);
    }


    [Test]
    public async Task ANamedHeldKeyThatBelongsToNoCertificate_Throws()
    {
        using var cert = CreateCertificate("held");
        using var other = new CertificateKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));

        await Assert.That(() => new CertificateLoader().AddKeys(other).AddCertificates(cert).LoadCertificate())
            .Throws<CryptographicException>().WithMessageMatching("*in the key does not belong to any certificate*");
    }


    [Test]
    public async Task AHeldEcKey_AttachesToACertificateForKeyAgreementOnly()
    {
        using var ca = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("ca"))
            .SetUsage(CertificateUsage.CA)
            .SetKeyAlgorithm(KeyAlgorithm.ECDsa())
            .Create();
        using var ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("agreement"))
            .SetKeyPair(new CertificateKey(ecdh))
            .AddExtension(new X509KeyUsageExtension(X509KeyUsageFlags.KeyAgreement, true))
            .SetIssuer(ca)
            .Create();
        using var ecdsa = ECDsa.Create(ecdh.ExportExplicitParameters(true));
        ecdsa.ImportParameters(ecdh.ExportParameters(true));
        using var held = new CertificateKey(ecdsa);

        using var loaded = new CertificateLoader().AddKeys(held).AddData(cert.RawData).LoadCertificateWithPrivateKey();

        await Assert.That(loaded.HasPrivateKey).IsTrue();
    }


    [Test]
    public async Task AHeldKeyThatCannotBeExported_CannotBeCopied()
    {
        using var rsa = new NonExportableRsa();
        using var cert = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("hardware"))
            .SetKeyPair(new CertificateKey(rsa.Inner))
            .Create();
        using var bare = WithoutKey(cert);
        using var key = new CertificateKey(rsa);
        var loader = new CertificateLoader().AddKeys(key).AddCertificates(bare);

        await Assert.That(() => loader.LoadKey()).Throws<NotSupportedException>().WithMessageMatching("*cannot be exported*");
        //Where the platform attaches it anyway the certificate has its key, and elsewhere the load says it cannot
        if (OperatingSystem.IsWindows()) {
            return;
        }
        await Assert.That(() => loader.LoadCertificate()).Throws<NotSupportedException>();
        await Assert.That(() => loader.FindCertificates().ToList()).Throws<NotSupportedException>();
    }


    [Test]
    public async Task AHeldEcKeyThatCannotBeExported_AndCannotAttachToAKeyAgreementCertificate_IsNotSupported()
    {
        using var ca = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("ca"))
            .SetUsage(CertificateUsage.CA)
            .SetKeyAlgorithm(KeyAlgorithm.ECDsa())
            .Create();
        using var ecdsa = new NonExportableEcdsa();
        using var ecdh = ECDiffieHellman.Create(ecdsa.Inner.ExportParameters(true));
        using var cert = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("agreement"))
            .SetKeyPair(new CertificateKey(ecdh))
            .AddExtension(new X509KeyUsageExtension(X509KeyUsageFlags.KeyAgreement, true))
            .SetIssuer(ca)
            .Create();
        using var held = new CertificateKey(ecdsa);
        var loader = new CertificateLoader().AddKeys(held).AddData(cert.RawData);

        await Assert.That(() => loader.LoadCertificate()).Throws<NotSupportedException>().WithMessageMatching("*cannot be exported*");
    }


    private static CertificateLoader AddKeys(CertificateLoader loader, string keySource, params CertificateKey[] keys)
        => keySource == "held"
            ? loader.AddKeys(keys)
            : keys.Aggregate(loader, (x, key) => x.AddPem(key.ExportPkcs8PrivateKeyPem()));


    private static X509Certificate2 WithoutKey(X509Certificate2 cert)
        => new CertificateLoader().AddData(cert.RawData).LoadCertificate();


    internal static X509Certificate2 CreateCertificate(string commonName, AsymmetricAlgorithm? key = null)
    {
        var builder = new CertificateBuilder().SetSubject(x => x.SetCommonName(commonName));
        return (key is null ? builder.SetKeyAlgorithm(KeyAlgorithm.ECDsa()) : builder.SetKeyPair(key)).Create();
    }


    internal static byte[] RawPoint(ECParameters parameters)
        => [4, .. parameters.Q.X!, .. parameters.Q.Y!];


    private sealed class NonExportableEcdsa : ECDsa
    {
        internal ECDsa Inner { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public override ECParameters ExportParameters(bool includePrivateParameters)
            => includePrivateParameters ? throw new CryptographicException("Not exportable") : Inner.ExportParameters(false);

        public override ECParameters ExportExplicitParameters(bool includePrivateParameters)
            => includePrivateParameters ? throw new CryptographicException("Not exportable") : Inner.ExportExplicitParameters(false);

        public override byte[] SignHash(byte[] hash)
            => Inner.SignHash(hash);

        public override bool VerifyHash(byte[] hash, byte[] signature)
            => Inner.VerifyHash(hash, signature);

        public override int KeySize => Inner.KeySize;

        protected override void Dispose(bool disposing)
        {
            Inner.Dispose();
            base.Dispose(disposing);
        }
    }


    private sealed class NonExportableRsa : RSA
    {
        internal RSA Inner { get; } = RSA.Create(2048);

        public override RSAParameters ExportParameters(bool includePrivateParameters)
            => includePrivateParameters ? throw new CryptographicException("Not exportable") : Inner.ExportParameters(false);

        public override void ImportParameters(RSAParameters parameters)
            => throw new NotSupportedException();

        public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
            => Inner.SignHash(hash, hashAlgorithm, padding);

        public override int KeySize => Inner.KeySize;

        protected override void Dispose(bool disposing)
        {
            Inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
