using System.IO.Abstractions.TestingHelpers;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates;

public class CertificateLoaderCertificateTests
{
    private const string Password = TestKeys.Password;


    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetClassicalFamilies))]
    public async Task LoadCertificate_PairsAPemCertificateWithItsPemKey(KeyAlgorithmFamily family)
    {
        using var key = TestKeys.CreateKey(family);
        using var issuer = CreateIssuer("Example CA");
        using var original = CreateCertificate("Example", issuer, key);
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["server.crt"] = new(original.ExportCertificatePem()),
            ["server.key"] = new(key.ExportPkcs8PrivateKeyPem())
        });

        using var cert = new CertificateLoader(files).AddFile("server.crt").AddFile("server.key").LoadCertificate();

        await AssertPair(cert, original);
    }


    [Test]
    public async Task LoadCertificate_ReadsEveryMixOfFormats()
    {
        using var chain = new TestChain();
        using var key = chain.Leaf.GetPrivateKey();
        var publicOnly = new X509Certificate2Collection(chain.PublicLeaf);
        var keyPem = key.ExportPkcs8PrivateKeyPem();
        var encryptedKey = key.ExportEncryptedPkcs8PrivateKeyPem(Password, TestKeys.Pbe);
        var loader = new CertificateLoader();
        CertificateLoader[] cases = [
            loader.AddPem(chain.PublicLeaf.ExportCertificatePem() + "\n" + keyPem),
            loader.AddPem(keyPem + "\n" + chain.PublicLeaf.ExportCertificatePem()),
            loader.AddPem(encryptedKey, Password).AddData(chain.Leaf.RawData),
            loader.AddPem(chain.PublicLeaf.ExportCertificatePem()).AddData(TestKeys.ExportEncryptedPkcs8(key), Password),
            loader.AddData(publicOnly.Export(X509ContentType.Pkcs7)!).AddData(key.ExportPkcs8PrivateKey()),
            loader.AddData(publicOnly.Export(X509ContentType.Pkcs12, "other")!, "other").AddPem(keyPem),
            loader.AddData(chain.Leaf.Export(X509ContentType.Pkcs12, Password), Password),
            loader.AddData(chain.Leaf.Export(X509ContentType.Pkcs12)),
            loader.AddData([.. chain.Leaf.RawData, (byte)'\n']).AddData([.. key.ExportPkcs8PrivateKey(), (byte)'\r', (byte)'\n']),
            loader.AddData([.. chain.Leaf.RawData, .. key.ExportPkcs8PrivateKey()]),
            loader.AddPem(chain.PublicLeaf.ExportCertificatePem()).AddData(ExportKeyOnlyPkcs12(key), Password)
        ];

        foreach (var item in cases) {
            using var cert = item.LoadCertificate();
            using var insisted = item.LoadCertificateWithPrivateKey();
            await AssertPair(cert, chain.Leaf);
            await AssertPair(insisted, chain.Leaf);
        }
    }


    [Test]
    public async Task LoadCertificate_WithAnEllipticCurveKeyForAgreementOnly_AttachesIt()
    {
        using var key = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var issuer = CreateIssuer("Example CA");
        using var original = new CertificateBuilder()
            .SetSubject(x => x.SetCommonName("Example"))
            .SetIssuer(issuer)
            .SetKeyPair(key)
            .AddExtension(new X509KeyUsageExtension(X509KeyUsageFlags.KeyAgreement, true))
            .Create();

        using var cert = new CertificateLoader()
            .AddPem(original.ExportCertificatePem())
            .AddPem(key.ExportPkcs8PrivateKeyPem())
            .LoadCertificate();
        using var loadedKey = cert.GetECDiffieHellmanPrivateKey();

        await Assert.That(loadedKey).IsNotNull();
        await Assert.That(cert.RawData.AsSpan().SequenceEqual(original.RawData)).IsTrue();
    }


#pragma warning disable FLUENTCERT001 // Exercising the experimental post-quantum surface is the point here
    [Test]
    [MethodDataSource(typeof(TestKeys), nameof(TestKeys.GetPostQuantumSets))]
    public async Task LoadCertificate_PairsAPostQuantumCertificateWithItsKey(KeyAlgorithm algorithm)
    {
        PostQuantumGate.SkipUnlessSupported(algorithm);

        using var key = TestKeys.CreatePostQuantumKey(algorithm);
        using var issuer = CreateIssuer("Example CA");
        using var original = CreateCertificate("Example", issuer, key);
        var loader = new CertificateLoader()
            .AddPem(original.ExportCertificatePem())
            .AddPem(key.ExportPkcs8PrivateKeyPem());

        using var cert = loader.LoadCertificateWithPrivateKey();
        using var loadedKey = cert.GetPrivateKey();

        await Assert.That(cert.RawData.AsSpan().SequenceEqual(original.RawData)).IsTrue();
        if (loadedKey.Family != KeyAlgorithmFamily.MLKem) {
            //Signing rather than comparing exports, as Windows does not export the key of a loaded certificate
            await Assert.That(key.VerifyData([1, 2, 3], loadedKey.SignData([1, 2, 3]))).IsTrue();
        } else {
            await Assert.That(loadedKey.ExportPkcs8PrivateKey().AsSpan().SequenceEqual(key.ExportPkcs8PrivateKey())).IsTrue();
        }
    }
#pragma warning restore FLUENTCERT001


    [Test]
    public async Task LoadCertificate_WithAKey_ReturnsTheCertificateItBelongsTo()
    {
        using var chain = new TestChain();
        using var leafKey = chain.Leaf.GetPrivateKey();
        using var intermediateKey = chain.Intermediate.GetPrivateKey();
        var loader = new CertificateLoader().AddPem(chain.ShuffledPem);

        using var leaf = loader.AddPem(leafKey.ExportPkcs8PrivateKeyPem()).LoadCertificate();
        using var intermediate = loader.AddPem(intermediateKey.ExportPkcs8PrivateKeyPem()).LoadCertificate();

        await AssertPair(leaf, chain.Leaf);
        await AssertPair(intermediate, chain.Intermediate);
    }


    [Test]
    public async Task LoadCertificate_WithoutAKey_ReturnsTheLeaf()
    {
        using var chain = new TestChain();
        using var intermediateKey = chain.Intermediate.GetPrivateKey();

        //A public key says nothing about which certificate is wanted, whether it belongs to one or not
        using var unrelated = ECDsa.Create();
        using var cert = new CertificateLoader()
            .AddPem(chain.ShuffledPem)
            .AddData(intermediateKey.ExportSubjectPublicKeyInfo())
            .AddPem(unrelated.ExportSubjectPublicKeyInfoPem())
            .LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(chain.Leaf.Thumbprint);
        await Assert.That(cert.HasPrivateKey).IsFalse();
    }


    [Test]
    public async Task LoadCertificate_WithTheSameCertificateTwice_CountsItOnce()
    {
        using var chain = new TestChain();
        var pem = chain.PublicLeaf.ExportCertificatePem();
        var pfx = chain.Leaf.Export(X509ContentType.Pkcs12);

        using var withoutKey = new CertificateLoader().AddPem(pem).AddData(chain.Leaf.RawData).LoadCertificate();
        using var keyLast = new CertificateLoader().AddPem(pem).AddData(pfx).LoadCertificate();
        using var keyFirst = new CertificateLoader().AddData(pfx).AddPem(pem).LoadCertificate();
        var all = new CertificateLoader().AddPem(pem).AddData(pfx).AddData(pfx).LoadCertificates();

        await Assert.That(withoutKey.Thumbprint).IsEqualTo(chain.Leaf.Thumbprint);
        await AssertPair(keyLast, chain.Leaf);
        await AssertPair(keyFirst, chain.Leaf);
        await AssertPair(all.Single(), chain.Leaf);
        DisposeAll(all);
    }


    [Test]
    public async Task LoadCertificate_WhenSeveralQualify_ListsThem()
    {
        using var key = ECDsa.Create();
        using var first = CreateCertificate("First", null, key);
        using var second = CreateCertificate("Second", null, key);
        var loader = new CertificateLoader().AddPem(first.ExportCertificatePem()).AddPem(second.ExportCertificatePem());
        var message = $"Expected one certificate, but any of these could be meant: CN=First (thumbprint {first.Thumbprint}), "
            + $"CN=Second (thumbprint {second.Thumbprint}). Use LoadCertificates() to load them all, or FindCertificates() to pick one.";

        await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>().WithMessage(message);
        //The key belongs to both, so it settles nothing
        await Assert.That(() => loader.AddPem(key.ExportPkcs8PrivateKeyPem()).LoadCertificate())
            .ThrowsExactly<CryptographicException>().WithMessage(message);
    }


    [Test]
    public async Task LoadCertificate_WithTheKeysOfALeafAndItsIssuer_ListsBoth()
    {
        using var chain = new TestChain();
        var pfx = new X509Certificate2Collection { chain.Leaf, chain.Intermediate, chain.Root }.Export(X509ContentType.Pkcs12)!;

        await Assert.That(() => new CertificateLoader().AddData(pfx).LoadCertificate()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("CN=Example Leaf (");
    }


    [Test]
    public async Task LoadCertificates_ReturnsTheLeafFirstThenItsIssuers()
    {
        using var chain = new TestChain();
        using var leafKey = chain.Leaf.GetPrivateKey();
        using var intermediateKey = chain.Intermediate.GetPrivateKey();

        var certs = new CertificateLoader()
            .AddPem(chain.ShuffledPem)
            .AddPem(intermediateKey.ExportPkcs8PrivateKeyPem())
            .AddPem(leafKey.ExportPkcs8PrivateKeyPem())
            .LoadCertificates();

        await Assert.That(string.Join(", ", certs.Select(x => x.Subject)))
            .IsEqualTo("CN=Example Leaf, CN=Example Intermediate, CN=Example Root");
        await AssertPair(certs[0], chain.Leaf);
        await AssertPair(certs[1], chain.Intermediate);
        await Assert.That(certs[2].HasPrivateKey).IsFalse();
        DisposeAll(certs);
    }


    [Test]
    public async Task LoadCertificates_WithSeveralLeaves_FollowsEachWithItsIssuersAndPutsKeysFirst()
    {
        using var chain = new TestChain();
        using var key = ECDsa.Create();
        using var other = CreateCertificate("Other", null, key);
        using var sibling = CreateCertificate("Sibling", chain.Intermediate, key);

        var withoutKey = new CertificateLoader().AddPem(other.ExportCertificatePem()).AddPem(chain.ShuffledPem).LoadCertificates();
        var withKey = new CertificateLoader()
            .AddPem(chain.ShuffledPem)
            .AddPem(sibling.ExportCertificatePem())
            .AddPem(key.ExportPkcs8PrivateKeyPem())
            .LoadCertificates();

        await Assert.That(string.Join(", ", withoutKey.Select(x => x.Subject)))
            .IsEqualTo("CN=Other, CN=Example Leaf, CN=Example Intermediate, CN=Example Root");
        await Assert.That(string.Join(", ", withKey.Select(x => x.Subject)))
            .IsEqualTo("CN=Sibling, CN=Example Intermediate, CN=Example Root, CN=Example Leaf");
        DisposeAll(withoutKey);
        DisposeAll(withKey);
    }


    [Test]
    public async Task LoadCertificates_WhenTwoIssuedEachOther_ReturnsBothAndLoadCertificateListsThem()
    {
        using var rootA = CreateIssuer("A");
        using var rootB = CreateIssuer("B");
        using var keyA = rootA.GetPrivateKey();
        using var keyB = rootB.GetPrivateKey();
        using var aByB = CreateIssuer("A", rootB, keyA);
        using var bByA = CreateIssuer("B", rootA, keyB);
        var loader = new CertificateLoader().AddPem(aByB.ExportCertificatePem()).AddPem(bByA.ExportCertificatePem());

        var certs = loader.LoadCertificates();

        await Assert.That(string.Join(", ", certs.Select(x => x.Subject))).IsEqualTo("CN=A, CN=B");
        await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>()
            .WithMessageContaining("CN=A (");
        DisposeAll(certs);
    }


    [Test]
    public async Task Load_WithAKeyThatBelongsToNoCertificate_NamesItsInput()
    {
        using var chain = new TestChain();
        using var unrelated = RSA.Create(2048);
        using var leafKey = chain.Leaf.GetPrivateKey();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["chain.pem"] = new(chain.ShuffledPem),
            ["leaf.key"] = new(leafKey.ExportPkcs8PrivateKeyPem()),
            ["other.key"] = new(unrelated.ExportRSAPrivateKeyPem())
        });
        var loader = new CertificateLoader(files).AddFile("chain.pem").AddFile("leaf.key").AddFile("other.key");
        const string message = "The Rsa private key in other.key does not belong to any certificate supplied: "
            + "CN=Example Root, CN=Example Leaf, CN=Example Intermediate.";

        await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => loader.LoadCertificateWithPrivateKey()).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => loader.LoadCertificates()).ThrowsExactly<CryptographicException>().WithMessage(message);
    }


    [Test]
    public async Task LoadCertificateWithPrivateKey_WithoutOne_SaysWhatTheInputsHold()
    {
        using var chain = new TestChain();
        using var leafKey = chain.Leaf.GetPrivateKey();
        var loader = new CertificateLoader()
            .AddPem(chain.PublicLeaf.ExportCertificatePem())
            .AddData(leafKey.ExportSubjectPublicKeyInfo());

        await Assert.That(() => loader.LoadCertificateWithPrivateKey()).ThrowsExactly<CryptographicException>()
            .WithMessage("Expected a private key, but the PEM text holds a certificate, the data holds a public key.");
    }


    [Test]
    public async Task Load_WithNoCertificate_SaysWhatTheInputsHold()
    {
        using var key = ECDsa.Create();
        var loader = new CertificateLoader().AddPem(key.ExportPkcs8PrivateKeyPem()).AddData(ExportKeyOnlyPkcs12(key), Password);
        const string message = "Expected a certificate, but the PEM text holds a private key, the data holds a PFX without one.";

        await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => loader.LoadCertificates()).ThrowsExactly<CryptographicException>().WithMessage(message);
        await Assert.That(() => new CertificateLoader().LoadCertificate()).ThrowsExactly<InvalidOperationException>();
    }


    [Test]
    public async Task Load_WithAMissingOrWrongPassword_SaysWhich()
    {
        using var chain = new TestChain();
        using var key = chain.Leaf.GetPrivateKey();
        var files = new MockFileSystem(new Dictionary<string, MockFileData> {
            ["leaf.pem"] = new(chain.PublicLeaf.ExportCertificatePem()),
            ["leaf.key"] = new(key.ExportEncryptedPkcs8PrivateKeyPem(Password, TestKeys.Pbe)),
            ["leaf.pfx"] = new(chain.Leaf.Export(X509ContentType.Pkcs12, Password)),
            ["public.pfx"] = new(new X509Certificate2Collection(chain.PublicLeaf).Export(X509ContentType.Pkcs12, Password)!)
        });
        var loader = new CertificateLoader(files).AddFile("leaf.pem");

        foreach (var path in new[] { "leaf.key", "leaf.pfx", "public.pfx" }) {
            await Assert.That(() => loader.AddFile(path).LoadCertificate()).ThrowsExactly<CryptographicException>()
                .WithMessage($"A password is needed to open {path}. Give it when adding the input.");
            await Assert.That(() => loader.AddFile(path, "wrong").LoadCertificates()).ThrowsExactly<CryptographicException>()
                .WithMessageContaining($"Could not open {path} with the password given.");
        }
    }


    [Test]
    public async Task Load_OfADamagedCertificate_NamesTheInput()
    {
        using var chain = new TestChain();
        var damaged = chain.Leaf.RawData;
        //The version, whose tag still makes this look like a certificate
        var version = damaged.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xA0, 0x03, 0x02, 0x01]);
        damaged[version + 2] = 0x04;

        await Assert.That(() => new CertificateLoader().AddPem(chain.ShuffledPem).AddData(damaged).LoadCertificates())
            .ThrowsExactly<CryptographicException>().WithMessageContaining("Could not read the certificate in the data: ");
        await Assert.That(() => new CertificateLoader().AddPem("a note\n" + PemEncoding.WriteString("CERTIFICATE", damaged)).LoadCertificates())
            .ThrowsExactly<CryptographicException>().WithMessageContaining("Could not read the certificate on line 2 in the PEM text: ");
    }


    [Test]
    [Arguments("CERTIFICATE")]
    [Arguments("X509 CERTIFICATE")]
    [Arguments("TRUSTED CERTIFICATE")]
    [Arguments("PKCS7")]
    [Arguments("CMS")]
    [Arguments("PKCS12")]
    [Arguments("PRIVATE KEY")]
    [Arguments("ENCRYPTED PRIVATE KEY")]
    public async Task Load_WithADamagedCertificateOrKeyBlock_RefusesToPassItOver(string label)
    {
        using var chain = new TestChain();
        var good = chain.PublicLeaf.ExportCertificatePem();
        var cutShort = $"-----BEGIN {label}-----\nMIIB";
        var notBase64 = $"-----BEGIN {label}-----\n!!!!\n-----END {label}-----";
        var unrecognised = PemEncoding.WriteString(label, [1, 2, 3]);

        var lineAfterGood = good.Split('\n').Length + 1;

        await AssertRefuses(good + "\n" + cutShort, $"The {label} block on line {lineAfterGood} in the PEM text is damaged.");
        await AssertRefuses("\r\n" + notBase64 + "\n" + good, $"The {label} block on line 2 in the PEM text is damaged.");
        await AssertRefuses(good + "\n" + unrecognised, $"The {label} block on line {lineAfterGood} in the PEM text is not in a format that can be read.");

        static async Task AssertRefuses(string pem, string message)
        {
            var loader = new CertificateLoader().AddPem(pem);
            await Assert.That(() => loader.LoadCertificate()).ThrowsExactly<CryptographicException>().WithMessage(message);
            await Assert.That(() => loader.LoadCertificateWithPrivateKey()).ThrowsExactly<CryptographicException>().WithMessage(message);
            await Assert.That(() => loader.LoadCertificates()).ThrowsExactly<CryptographicException>().WithMessage(message);
        }
    }


    [Test]
    public async Task Load_WithADamagedBlockOfAnotherKind_PassesItOver()
    {
        using var chain = new TestChain();

        using var cert = new CertificateLoader()
            .AddPem(chain.PublicLeaf.ExportCertificatePem() + "\n-----BEGIN PUBLIC KEY-----\nMIIB")
            .LoadCertificate();

        await Assert.That(cert.Thumbprint).IsEqualTo(chain.Leaf.Thumbprint);
    }


    [Test]
    public async Task SetKeyStorageFlags_AppliesToEveryKey()
    {
        using var chain = new TestChain();
        using var key = chain.Leaf.GetPrivateKey();
        var pem = new CertificateLoader().AddPem(chain.PublicLeaf.ExportCertificatePem()).AddPem(key.ExportPkcs8PrivateKeyPem());
        var pfx = new CertificateLoader().AddData(chain.Leaf.Export(X509ContentType.Pkcs12));

        foreach (var loader in new[] { pem, pfx }) {
            using var cert = loader.SetKeyStorageFlags(X509KeyStorageFlags.Exportable).LoadCertificate();
            await AssertPair(cert, chain.Leaf);

#if !NET9_0_OR_GREATER
            //.NET 8 refuses a flag it does not define, which shows on any platform that the flags reach it.
            //X509CertificateLoader does not check them when it is given a span.
            await Assert.That(() => loader.SetKeyStorageFlags((X509KeyStorageFlags)0x4000).LoadCertificate())
                .Throws<ArgumentException>();
#endif
        }
    }


    [Test]
    [SupportedOSPlatform("windows")]
    public async Task LoadCertificate_OnWindows_StoresTheKeyUnlessToldOtherwise()
    {
        using var chain = new TestChain();
        using var key = chain.Leaf.GetPrivateKey();
        var pem = new CertificateLoader().AddPem(chain.PublicLeaf.ExportCertificatePem()).AddPem(key.ExportPkcs8PrivateKeyPem());
        var pfx = new CertificateLoader().AddData(chain.Leaf.Export(X509ContentType.Pkcs12));

        foreach (var loader in new[] { pem, pfx }) {
            using var byDefault = loader.LoadCertificate();
            using var defaultKey = (ECDsaCng)byDefault.GetECDsaPrivateKey()!;
            await Assert.That(defaultKey.Key.IsEphemeral).IsFalse();
            await Assert.That(() => defaultKey.ExportPkcs8PrivateKey()).Throws<CryptographicException>();

            using var ephemeral = loader.SetKeyStorageFlags(X509KeyStorageFlags.EphemeralKeySet).LoadCertificate();
            using var ephemeralKey = (ECDsaCng)ephemeral.GetECDsaPrivateKey()!;
            await Assert.That(ephemeralKey.Key.IsEphemeral).IsTrue();
        }
    }


    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task LoadCertificateWithPrivateKey_ByDefault_ServesTls(bool fromPfx)
    {
        using var chain = new TestChain();
        using var key = chain.Leaf.GetPrivateKey();
        var loader = fromPfx
            ? new CertificateLoader().AddData(chain.Leaf.Export(X509ContentType.Pkcs12, Password), Password)
            : new CertificateLoader().AddPem(chain.PublicLeaf.ExportCertificatePem()).AddPem(key.ExportPkcs8PrivateKeyPem());
        using var cert = loader.LoadCertificateWithPrivateKey();

        await Assert.That(await GetThumbprintServedOverTls(cert)).IsEqualTo(chain.Leaf.Thumbprint);
    }


    /// <summary>Completes a TLS handshake against a server using the certificate, failing if it takes too long.</summary>
    private static async Task<string?> GetThumbprintServedOverTls(X509Certificate2 cert)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try {
            using var client = new TcpClient();
            var accepting = listener.AcceptTcpClientAsync(timeout.Token);
            await client.ConnectAsync((IPEndPoint)listener.LocalEndpoint, timeout.Token);
            using var server = await accepting;
            await using var serverTls = new SslStream(server.GetStream());
            await using var clientTls = new SslStream(client.GetStream());

            await Task.WhenAll(
                serverTls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, timeout.Token),
                clientTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                    TargetHost = "localhost",
                    RemoteCertificateValidationCallback = (_, _, _, _) => true
                }, timeout.Token)
            );
            return clientTls.RemoteCertificate?.GetCertHashString();
        } finally {
            listener.Stop();
        }
    }


    private static async Task AssertPair(X509Certificate2 actual, X509Certificate2 expected)
    {
        await Assert.That(actual.RawData.AsSpan().SequenceEqual(expected.RawData)).IsTrue();
        await Assert.That(actual.HasPrivateKey).IsTrue();
    }


    private static X509Certificate2 CreateIssuer(string name, X509Certificate2? issuer = null, CertificateKey? key = null)
        => Create(new CertificateBuilder().SetUsage(CertificateUsage.CA), name, issuer, key);


    private static X509Certificate2 CreateCertificate(string name, X509Certificate2? issuer, CertificateKey? key = null)
        => Create(new CertificateBuilder(), name, issuer, key);


    private static X509Certificate2 Create(CertificateBuilder builder, string name, X509Certificate2? issuer, CertificateKey? key)
    {
        builder = builder.SetSubject(x => x.SetCommonName(name));
        builder = issuer is null ? builder : builder.SetIssuer(issuer);
        return (key is null ? builder : builder.SetKeyPair(key)).Create();
    }


    /// <summary>The DER of a PFX holding a private key and no certificate.</summary>
    private static byte[] ExportKeyOnlyPkcs12(CertificateKey key)
    {
        var contents = new System.Security.Cryptography.Pkcs.Pkcs12SafeContents();
        contents.AddKeyUnencrypted(key.AsAsymmetricAlgorithm!);
        var pfx = new System.Security.Cryptography.Pkcs.Pkcs12Builder();
        pfx.AddSafeContentsEncrypted(contents, Password, TestKeys.Pbe);
        pfx.SealWithMac(Password, HashAlgorithmName.SHA256, 1000);
        return pfx.Encode();
    }


    private static void DisposeAll(X509Certificate2Collection certs)
    {
        foreach (var cert in certs) {
            cert.Dispose();
        }
    }


    /// <summary>A leaf, the intermediate that issued it, and the root above that, all with private keys.</summary>
    private sealed class TestChain : IDisposable
    {
        internal X509Certificate2 Root { get; } = CreateIssuer("Example Root");
        internal X509Certificate2 Intermediate { get; }
        internal X509Certificate2 Leaf { get; }

        /// <summary>The leaf without its private key.</summary>
        internal X509Certificate2 PublicLeaf { get; }

        /// <summary>The three certificates without keys, with the leaf in the middle.</summary>
        internal string ShuffledPem
            => string.Join("\n", new[] { Root, Leaf, Intermediate }.Select(x => x.ExportCertificatePem()));


        internal TestChain()
        {
            Intermediate = CreateIssuer("Example Intermediate", Root);
            Leaf = CreateCertificate("Example Leaf", Intermediate);
            PublicLeaf = X509Certificate2.CreateFromPem(Leaf.ExportCertificatePem());
        }


        public void Dispose()
        {
            Root.Dispose();
            Intermediate.Dispose();
            Leaf.Dispose();
            PublicLeaf.Dispose();
        }
    }
}
