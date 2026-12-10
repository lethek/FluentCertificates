using TUnit.Assertions.Enums;

namespace FluentCertificates;

/// <summary>
/// Parses certificates <c>ssh-keygen -s</c> issued, checked in under <c>TestData</c>, and certificates from
/// <see cref="SshCertificateBuilder"/>.
/// </summary>
public class SshCertificateParseTests
{
    public static IEnumerable<Func<(string Certificate, string Subject, string Ca, string SignatureAlgorithm)>> UserCertificates()
    {
        yield return () => ("user_ed25519_by_rsa-cert.pub", "subject_ed25519.pub", "ca_rsa.pub", "rsa-sha2-512");
        yield return () => ("user_ed25519_by_rsa_sha256-cert.pub", "subject_ed25519.pub", "ca_rsa.pub", "rsa-sha2-256");
        yield return () => ("user_rsa_by_p256-cert.pub", "subject_rsa.pub", "ca_p256.pub", "ecdsa-sha2-nistp256");
        yield return () => ("user_p256_by_p384-cert.pub", "subject_p256.pub", "ca_p384.pub", "ecdsa-sha2-nistp384");
        yield return () => ("user_p384_by_p521-cert.pub", "subject_p384.pub", "ca_p521.pub", "ecdsa-sha2-nistp521");
        yield return () => ("user_p521_by_ed25519-cert.pub", "subject_p521.pub", "ca_ed25519.pub", "ssh-ed25519");
    }


    [Test]
    [MethodDataSource(nameof(UserCertificates))]
    public async Task Parse_SshKeygenUserCertificate_ExposesEveryField(string certificateFile, string subjectFile, string caFile, string signatureAlgorithm)
    {
        var subject = SshPublicKey.Parse(TestData.ReadLine(subjectFile));
        var ca = SshPublicKey.Parse(TestData.ReadLine(caFile));

        using var certificate = SshCertificate.Parse(TestData.ReadLine(certificateFile));

        await Assert.That(certificate.KeyType).IsEqualTo(subject.KeyType + "-cert-v01@openssh.com");
        await Assert.That(certificate.CertificateType).IsEqualTo(SshCertificateType.User);
        await Assert.That(certificate.KeyId).IsEqualTo("alice@example");
        await Assert.That(certificate.Serial).IsEqualTo(42ul);
        await Assert.That(certificate.Principals).IsEquivalentTo(["alice", "bob"], CollectionOrdering.Matching);
        await Assert.That(certificate.NotBefore).IsEqualTo(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        await Assert.That(certificate.NotAfter).IsEqualTo(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero));
        await Assert.That(certificate.CriticalOptions).IsEquivalentTo(new Dictionary<string, string?> {
            ["force-command"] = "/bin/true",
            ["source-address"] = "10.0.0.0/8",
            ["verify-required"] = null
        });
        await Assert.That(certificate.Extensions).IsEquivalentTo(new Dictionary<string, string?> {
            ["custom@example.com"] = "value",
            ["permit-X11-forwarding"] = null,
            ["permit-pty"] = null
        });
        await Assert.That(certificate.PublicKey.Blob.ToArray()).IsEquivalentTo(subject.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(certificate.CertificateAuthority.Blob.ToArray()).IsEquivalentTo(ca.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(certificate.SignatureAlgorithm).IsEqualTo(signatureAlgorithm);
        await Assert.That(certificate.Comment).IsEqualTo(subject.Comment);
        await Assert.That(certificate.Key).IsNull();
    }


    [Test]
    [MethodDataSource(nameof(UserCertificates))]
    public async Task VerifySignature_SshKeygenUserCertificate_VerifiesAgainstItsCaOnly(string certificateFile, string subjectFile, string caFile, string signatureAlgorithm)
    {
        var ca = SshPublicKey.Parse(TestData.ReadLine(caFile));
        var otherCa = SshPublicKey.Parse(TestData.ReadLine(caFile == "ca_ed25519.pub" ? "ca_rsa.pub" : "ca_ed25519.pub"));

        using var certificate = SshCertificate.Parse(TestData.ReadLine(certificateFile));

        await Assert.That(certificate.VerifySignature(ca)).IsTrue();
        await Assert.That(certificate.VerifySignature(otherCa)).IsFalse();
    }


    [Test]
    public async Task Parse_SshKeygenHostCertificateValidForever_ExposesEveryField()
    {
        var subject = SshPublicKey.Parse(TestData.ReadLine("subject_p256.pub"));
        var ca = SshPublicKey.Parse(TestData.ReadLine("ca_ed25519.pub"));

        using var certificate = SshCertificate.Parse(TestData.ReadLine("host_p256_by_ed25519-cert.pub"));

        await Assert.That(certificate.CertificateType).IsEqualTo(SshCertificateType.Host);
        await Assert.That(certificate.KeyId).IsEqualTo("host key");
        await Assert.That(certificate.Serial).IsEqualTo(0ul);
        await Assert.That(certificate.Principals).IsEquivalentTo(["host.example"], CollectionOrdering.Matching);
        await Assert.That(certificate.NotBefore).IsNull();
        await Assert.That(certificate.NotAfter).IsNull();
        await Assert.That(certificate.CriticalOptions).IsEmpty();
        await Assert.That(certificate.Extensions).IsEmpty();
        await Assert.That(certificate.PublicKey.Blob.ToArray()).IsEquivalentTo(subject.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(certificate.VerifySignature(ca)).IsTrue();
    }


    [Test]
    public async Task Parse_SshRsaSha1Signature_ParsesButDoesNotVerify()
    {
        var ca = SshPublicKey.Parse(TestData.ReadLine("ca_rsa.pub"));

        using var certificate = SshCertificate.Parse(TestData.ReadLine("user_ed25519_by_rsa_sha1-cert.pub"));

        await Assert.That(certificate.SignatureAlgorithm).IsEqualTo("ssh-rsa");
        await Assert.That(certificate.VerifySignature(ca)).IsFalse();
        //The signature itself is sound, so the refusal is of SHA-1 and not of a corrupt fixture
        await Assert.That(VerifyRsaSha1(ca, CertificateFields.Decode(certificate))).IsTrue();
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task Load_BuilderCertificate_RoundTripsAndVerifies(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var ca = create();
        var notBefore = new DateTimeOffset(2026, 3, 4, 5, 6, 7, TimeSpan.Zero);
        var notAfter = new DateTimeOffset(2026, 9, 8, 7, 6, 5, TimeSpan.Zero);
        using var created = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetKeyAlgorithm(KeyAlgorithm.ECDsa())
            .SetCertificateType(SshCertificateType.Host)
            .SetKeyId("round trip")
            .SetSerial(UInt64.MaxValue)
            .AddPrincipals("b.example", "a.example")
            .SetNotBefore(notBefore)
            .SetNotAfter(notAfter)
            .SetForceCommand("echo hi")
            .SetVerifyRequired()
            .AddExtension("zz@example.com", "")
            .AddExtension(SshCertificateExtensions.PermitPty)
            .Create();

        using var loaded = SshCertificate.Load(created.RawData.Span);
        using var parsed = SshCertificate.Parse(created.ToString());

        await Assert.That(loaded.RawData.ToArray()).IsEquivalentTo(created.RawData.ToArray(), CollectionOrdering.Matching);
        await Assert.That(parsed.ToString()).IsEqualTo(created.ToString());
        await Assert.That(loaded.KeyType).IsEqualTo("ecdsa-sha2-nistp384-cert-v01@openssh.com");
        await Assert.That(loaded.CertificateType).IsEqualTo(SshCertificateType.Host);
        await Assert.That(loaded.KeyId).IsEqualTo("round trip");
        await Assert.That(loaded.Serial).IsEqualTo(UInt64.MaxValue);
        await Assert.That(loaded.Principals).IsEquivalentTo(["b.example", "a.example"], CollectionOrdering.Matching);
        await Assert.That(loaded.NotBefore).IsEqualTo(notBefore);
        await Assert.That(loaded.NotAfter).IsEqualTo(notAfter);
        await Assert.That(loaded.CriticalOptions).IsEquivalentTo(new Dictionary<string, string?> { ["force-command"] = "echo hi", ["verify-required"] = null });
        await Assert.That(loaded.Extensions).IsEquivalentTo(new Dictionary<string, string?> { ["permit-pty"] = null, ["zz@example.com"] = "" });
        await Assert.That(loaded.PublicKey.Blob.ToArray()).IsEquivalentTo(created.Key!.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(loaded.CertificateAuthority.Blob.ToArray()).IsEquivalentTo(ca.PublicKey.Blob.ToArray(), CollectionOrdering.Matching);
        await Assert.That(loaded.SignatureAlgorithm).IsEqualTo(signatureFormat);
        await Assert.That(loaded.VerifySignature(ca.PublicKey)).IsTrue();
        await Assert.That(loaded.Comment).IsNull();
        await Assert.That(loaded.Key).IsNull();
    }


    [Test]
    public async Task Parse_LineWithoutComment_HasNoComment()
    {
        var line = String.Join(' ', TestData.ReadLine("host_p256_by_ed25519-cert.pub").Split(' ')[..2]);

        var certificate = SshCertificate.Parse(line);

        await Assert.That(certificate.Comment).IsNull();
        await Assert.That(certificate.ToString()).IsEqualTo(line);
    }


    [Test]
    [MethodDataSource(nameof(UserCertificates))]
    public async Task VerifySignature_AnySingleFlippedByte_FailsOrIsRefused(string certificateFile, string subjectFile, string caFile, string signatureAlgorithm)
    {
        var ca = SshPublicKey.Parse(TestData.ReadLine(caFile));
        using var original = SshCertificate.Parse(TestData.ReadLine(certificateFile));
        var rawData = original.RawData.ToArray();

        var failures = new List<string>();
        for (var i = 0; i < rawData.Length; i++) {
            var tampered = rawData.ToArray();
            tampered[i] ^= 0x01;
            try {
                using var certificate = SshCertificate.Load(tampered);
                if (certificate.VerifySignature(ca)) {
                    failures.Add($"byte {i} verified");
                }
            } catch (Exception ex) when (ex is FormatException or NotSupportedException) {
                //Refused as malformed, which is as good as a failed verification
            } catch (Exception ex) {
                failures.Add($"byte {i} threw {ex.GetType().Name}: {ex.Message}");
            }
        }

        await Assert.That(failures).IsEmpty();
    }


    [Test]
    [MethodDataSource(nameof(UserCertificates))]
    public async Task Load_TruncatedAnywhere_ThrowsFormatException(string certificateFile, string subjectFile, string caFile, string signatureAlgorithm)
    {
        using var original = SshCertificate.Parse(TestData.ReadLine(certificateFile));
        var rawData = original.RawData.ToArray();

        var failures = new List<string>();
        for (var length = 0; length < rawData.Length; length++) {
            try {
                SshCertificate.Load(rawData.AsSpan(0, length));
                failures.Add($"length {length} loaded");
            } catch (FormatException) {
            } catch (Exception ex) {
                failures.Add($"length {length} threw {ex.GetType().Name}: {ex.Message}");
            }
        }

        await Assert.That(failures).IsEmpty();
    }


    [Test]
    public async Task Load_TrailingData_ThrowsFormatException()
    {
        using var original = SshCertificate.Parse(TestData.ReadLine("host_p256_by_ed25519-cert.pub"));

        await Assert.That(() => SshCertificate.Load([..original.RawData.Span, 0])).Throws<FormatException>();
    }


    [Test]
    [Arguments(0u)]
    [Arguments(3u)]
    public async Task Load_UnknownCertificateType_ThrowsFormatException(uint type)
        => await Assert.That(() => SshCertificate.Load(Craft(type: type))).Throws<FormatException>();


    [Test]
    public async Task Load_CraftedCertificate_ParsesAndVerifies()
    {
        //Proves the crafting helper makes a valid certificate, so each refusal below is of the one fault it adds
        using var certificate = SshCertificate.Load(Craft(criticalOptions: [("a", null), ("b", "x")]));

        await Assert.That(certificate.CriticalOptions).IsEquivalentTo(new Dictionary<string, string?> { ["a"] = null, ["b"] = "x" });
        await Assert.That(certificate.VerifySignature(Ca.PublicKey)).IsTrue();
    }


    [Test]
    public async Task VerifySignature_SignedByTheKeyButNamingAnotherCa_ReturnsFalse()
    {
        using var certificate = SshCertificate.Load(Craft(namedCa: Subject.PublicKey));

        await Assert.That(certificate.VerifySignature(Ca.PublicKey)).IsFalse();
    }


    [Test]
    public async Task Load_CriticalOptionsOutOfOrder_ThrowsFormatException()
        => await Assert.That(() => SshCertificate.Load(Craft(criticalOptions: [("b", null), ("a", null)]))).Throws<FormatException>();


    [Test]
    public async Task Load_ExtensionsOutOfOrder_ThrowsFormatException()
        => await Assert.That(() => SshCertificate.Load(Craft(extensions: [("permit-pty", null), ("permit-X11-forwarding", null)]))).Throws<FormatException>();


    [Test]
    public async Task Load_DuplicateCriticalOption_ThrowsFormatException()
        => await Assert.That(() => SshCertificate.Load(Craft(criticalOptions: [("a", null), ("a", null)]))).Throws<FormatException>();


    [Test]
    public async Task Load_DuplicateExtension_ThrowsFormatException()
        => await Assert.That(() => SshCertificate.Load(Craft(extensions: [("a", "x"), ("a", "x")]))).Throws<FormatException>();


    [Test]
    public async Task Load_OptionsSortedByUtf8Bytes_Parses()
    {
        //By UTF-8 bytes U+FF5E (EF BD 9E) sorts before U+1F600 (F0 9F 98 80); by UTF-16 code units (FF5E, D83D) it sorts after
        using var certificate = SshCertificate.Load(Craft(extensions: [("～", null), ("\U0001F600", null)]));

        await Assert.That(certificate.Extensions.Keys).IsEquivalentTo(["～", "\U0001F600"]);
    }


    [Test]
    public async Task Load_OptionDataNotASingleString_ThrowsFormatException()
    {
        var data = new SshWriter();
        data.WriteString("one");
        data.WriteString("two");

        await Assert.That(() => SshCertificate.Load(Craft(rawCriticalOptions: PackOption("a", data.GetBytes())))).Throws<FormatException>();
    }


    [Test]
    public async Task Load_ValidityBeyondDateTimeOffset_ReadsAsMaxValue()
    {
        using var certificate = SshCertificate.Load(Craft(validAfter: 1ul << 63, validBefore: UInt64.MaxValue - 1));

        await Assert.That(certificate.NotBefore).IsEqualTo(DateTimeOffset.MaxValue);
        await Assert.That(certificate.NotAfter).IsEqualTo(DateTimeOffset.MaxValue);
    }


    [Test]
    public async Task Parse_PlainPublicKeyLine_ThrowsNotSupportedException()
        => await Assert.That(() => SshCertificate.Parse(TestData.ReadLine("ca_ed25519.pub"))).Throws<NotSupportedException>();


    [Test]
    public async Task Parse_LineTypeDiffersFromCertificate_ThrowsFormatException()
    {
        var parts = TestData.ReadLine("host_p256_by_ed25519-cert.pub").Split(' ');

        await Assert.That(() => SshCertificate.Parse($"ssh-ed25519-cert-v01@openssh.com {parts[1]}")).Throws<FormatException>();
    }


    [Test]
    [Arguments("")]
    [Arguments("ssh-ed25519-cert-v01@openssh.com")]
    [Arguments("ssh-ed25519-cert-v01@openssh.com not*base64")]
    public async Task Parse_MalformedLine_ThrowsFormatException(string line)
        => await Assert.That(() => SshCertificate.Parse(line)).Throws<FormatException>();


    private static readonly SshKey Ca = SshKey.CreateEd25519();
    private static readonly SshKey Subject = SshKey.CreateEd25519();


    /// <summary>Writes a certificate field by field, as <c>PROTOCOL.certkeys</c> lays it out, and signs it with <see cref="Ca"/>.</summary>
    private static byte[] Craft(
        uint type = 1,
        ulong validAfter = 0,
        ulong validBefore = UInt64.MaxValue,
        (string Name, string? Value)[]? criticalOptions = null,
        (string Name, string? Value)[]? extensions = null,
        byte[]? rawCriticalOptions = null,
        SshPublicKey? namedCa = null)
    {
        var writer = new SshWriter();
        writer.WriteString("ssh-ed25519-cert-v01@openssh.com");
        writer.WriteString(new byte[32]);
        writer.WriteRaw(Subject.PublicKey.Blob.Span[(4 + "ssh-ed25519".Length)..]);
        writer.WriteUInt64(1);
        writer.WriteUInt32(type);
        writer.WriteString("crafted");
        writer.WriteString(ReadOnlySpan<byte>.Empty);
        writer.WriteUInt64(validAfter);
        writer.WriteUInt64(validBefore);
        writer.WriteString(rawCriticalOptions ?? PackOptions(criticalOptions ?? []));
        writer.WriteString(PackOptions(extensions ?? []));
        writer.WriteString(ReadOnlySpan<byte>.Empty);
        writer.WriteString((namedCa ?? Ca.PublicKey).Blob.Span);
        writer.WriteString(Ca.Sign(writer.GetBytes()));
        return writer.GetBytes();
    }


    /// <summary>Packs options in the order given, which is what lets a test put them out of order.</summary>
    private static byte[] PackOptions((string Name, string? Value)[] options)
        => options.SelectMany(option => {
            var data = new SshWriter();
            if (option.Value != null) {
                data.WriteString(option.Value);
            }
            return PackOption(option.Name, data.GetBytes());
        }).ToArray();


    private static byte[] PackOption(string name, byte[] data)
    {
        var writer = new SshWriter();
        writer.WriteString(name);
        writer.WriteString(data);
        return writer.GetBytes();
    }


    private static bool VerifyRsaSha1(SshPublicKey ca, CertificateFields fields)
    {
        var key = new SshReader(ca.Blob.Span);
        key.ReadString();
        var exponent = key.ReadMPInt().ToByteArray(isUnsigned: true, isBigEndian: true);
        var modulus = key.ReadMPInt().ToByteArray(isUnsigned: true, isBigEndian: true);

        var signature = new SshReader(fields.Signature);
        signature.ReadString();
        var value = signature.ReadString().ToArray();

        using var rsa = System.Security.Cryptography.RSA.Create();
        rsa.ImportParameters(new System.Security.Cryptography.RSAParameters { Exponent = exponent, Modulus = modulus });
        return rsa.VerifyData(fields.SignedData, value, System.Security.Cryptography.HashAlgorithmName.SHA1, System.Security.Cryptography.RSASignaturePadding.Pkcs1);
    }
}
