using System.Security.Cryptography;
using TUnit.Assertions.Enums;


namespace FluentCertificates;

public class CertificateKeySigningTests
{
    [Test]
    public async Task EcdsaKey_InteroperatesWithDotNet_OnTheDefaults()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var key = new CertificateKey(ecdsa);

        var ours = key.SignData(Data);
        var theirs = ecdsa.SignData(Data, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        await Assert.That(ecdsa.VerifyData(Data, ours, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)).IsTrue();
        await Assert.That(key.VerifyData(Data, theirs)).IsTrue();
    }


    [Test]
    public async Task RsaKey_InteroperatesWithDotNet_WithBothPaddings()
    {
        var rsa = RSA.Create(2048);
        using var key = new CertificateKey(rsa);

        //PKCS#1 v1.5 is the default, and deterministic, so the two signatures are identical
        await Assert
            .That(key.SignData(Data))
            .IsEquivalentTo(rsa.SignData(Data, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1), CollectionOrdering.Matching);
        await Assert.That(key.VerifyData(Data, rsa.SignData(Data, HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1))).IsTrue();

        var pss = key.SignData(Data, padding: RSASignaturePadding.Pss);
        await Assert.That(rsa.VerifyData(Data, pss, HashAlgorithmName.SHA384, RSASignaturePadding.Pss)).IsTrue();

        var theirPss = rsa.SignData(Data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss);
        await Assert.That(key.VerifyData(Data, theirPss, padding: RSASignaturePadding.Pss)).IsTrue();
    }


    [Test]
    public async Task NamedHashAndFormat_AreUsed()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var key = new CertificateKey(ecdsa);
        const DSASignatureFormat der = DSASignatureFormat.Rfc3279DerSequence;

        var ours = key.SignData(Data, HashAlgorithmName.SHA256, signatureFormat: der);

        await Assert.That(ecdsa.VerifyData(Data, ours, HashAlgorithmName.SHA256, der)).IsTrue();
        await Assert.That(key.VerifyData(Data, ecdsa.SignData(Data, HashAlgorithmName.SHA256, der), HashAlgorithmName.SHA256, signatureFormat: der)).IsTrue();
    }


    [Test]
    public async Task WrongOrMalformedSignature_DoesNotVerify()
    {
        using var ecdsa = new CertificateKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
        using var rsa = new CertificateKey(RSA.Create(2048));

        foreach (var key in new[] { ecdsa, rsa }) {
            var signature = key.SignData(Data);
            await Assert.That(key.VerifyData("other data"u8.ToArray(), signature)).IsFalse();
            await Assert.That(key.VerifyData(Data, [])).IsFalse();
            await Assert.That(key.VerifyData(Data, new byte[7])).IsFalse();
            await Assert.That(key.VerifyData(Data, [.. signature, 0])).IsFalse();
        }

        await Assert.That(ecdsa.VerifyData(Data, new byte[7], signatureFormat: DSASignatureFormat.Rfc3279DerSequence)).IsFalse();
    }


    [Test]
    public async Task PublicKey_Verifies_ButCannotSign()
    {
        var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rsa = RSA.Create(2048);
        using var ecdsaKey = new CertificateKey(ecdsa);
        using var rsaKey = new CertificateKey(rsa);
        var publicEcdsa = ECDsa.Create();
        publicEcdsa.ImportSubjectPublicKeyInfo(ecdsa.ExportSubjectPublicKeyInfo(), out _);
        var publicRsa = RSA.Create();
        publicRsa.ImportSubjectPublicKeyInfo(rsa.ExportSubjectPublicKeyInfo(), out _);
        using var publicEcdsaKey = new CertificateKey(publicEcdsa);
        using var publicRsaKey = new CertificateKey(publicRsa);

        await Assert.That(publicEcdsaKey.VerifyData(Data, ecdsaKey.SignData(Data))).IsTrue();
        await Assert.That(publicRsaKey.VerifyData(Data, rsaKey.SignData(Data))).IsTrue();
        await Assert.That(() => publicEcdsaKey.SignData(Data)).Throws<CryptographicException>();
        await Assert.That(() => publicRsaKey.SignData(Data)).Throws<CryptographicException>();
    }


    [Test]
    public async Task ChoiceTheFamilyLacks_IsRefused()
    {
        using var ecdsa = new CertificateKey(ECDsa.Create(ECCurve.NamedCurves.nistP256));
        using var rsa = new CertificateKey(RSA.Create(2048));

        await AssertRefused(() => ecdsa.SignData(Data, padding: RSASignaturePadding.Pkcs1), "padding");
        await AssertRefused(() => ecdsa.VerifyData(Data, [], padding: RSASignaturePadding.Pkcs1), "padding");
        await AssertRefused(() => rsa.SignData(Data, signatureFormat: DSASignatureFormat.IeeeP1363FixedFieldConcatenation), "signatureFormat");
        await AssertRefused(() => rsa.VerifyData(Data, [], signatureFormat: DSASignatureFormat.Rfc3279DerSequence), "signatureFormat");
    }


    [Test]
    public async Task FamilyThatDoesNotSign_IsRefused_ByBothMethods()
    {
        using var ecdh = new CertificateKey(ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256));
#pragma warning disable CS0618 // Type or member is obsolete
        using var dsa = new CertificateKey(DSA.Create(2048));
#pragma warning restore CS0618

        foreach (var key in new[] { ecdh, dsa }) {
            await Assert.That(() => key.SignData(Data)).Throws<NotSupportedException>();
            await Assert.That(() => key.VerifyData(Data, [])).Throws<NotSupportedException>();
            //The key is the problem, whatever else was asked for
            await Assert.That(() => key.SignData(Data, padding: RSASignaturePadding.Pss)).Throws<NotSupportedException>();
        }
    }


    private static async Task AssertRefused(Action action, string parameter)
    {
        var ex = await Assert.That(action).Throws<ArgumentException>();
        await Assert.That(ex!.ParamName).IsEqualTo(parameter);
    }


#if NET10_0_OR_GREATER
#pragma warning disable FLUENTCERT001, SYSLIB5006 // Exercising the experimental post-quantum surface is the point here
    [Test]
    public async Task MLDsaKey_InteroperatesWithDotNet()
    {
        foreach (var algorithm in new[] { KeyAlgorithm.MLDsa65, KeyAlgorithm.MLDsa87 }) {
            PostQuantumGate.SkipUnlessSupported(algorithm);
            var dotnet = MLDsa.GenerateKey(algorithm == KeyAlgorithm.MLDsa65 ? MLDsaAlgorithm.MLDsa65 : MLDsaAlgorithm.MLDsa87);
            using var key = new CertificateKey(dotnet);
            using var publicOnly = new CertificateKey(MLDsa.ImportSubjectPublicKeyInfo(dotnet.ExportSubjectPublicKeyInfo()));

            var ours = key.SignData(Data);

            await Assert.That(dotnet.VerifyData(Data, ours)).IsTrue();
            await AssertPostQuantumBehaviour(key, publicOnly, dotnet.SignData(Data));
        }
    }


    [Test]
    public async Task SlhDsaKey_InteroperatesWithDotNet()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.SlhDsaSha2_128f);
        var dotnet = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128f);
        using var key = new CertificateKey(dotnet);
        using var publicOnly = new CertificateKey(SlhDsa.ImportSubjectPublicKeyInfo(dotnet.ExportSubjectPublicKeyInfo()));

        await Assert.That(dotnet.VerifyData(Data, key.SignData(Data))).IsTrue();
        await AssertPostQuantumBehaviour(key, publicOnly, dotnet.SignData(Data));
    }


    [Test]
    public async Task CompositeMLDsaKey_InteroperatesWithDotNet()
    {
        var algorithm = CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256;
        //No certificate can use a composite key yet, so this asks whether the key itself works
        if (!CompositeMLDsa.IsAlgorithmSupported(algorithm)) {
            Skip.Test($"{algorithm.Name} is not available on this runtime or platform");
        }
        var dotnet = CompositeMLDsa.GenerateKey(algorithm);
        using var key = new CertificateKey(dotnet);
        using var publicOnly = new CertificateKey(CompositeMLDsa.ImportSubjectPublicKeyInfo(dotnet.ExportSubjectPublicKeyInfo()));

        await Assert.That(dotnet.VerifyData(Data, key.SignData(Data))).IsTrue();
        await AssertPostQuantumBehaviour(key, publicOnly, dotnet.SignData(Data));
    }


    [Test]
    public async Task MLKemKey_IsRefused_ByBothMethods()
    {
        PostQuantumGate.SkipUnlessSupported(KeyAlgorithm.MLKem768);
        using var key = new CertificateKey(MLKem.GenerateKey(MLKemAlgorithm.MLKem768));

        await Assert.That(() => key.SignData(Data)).Throws<NotSupportedException>();
        await Assert.That(() => key.VerifyData(Data, [])).Throws<NotSupportedException>();
    }


    private static async Task AssertPostQuantumBehaviour(CertificateKey key, CertificateKey publicOnly, byte[] theirs)
    {
        await Assert.That(key.VerifyData(Data, theirs)).IsTrue();
        await Assert.That(publicOnly.VerifyData(Data, theirs)).IsTrue();
        await Assert.That(() => publicOnly.SignData(Data)).Throws<CryptographicException>();

        await Assert.That(key.VerifyData("other data"u8.ToArray(), theirs)).IsFalse();
        await Assert.That(key.VerifyData(Data, [])).IsFalse();
        await Assert.That(key.VerifyData(Data, new byte[7])).IsFalse();
        await Assert.That(key.VerifyData(Data, [.. theirs, 0])).IsFalse();

        await AssertRefused(() => key.SignData(Data, HashAlgorithmName.SHA384), "hashAlgorithm");
        await AssertRefused(() => key.VerifyData(Data, theirs, padding: RSASignaturePadding.Pkcs1), "padding");
        await AssertRefused(() => key.SignData(Data, signatureFormat: DSASignatureFormat.IeeeP1363FixedFieldConcatenation), "signatureFormat");
    }
#pragma warning restore FLUENTCERT001, SYSLIB5006
#endif


    private static readonly byte[] Data = "data to be signed"u8.ToArray();
}
