using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;


namespace FluentCertificates;

/// <summary>
/// Signing with keys held in a TPM, through OpenSSL's <c>tpm2</c> provider.
/// </summary>
/// <remarks>
/// Each test needs the handle of a persistent signing key, named by <c>FLUENTCERT_TPM_RSA_HANDLE</c> or
/// <c>FLUENTCERT_TPM_ECDSA_HANDLE</c>, and reports as skipped without one. <c>FLUENTCERT_REQUIRE_TPM=1</c> stops the
/// skipping, so that the CI job meant to cover TPM keys fails when it cannot. <c>.github/scripts/start-swtpm.sh</c>
/// sets all three up against a software TPM.
/// </remarks>
[SupportedOSPlatform("linux")]
public class TpmKeyTests
{
    public enum TpmKeyType { Rsa, ECDsa }


    [Test]
    [Arguments(TpmKeyType.Rsa)]
    [Arguments(TpmKeyType.ECDsa)]
    public async Task Create_SelfSignedWithATpmKey_CertifiesThatKey(TpmKeyType type)
    {
        using var key = OpenTpmKey(type);

        using var cert = CreateCA(key, type);

        await Assert.That(cert.HasPrivateKey).IsTrue();
        await Assert.That(cert.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(key.ExportSubjectPublicKeyInfo())).IsTrue();
        await Assert.That(cert.IsIssuedBy(cert, true)).IsTrue();
    }


    [Test]
    [Arguments(TpmKeyType.Rsa)]
    [Arguments(TpmKeyType.ECDsa)]
    public async Task Create_IssuedByATpmHeldCA_VerifiesAgainstIt(TpmKeyType type)
    {
        using var key = OpenTpmKey(type);
        using var ca = CreateCA(key, type);

        using var leaf = new CertificateBuilder()
            .SetSubject("CN=TPM Issued Leaf")
            .SetNotAfter(DateTimeOffset.UtcNow.AddHours(1))
            .SetHashAlgorithm(GetHashAlgorithmFor(type))
            .SetIssuer(ca)
            .Create();

        await Assert.That(leaf.IsIssuedBy(ca, true)).IsTrue();
    }


    [Test]
    [Arguments(TpmKeyType.Rsa)]
    [Arguments(TpmKeyType.ECDsa)]
    public async Task Create_KeyStorageFlagsOnALeafFromATpmHeldCA_AreApplied(TpmKeyType type)
    {
        using var key = OpenTpmKey(type);
        using var ca = CreateCA(key, type);

        using var leaf = new CertificateBuilder()
            .SetSubject("CN=TPM Issued Leaf With Flags")
            .SetNotAfter(DateTimeOffset.UtcNow.AddHours(1))
            .SetHashAlgorithm(GetHashAlgorithmFor(type))
            .SetIssuer(ca)
            .SetKeyStorageFlags(X509KeyStorageFlags.Exportable)
            .Create();

        await Assert.That(leaf.HasPrivateKey).IsTrue();
    }


    [Test]
    [Arguments(TpmKeyType.Rsa)]
    [Arguments(TpmKeyType.ECDsa)]
    public async Task CreateCertificateSigningRequest_WithATpmKey_IsSignedByIt(TpmKeyType type)
    {
        using var key = OpenTpmKey(type);

        var csr = new CertificateBuilder()
            .SetSubject("CN=TPM Request")
            .SetKeyPair(key)
            .SetHashAlgorithm(GetHashAlgorithmFor(type))
            .CreateCertificateSigningRequest();

        //Loading checks the request's signature against the public key inside it
        var loaded = CertificateRequest.LoadSigningRequest(csr.CertificateRequest.CreateSigningRequest(csr.SignatureGenerator!), GetHashAlgorithmFor(type),
            signerSignaturePadding: RSASignaturePadding.Pkcs1);

        await Assert.That(loaded.PublicKey.ExportSubjectPublicKeyInfo().SequenceEqual(key.ExportSubjectPublicKeyInfo())).IsTrue();
    }


    [Test]
    [Arguments(TpmKeyType.Rsa)]
    [Arguments(TpmKeyType.ECDsa)]
    public async Task CreateCrl_IssuedByATpmHeldCA_VerifiesAgainstIt(TpmKeyType type)
    {
        using var key = OpenTpmKey(type);
        using var ca = CreateCA(key, type);

        var crl = new X509CrlBuilder()
            .SetIssuer(ca)
            .SetHashAlgorithm(GetHashAlgorithmFor(type))
            .SetCrlNumber(1)
            .SetNextUpdate(DateTimeOffset.UtcNow.AddDays(1))
            .Create();

        await Assert.That(crl.VerifySignature(ca)).IsTrue();
    }


    [Test]
    [Arguments(TpmKeyType.Rsa)]
    [Arguments(TpmKeyType.ECDsa)]
    public async Task Create_KeyStorageFlagsWithATpmKey_ThrowsNamingSetKeyStorageFlags(TpmKeyType type)
    {
        using var key = OpenTpmKey(type);
        var builder = new CertificateBuilder()
            .SetSubject("CN=TPM Storage Flags")
            .SetKeyPair(key)
            .SetHashAlgorithm(GetHashAlgorithmFor(type))
            .SetKeyStorageFlags(X509KeyStorageFlags.Exportable);

        await Assert.That(() => builder.Create())
            .Throws<CryptographicException>()
            .WithMessageContaining(nameof(CertificateBuilder.SetKeyStorageFlags));
    }


    private static X509Certificate2 CreateCA(AsymmetricAlgorithm key, TpmKeyType type)
        => new CertificateBuilder()
            .SetUsage(CertificateUsage.CA)
            .SetSubject("CN=TPM CA")
            .SetNotAfter(DateTimeOffset.UtcNow.AddDays(1))
            .SetKeyPair(key)
            .SetHashAlgorithm(GetHashAlgorithmFor(type))
            .Create();


    //tpm2-openssl signs a bare digest as SHA-256, and .NET hands ECDSA nothing but the digest
    private static HashAlgorithmName GetHashAlgorithmFor(TpmKeyType type)
        => type == TpmKeyType.ECDsa ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;


    private static AsymmetricAlgorithm OpenTpmKey(TpmKeyType type)
    {
        var variable = type == TpmKeyType.Rsa ? "FLUENTCERT_TPM_RSA_HANDLE" : "FLUENTCERT_TPM_ECDSA_HANDLE";
        var handle = Environment.GetEnvironmentVariable(variable);
        var required = Environment.GetEnvironmentVariable("FLUENTCERT_REQUIRE_TPM") == "1";
        Skip.When(String.IsNullOrEmpty(handle) && !required, $"{variable} names no TPM key");

#if NET9_0_OR_GREATER
        using var pkey = SafeEvpPKeyHandle.OpenKeyFromProvider("tpm2", $"handle:{handle}");
        return type == TpmKeyType.Rsa ? new RSAOpenSsl(pkey) : new ECDsaOpenSsl(pkey);
#else
        Skip.When(!required, "Opening a key from an OpenSSL provider needs .NET 9");
        throw new PlatformNotSupportedException("FLUENTCERT_REQUIRE_TPM is set, but opening a TPM key needs .NET 9");
#endif
    }
}
