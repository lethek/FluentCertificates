using System.Security.Cryptography;

using TUnit.Assertions.Enums;

namespace FluentCertificates;

/// <summary>
/// Checks certificates from <see cref="SshCertificateBuilder"/> against <c>ssh-keygen -L</c>, which also
/// verifies the CA's signature when it loads a certificate.
/// </summary>
[SkipUnlessSshKeygenAvailable]
public class SshCertificateInteropTests
{
    public static IEnumerable<Func<(string SubjectKeyType, Func<SshKey> Subject, string CaSignatureFormat, Func<SshKey> Ca)>> SubjectAndCaKeys()
    {
        foreach (var subject in SshKeyTests.Keys().Select(data => data()))
        foreach (var ca in SshKeyTests.Keys().Select(data => data())) {
            yield return () => (subject.KeyType, subject.Create, ca.SignatureFormat, ca.Create);
        }
    }


    [Test]
    [MethodDataSource(nameof(SubjectAndCaKeys))]
    public async Task SshKeygen_ListsEveryFieldOfAUserCertificate(string subjectKeyType, Func<SshKey> createSubject, string caSignatureFormat, Func<SshKey> createCa)
    {
        using var subject = createSubject();
        using var ca = createCa();
        var notBefore = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        var notAfter = new DateTimeOffset(2027, 6, 30, 12, 34, 56, TimeSpan.Zero);

        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetPublicKey(subject.PublicKey)
            .SetKeyId("interop key")
            .SetSerial(1234567890123)
            .AddPrincipals("alice", "bob")
            .SetNotBefore(notBefore)
            .SetNotAfter(notAfter)
            .SetForceCommand("/bin/true")
            .SetSourceAddresses("10.0.0.0/8", "::1")
            .SetVerifyRequired()
            .AddExtensions(SshCertificateExtensions.PermitPty, SshCertificateExtensions.PermitX11Forwarding)
            .Create();

        var listing = await ListAsync(certificate);

        await Assert.That(listing).Contains($"Type: {subjectKeyType}-cert-v01@openssh.com user certificate");
        await Assert.That(listing).Contains($"Public key: {GetLabel(subject.PublicKey)}-CERT {subject.PublicKey.GetFingerprint()}");
        await Assert.That(listing).Contains($"Signing CA: {GetLabel(ca.PublicKey)} {ca.PublicKey.GetFingerprint()} (using {caSignatureFormat})");
        await Assert.That(listing).Contains("Key ID: \"interop key\"");
        await Assert.That(listing).Contains("Serial: 1234567890123");
        await Assert.That(listing).Contains($"Valid: from {FormatLocal(notBefore)} to {FormatLocal(notAfter)}");
        await Assert.That(GetSection(listing, "Principals")).IsEquivalentTo(["alice", "bob"], CollectionOrdering.Matching);
        await Assert.That(GetSection(listing, "Critical Options")).IsEquivalentTo(["force-command /bin/true", "source-address 10.0.0.0/8,::1", "verify-required"], CollectionOrdering.Matching);
        await Assert.That(GetSection(listing, "Extensions")).IsEquivalentTo(["permit-X11-forwarding", "permit-pty"], CollectionOrdering.Matching);
    }


    [Test]
    public async Task SshKeygen_ListsAHostCertificateValidForever()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetCertificateType(SshCertificateType.Host)
            .AddPrincipal("server.example.com")
            .SetValidForever()
            .Create();

        var listing = await ListAsync(certificate);

        await Assert.That(listing).Contains("Type: ecdsa-sha2-nistp384-cert-v01@openssh.com host certificate");
        await Assert.That(listing).Contains("Valid: forever");
        await Assert.That(GetSection(listing, "Principals")).IsEquivalentTo(["server.example.com"]);
        await Assert.That(listing).Contains("Critical Options: (none)");
        await Assert.That(listing).Contains("Extensions: (none)");
    }


    [Test]
    public async Task SshKeygen_ListsArbitraryOptionsAsItWritesThemItself()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .AddCriticalOption("crit@example.com", "cv")
            .AddExtension("custom@example.com", "val")
            .AddExtension("flag@example.com")
            .Create();

        var listing = await ListAsync(certificate);

        //The hex is an SSH string holding the value, which is how ssh-keygen -O critical:name=value encodes it
        await Assert.That(GetSection(listing, "Critical Options")).IsEquivalentTo(["crit@example.com UNKNOWN OPTION: 000000026376 (len 6)"]);
        await Assert.That(GetSection(listing, "Extensions")).IsEquivalentTo([
            "custom@example.com UNKNOWN OPTION: 0000000376616c (len 7)",
            "flag@example.com UNKNOWN FLAG OPTION"
        ], CollectionOrdering.Matching);
    }


    [Test]
    public async Task SshKeygen_ListsAnRsaSha256Signature()
    {
        using var ca = SshKey.Create(SshKeyAlgorithm.RSA(2048));
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(ca)
            .SetRsaHashAlgorithm(HashAlgorithmName.SHA256)
            .Create();

        await Assert.That(await ListAsync(certificate)).Contains("(using rsa-sha2-256)");
    }


    private static async Task<string> ListAsync(SshCertificate certificate)
    {
        using var directory = new TemporaryDirectory();
        var path = directory.Write("id-cert.pub", certificate + "\n");

        var (exitCode, output, error) = await SshKeygen.RunAsync(null, "-L", "-f", path);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        return output;
    }


    /// <summary>Reads the indented lines that follow a heading such as <c>Principals:</c>.</summary>
    private static string[] GetSection(string listing, string heading)
        => listing.Split('\n')
            .SkipWhile(line => line.Trim() != heading + ":")
            .Skip(1)
            .TakeWhile(line => line.StartsWith("                "))
            .Select(line => line.Trim())
            .ToArray();


    private static string GetLabel(SshPublicKey key)
        => key.KeyType switch {
            "ssh-rsa" => "RSA",
            "ssh-ed25519" => "ED25519",
            _ => "ECDSA"
        };


    /// <summary>Formats a time as <c>ssh-keygen -L</c> does: in local time, to the second.</summary>
    private static string FormatLocal(DateTimeOffset time)
        => time.ToLocalTime().ToString("yyyy-MM-dd'T'HH:mm:ss");
}
