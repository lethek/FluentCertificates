using System.Security.Cryptography;

namespace FluentCertificates;

/// <summary>
/// Logs in to a real <c>sshd</c>, in Docker, with certificates from <see cref="SshCertificateBuilder"/>.
/// Locally, point <c>DOCKER_HOST</c> at a daemon that can pull <c>alpine:3.23</c>.
/// </summary>
[SkipUnlessDockerAvailable]
public class SshdLoginTests
{
    private const string IdentityPath = "/root/id";


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task UserAndHostCertificates_AreAcceptedBySshdAndSsh(Func<SshKey> createUserCa, string keyType, string signatureFormat)
    {
        using var userCa = createUserCa();
        using var hostCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        await using var sshd = await SshdContainer.StartAsync();

        await IssueHostCertificateAsync(sshd, hostCa);
        await IssueUserCertificateAsync(sshd, new SshCertificateBuilder().SetCertificateAuthority(userCa));
        await sshd.StartSshdAsync(userCa.PublicKey);

        var (exitCode, output, error) = await sshd.LoginAsync(IdentityPath, hostCa.PublicKey);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Trim()).IsEqualTo("authenticated");
    }


    [Test]
    public async Task UserCertificate_SignedWithRsaSha2_256_IsAcceptedBySshd()
    {
        using var userCa = SshKey.Create(SshKeyAlgorithm.RSA(2048));
        await using var sshd = await SshdContainer.StartAsync();

        await IssueUserCertificateAsync(sshd, new SshCertificateBuilder()
            .SetCertificateAuthority(userCa)
            .SetRsaHashAlgorithm(HashAlgorithmName.SHA256));
        await sshd.StartSshdAsync(userCa.PublicKey);

        var (exitCode, output, error) = await sshd.LoginAsync(IdentityPath, null);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Trim()).IsEqualTo("authenticated");
    }


    [Test]
    public async Task UserCertificate_FromACaSshdDoesNotTrust_IsRefused()
    {
        using var userCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var otherCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        await using var sshd = await SshdContainer.StartAsync();

        await IssueUserCertificateAsync(sshd, new SshCertificateBuilder().SetCertificateAuthority(otherCa));
        await sshd.StartSshdAsync(userCa.PublicKey);

        var (exitCode, _, error) = await sshd.LoginAsync(IdentityPath, null);

        await Assert.That(exitCode).IsEqualTo(255).Because(error);
    }


    [Test]
    public async Task HostCertificate_FromACaTheClientDoesNotTrust_IsRefused()
    {
        using var userCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var hostCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var otherCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        await using var sshd = await SshdContainer.StartAsync();

        await IssueHostCertificateAsync(sshd, hostCa);
        await IssueUserCertificateAsync(sshd, new SshCertificateBuilder().SetCertificateAuthority(userCa));
        await sshd.StartSshdAsync(userCa.PublicKey);

        var (exitCode, _, error) = await sshd.LoginAsync(IdentityPath, otherCa.PublicKey);

        await Assert.That(exitCode).IsEqualTo(255).Because(error);
        await Assert.That(error).Contains("Host key verification failed");
    }


    [Test]
    public async Task GeneratedKey_ExportedAsPkcs8_LogsInWithItsCertificate()
    {
        using var userCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(userCa)
            .AddPrincipal(SshdContainer.User)
            .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromMinutes(15))
            .Create();
        await using var sshd = await SshdContainer.StartAsync();

        await sshd.WriteFileAsync(IdentityPath, certificate.Key!.ExportPkcs8PrivateKeyPem(), isPrivate: true);
        await sshd.WriteFileAsync(IdentityPath + "-cert.pub", certificate + "\n");
        await sshd.StartSshdAsync(userCa.PublicKey);

        var (exitCode, output, error) = await sshd.LoginAsync(IdentityPath, null);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Trim()).IsEqualTo("authenticated");
    }


    [Test]
    [MethodDataSource(typeof(SshKeygenInteropTests), nameof(SshKeygenInteropTests.SshKeygenTypes))]
    public async Task EncryptedKeyFromSshKeygen_ImportedAndReExportedAsOpenSsh_LogsInWithItsCertificate(string type, string bits)
    {
        const string passphrase = "sshd passphrase";
        var bitsArgument = bits.Length == 0 ? "" : $"-b {bits}";
        using var userCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        await using var sshd = await SshdContainer.StartAsync();

        var (generateExitCode, generated, generateError) = await sshd.ExecAsync(
            $"ssh-keygen -q -t {type} {bitsArgument} -N '{passphrase}' -C '' -f /root/generated && cat /root/generated");
        await Assert.That(generateExitCode).IsEqualTo(0).Because(generateError);

        using var key = SshKey.ImportFromEncryptedPem(generated, passphrase);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(userCa)
            .SetPublicKey(key.PublicKey)
            .AddPrincipal(SshdContainer.User)
            .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromMinutes(15))
            .Create();

        await sshd.WriteFileAsync(IdentityPath, key.ExportOpenSshPrivateKeyPem(), isPrivate: true);
        await sshd.WriteFileAsync(IdentityPath + "-cert.pub", certificate + "\n");
        await sshd.StartSshdAsync(userCa.PublicKey);

        var (exitCode, output, error) = await sshd.LoginAsync(IdentityPath, null);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Trim()).IsEqualTo("authenticated");
    }


    [Test]
    public async Task UserCertificate_RevokedInABuilderKrl_IsRefusedWhileAnotherIsAccepted()
    {
        const string revokedIdentityPath = "/root/revoked";
        using var userCa = SshKey.Create(SshKeyAlgorithm.Ed25519);
        await using var sshd = await SshdContainer.StartAsync();

        await IssueUserCertificateAsync(sshd, new SshCertificateBuilder().SetCertificateAuthority(userCa).SetSerial(1));
        await IssueUserCertificateAsync(sshd, new SshCertificateBuilder().SetCertificateAuthority(userCa).SetSerial(2), revokedIdentityPath);
        var krl = new SshKrlBuilder().AddRevokedSerial(userCa.PublicKey, 2).Create();
        await sshd.StartSshdAsync(userCa.PublicKey, krl.RawData);

        //sshd refuses every login when it cannot read its RevokedKeys file, so an accepted login shows the KRL loaded
        var (keptExitCode, keptOutput, keptError) = await sshd.LoginAsync(IdentityPath, null);
        var (revokedExitCode, _, revokedError) = await sshd.LoginAsync(revokedIdentityPath, null);

        await Assert.That(keptExitCode).IsEqualTo(0).Because(keptError);
        await Assert.That(keptOutput.Trim()).IsEqualTo("authenticated");
        await Assert.That(revokedExitCode).IsEqualTo(255).Because(revokedError);
        await Assert.That(revokedError).Contains($"revoked by file {SshdContainer.RevokedKeysPath}");
    }


    /// <summary>Certifies the container's own host key, generated there, for <see cref="SshdContainer.HostName"/>.</summary>
    private static async Task IssueHostCertificateAsync(SshdContainer sshd, SshKey hostCa)
    {
        var hostKey = await sshd.GenerateKeyAsync(SshdContainer.HostKeyPath);
        using var certificate = new SshCertificateBuilder()
            .SetCertificateAuthority(hostCa)
            .SetCertificateType(SshCertificateType.Host)
            .SetPublicKey(hostKey)
            .AddPrincipal(SshdContainer.HostName)
            .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromMinutes(15))
            .Create();

        await sshd.WriteFileAsync(SshdContainer.HostKeyPath + "-cert.pub", certificate + "\n");
    }


    /// <summary>
    /// Certifies a user key generated in the container, for <see cref="SshdContainer.User"/>, and writes the
    /// certificate beside it where <c>ssh -i</c> finds it.
    /// </summary>
    private static async Task IssueUserCertificateAsync(SshdContainer sshd, SshCertificateBuilder builder, string identityPath = IdentityPath)
    {
        var userKey = await sshd.GenerateKeyAsync(identityPath);
        using var certificate = builder
            .SetPublicKey(userKey)
            .AddPrincipal(SshdContainer.User)
            .SetValidity(DateTimeOffset.UtcNow.AddMinutes(-5), TimeSpan.FromMinutes(15))
            .Create();

        await sshd.WriteFileAsync(identityPath + "-cert.pub", certificate + "\n");
    }
}
