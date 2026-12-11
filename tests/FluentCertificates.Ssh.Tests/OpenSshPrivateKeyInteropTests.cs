namespace FluentCertificates;

/// <summary>
/// Checks <c>OPENSSH PRIVATE KEY</c> files against OpenSSH's own <c>ssh-keygen</c>, in both directions,
/// unencrypted and encrypted.
/// </summary>
[SkipUnlessSshKeygenAvailable]
public class OpenSshPrivateKeyInteropTests
{
    private const string Passphrase = "interop passphrase";


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_DerivesThePublicKeyFromAnOpenSshExport(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();
        using var directory = new TemporaryDirectory();
        var path = directory.WritePrivateKey("id", key.ExportOpenSshPrivateKeyPem());

        var (exitCode, output, error) = await SshKeygen.RunAsync(null, "-y", "-f", path);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.TrimEnd('\r', '\n')).IsEqualTo(key.PublicKey.ToString());
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_DerivesThePublicKeyFromAnEncryptedOpenSshExport(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();
        using var directory = new TemporaryDirectory();
        var path = directory.WritePrivateKey("id", key.ExportEncryptedOpenSshPrivateKeyPem(Passphrase));

        var (exitCode, output, error) = await SshKeygen.RunAsync(null, "-y", "-P", Passphrase, "-f", path);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.TrimEnd('\r', '\n')).IsEqualTo(key.PublicKey.ToString());
    }


    [Test]
    public async Task SshKeygen_RefusesAnEncryptedOpenSshExportGivenTheWrongPassphrase()
    {
        using var key = SshKey.Create(SshKeyAlgorithm.Ed25519);
        using var directory = new TemporaryDirectory();
        var path = directory.WritePrivateKey("id", key.ExportEncryptedOpenSshPrivateKeyPem(Passphrase));

        var (exitCode, _, error) = await SshKeygen.RunAsync(null, "-y", "-P", "wrong passphrase", "-f", path);

        await Assert.That(exitCode).IsNotEqualTo(0);
        await Assert.That(error).Contains("incorrect passphrase");
    }


    [Test]
    [MethodDataSource(typeof(SshKeygenInteropTests), nameof(SshKeygenInteropTests.SshKeygenTypes))]
    public async Task ImportFromPem_ReadsAKeyFromSshKeygen(string type, string bits)
    {
        using var directory = new TemporaryDirectory();
        var (path, line) = await GenerateWithSshKeygenAsync(directory, type, bits, "");

        using var key = SshKey.ImportFromPem(File.ReadAllText(path));

        await AssertMatchesAsync(key, line);
    }


    [Test]
    [MethodDataSource(typeof(SshKeygenInteropTests), nameof(SshKeygenInteropTests.SshKeygenTypes))]
    public async Task ImportFromEncryptedPem_ReadsAnEncryptedKeyFromSshKeygen(string type, string bits)
    {
        using var directory = new TemporaryDirectory();
        var (path, line) = await GenerateWithSshKeygenAsync(directory, type, bits, Passphrase);

        using var key = SshKey.ImportFromEncryptedPem(File.ReadAllText(path), Passphrase);

        await AssertMatchesAsync(key, line);
    }


    /// <summary>
    /// Checks the imported key against the <c>.pub</c> file <c>ssh-keygen</c> wrote beside it, and that it signs
    /// with the private half rather than only carrying the public one.
    /// </summary>
    private static async Task AssertMatchesAsync(SshKey key, string publicKeyLine)
    {
        var expected = SshPublicKey.Parse(publicKeyLine);

        await Assert.That(key.PublicKey.Blob.ToArray()).IsEquivalentTo(expected.Blob.ToArray());
        await Assert.That(expected.Verify("data"u8, key.Sign("data"u8))).IsTrue();
    }


    private static async Task<(string PrivateKeyPath, string PublicKeyLine)> GenerateWithSshKeygenAsync(TemporaryDirectory directory, string type, string bits, string passphrase)
    {
        var path = Path.Combine(directory.Path, "id");
        string[] arguments = bits.Length == 0
            ? ["-q", "-t", type, "-N", passphrase, "-C", "interop@example", "-f", path]
            : ["-q", "-t", type, "-b", bits, "-N", passphrase, "-C", "interop@example", "-f", path];

        var (exitCode, _, error) = await SshKeygen.RunAsync(null, arguments);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);

        return (path, File.ReadAllText(path + ".pub").TrimEnd('\r', '\n'));
    }
}
