using System.Security.Cryptography;
using System.Text;

namespace FluentCertificates;

/// <summary>
/// Checks keys and signatures against OpenSSH's own <c>ssh-keygen</c>. Signatures are exchanged in the
/// SSHSIG format of OpenSSH's <c>PROTOCOL.sshsig</c>, which <c>ssh-keygen -Y</c> signs and verifies.
/// </summary>
[SkipUnlessSshKeygenAvailable]
public class SshKeygenInteropTests
{
    private const string Namespace = "file";
    private const string Message = "message signed for the interop test\n";
    private const string Passphrase = "interop passphrase";


    public static IEnumerable<Func<(string Type, string Bits)>> SshKeygenTypes()
    {
        yield return () => ("rsa", "2048");
        yield return () => ("ecdsa", "256");
        yield return () => ("ecdsa", "384");
        yield return () => ("ecdsa", "521");
        yield return () => ("ed25519", "");
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_ReportsTheSameFingerprintForAGeneratedKey(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();
        using var directory = new TemporaryDirectory();
        var path = directory.Write("key.pub", key.PublicKey + "\n");

        var (exitCode, output, error) = await SshKeygen.RunAsync(null, "-l", "-f", path);

        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output.Split(' ')[1]).IsEqualTo(key.PublicKey.GetFingerprint());
    }


    [Test]
    [MethodDataSource(nameof(SshKeygenTypes))]
    public async Task Parse_RoundTripsAKeyFromSshKeygen(string type, string bits)
    {
        using var directory = new TemporaryDirectory();
        var line = (await GenerateWithSshKeygenAsync(directory, type, bits)).PublicKeyLine;

        await Assert.That(SshPublicKey.Parse(line).ToString()).IsEqualTo(line);
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_VerifiesASignatureFromSshKey(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();

        await AssertSshKeygenVerifiesAsync(key.PublicKey, data => key.Sign(data));
    }


    [Test]
    public async Task SshKeygen_VerifiesAnRsaSha256SignatureFromSshKey()
    {
        using var key = SshKey.Create(KeyAlgorithm.RSA(2048));

        await AssertSshKeygenVerifiesAsync(key.PublicKey, data => key.Sign(data, HashAlgorithmName.SHA256));
    }


    [Test]
    [MethodDataSource(nameof(SshKeygenTypes))]
    public async Task Verify_AcceptsASignatureFromSshKeygen(string type, string bits)
    {
        using var directory = new TemporaryDirectory();
        var (privateKeyPath, line) = await GenerateWithSshKeygenAsync(directory, type, bits);
        var messagePath = directory.Write("message", Message);

        var (exitCode, _, error) = await SshKeygen.RunAsync(null, "-Y", "sign", "-f", privateKeyPath, "-n", Namespace, messagePath);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);

        var (hashAlgorithm, signature) = ReadSshSig(File.ReadAllText(messagePath + ".sig"));
        var publicKey = SshPublicKey.Parse(line);
        var signedData = GetSignedData(Encoding.UTF8.GetBytes(Message), hashAlgorithm);

        await Assert.That(publicKey.Verify(signedData, signature)).IsTrue();
        await Assert.That(publicKey.Verify(GetSignedData("tampered"u8.ToArray(), hashAlgorithm), signature)).IsFalse();
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_DerivesThePublicKeyFromAnExportedPrivateKey(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();
        using var directory = new TemporaryDirectory();
        var path = directory.WritePrivateKey("key.pem", key.ExportPkcs8PrivateKeyPem());

        await Assert.That(await DerivePublicKeyWithSshKeygenAsync(path, null)).IsEqualTo(key.PublicKey.ToString());
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_DerivesThePublicKeyFromAnEncryptedExportedPrivateKey(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var key = create();
        using var directory = new TemporaryDirectory();
        var pem = key.ExportEncryptedPkcs8PrivateKeyPem(Passphrase, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 100_000));
        var path = directory.WritePrivateKey("key.pem", pem);

        await Assert.That(await DerivePublicKeyWithSshKeygenAsync(path, Passphrase)).IsEqualTo(key.PublicKey.ToString());
    }


    [Test]
    [MethodDataSource(typeof(SshKeyTests), nameof(SshKeyTests.Keys))]
    public async Task SshKeygen_SignsACertificateWithAnExportedKeyAsTheCa(Func<SshKey> create, string keyType, string signatureFormat)
    {
        using var ca = create();
        using var directory = new TemporaryDirectory();
        var caPath = directory.WritePrivateKey("ca.pem", ca.ExportPkcs8PrivateKeyPem());
        var (userPath, _) = await GenerateWithSshKeygenAsync(directory, "ed25519", "");

        var (exitCode, _, error) = await SshKeygen.RunAsync(null, "-q", "-s", caPath, "-I", "interop", "-n", "alice", "-V", "+1h", userPath + ".pub");
        await Assert.That(exitCode).IsEqualTo(0).Because(error);

        (exitCode, var output, error) = await SshKeygen.RunAsync(null, "-L", "-f", userPath + "-cert.pub");
        await Assert.That(exitCode).IsEqualTo(0).Because(error);
        await Assert.That(output).Contains($" {ca.PublicKey.GetFingerprint()} (using {signatureFormat})");
    }


    [Test]
    [SkipUnlessOpenSslAvailable]
    [MethodDataSource(nameof(OpenSslAlgorithms))]
    public async Task ImportFromPem_ReadsAKeyFromOpenSslGenpkey(string[] algorithm)
    {
        using var directory = new TemporaryDirectory();
        var path = await GenerateWithOpenSslAsync(directory, algorithm);

        using var key = SshKey.ImportFromPem(File.ReadAllText(path));

        await Assert.That(key.PublicKey.ToString()).IsEqualTo(await DerivePublicKeyWithSshKeygenAsync(path, null));
    }


    [Test]
    [SkipUnlessOpenSslAvailable]
    [MethodDataSource(nameof(OpenSslAlgorithms))]
    public async Task ImportFromEncryptedPem_ReadsAKeyFromOpenSslGenpkey(string[] algorithm)
    {
        using var directory = new TemporaryDirectory();
        var path = await GenerateWithOpenSslAsync(directory, [..algorithm, "-aes-256-cbc", "-pass", "pass:" + Passphrase]);

        using var key = SshKey.ImportFromEncryptedPem(File.ReadAllText(path), Passphrase);

        await Assert.That(key.PublicKey.ToString()).IsEqualTo(await DerivePublicKeyWithSshKeygenAsync(path, Passphrase));
    }


    public static IEnumerable<Func<string[]>> OpenSslAlgorithms()
    {
        yield return () => ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"];
        yield return () => ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"];
        yield return () => ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"];
        yield return () => ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-521"];
        yield return () => ["-algorithm", "ED25519"];
    }


    private static async Task<string> GenerateWithOpenSslAsync(TemporaryDirectory directory, string[] arguments)
    {
        var (exitCode, output, error) = await OpenSsl.RunAsync(["genpkey", ..arguments]);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);

        return directory.WritePrivateKey("key.pem", output);
    }


    private static async Task<string> DerivePublicKeyWithSshKeygenAsync(string privateKeyPath, string? passphrase)
    {
        var (exitCode, output, error) = passphrase == null
            ? await SshKeygen.RunAsync(null, "-y", "-f", privateKeyPath)
            : await SshKeygen.RunAsync(null, "-y", "-P", passphrase, "-f", privateKeyPath);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);

        return output.TrimEnd('\r', '\n');
    }


    private static async Task AssertSshKeygenVerifiesAsync(SshPublicKey publicKey, Func<byte[], byte[]> sign)
    {
        using var directory = new TemporaryDirectory();
        var message = Encoding.UTF8.GetBytes(Message);
        var signature = sign(GetSignedData(message, "sha512"));
        var signers = directory.Write("allowed_signers", $"signer@example {publicKey}\n");
        var signaturePath = directory.Write("message.sig", WriteSshSig(publicKey, "sha512", signature));

        var (exitCode, output, error) = await SshKeygen.RunAsync(
            Message, "-Y", "verify", "-f", signers, "-I", "signer@example", "-n", Namespace, "-s", signaturePath);

        await Assert.That(exitCode).IsEqualTo(0).Because(output + error);
    }


    private static async Task<(string PrivateKeyPath, string PublicKeyLine)> GenerateWithSshKeygenAsync(TemporaryDirectory directory, string type, string bits)
    {
        var path = Path.Combine(directory.Path, "id");
        string[] arguments = bits.Length == 0
            ? ["-q", "-t", type, "-N", "", "-C", "interop@example", "-f", path]
            : ["-q", "-t", type, "-b", bits, "-N", "", "-C", "interop@example", "-f", path];

        var (exitCode, _, error) = await SshKeygen.RunAsync(null, arguments);
        await Assert.That(exitCode).IsEqualTo(0).Because(error);

        return (path, File.ReadAllText(path + ".pub").TrimEnd('\r', '\n'));
    }


    /// <summary>The data an SSHSIG signature covers, per <c>PROTOCOL.sshsig</c>.</summary>
    private static byte[] GetSignedData(byte[] message, string hashAlgorithm)
    {
        var writer = new SshWriter();
        foreach (var b in "SSHSIG"u8) {
            writer.WriteByte(b);
        }
        writer.WriteString(Namespace);
        writer.WriteString("");
        writer.WriteString(hashAlgorithm);
        writer.WriteString(hashAlgorithm == "sha256" ? SHA256.HashData(message) : SHA512.HashData(message));
        return writer.GetBytes();
    }


    private static string WriteSshSig(SshPublicKey publicKey, string hashAlgorithm, byte[] signature)
    {
        var writer = new SshWriter();
        foreach (var b in "SSHSIG"u8) {
            writer.WriteByte(b);
        }
        writer.WriteUInt32(1);
        writer.WriteString(publicKey.Blob.Span);
        writer.WriteString(Namespace);
        writer.WriteString("");
        writer.WriteString(hashAlgorithm);
        writer.WriteString(signature);

        var base64 = Convert.ToBase64String(writer.GetBytes());
        var lines = Enumerable.Range(0, (base64.Length + 69) / 70).Select(i => base64.Substring(i * 70, Math.Min(70, base64.Length - i * 70)));
        return $"-----BEGIN SSH SIGNATURE-----\n{String.Join('\n', lines)}\n-----END SSH SIGNATURE-----\n";
    }


    private static (string HashAlgorithm, byte[] Signature) ReadSshSig(string armored)
    {
        var base64 = String.Concat(armored.Split('\n').Where(line => line.Length > 0 && !line.StartsWith("-----")).Select(line => line.Trim()));
        var reader = new SshReader(Convert.FromBase64String(base64));
        for (var i = 0; i < 6; i++) {
            reader.ReadByte();
        }
        reader.ReadUInt32();
        reader.ReadString();
        reader.ReadString();
        reader.ReadString();
        var hashAlgorithm = reader.ReadUtf8String();
        return (hashAlgorithm, reader.ReadString().ToArray());
    }


    private sealed class TemporaryDirectory : IDisposable
    {
        public string Path { get; } = Directory.CreateTempSubdirectory("fluentcert-ssh-").FullName;

        public string Write(string name, string content)
        {
            var path = System.IO.Path.Combine(Path, name);
            File.WriteAllText(path, content);
            return path;
        }

        /// <summary>Writes a file only its owner can read, as OpenSSH requires of a private key.</summary>
        public string WritePrivateKey(string name, string content)
        {
            var path = Write(name, content);
            if (!OperatingSystem.IsWindows()) {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            return path;
        }

        public void Dispose()
            => Directory.Delete(Path, recursive: true);
    }
}
