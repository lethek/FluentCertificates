using System.Security.Cryptography;

namespace FluentCertificates;

/// <summary>
/// Checks KRLs from <see cref="SshKrlBuilder"/> with <c>ssh-keygen -Q</c>, and KRLs from <c>ssh-keygen -k</c>
/// with <see cref="SshKrl"/>. Both revoke the same mixed set of serials, key IDs, keys and hashes, under one CA,
/// another CA and any CA.
/// </summary>
[SkipUnlessSshKeygenAvailable]
public class SshKrlInteropTests
{
    [Test]
    public async Task SshKeygen_ReportsExactlyWhatTheBuilderRevoked()
    {
        using var keys = new Keys();
        var krl = new SshKrlBuilder()
            //{1, 3-5, 8} suits a bitmap, 100-200 a range and 1000 a list. The bitmap is not a palindrome, so reversed bit order shows.
            .AddRevokedSerial(keys.Ca.PublicKey, 1)
            .AddRevokedSerials(keys.Ca.PublicKey, 3, 5)
            .AddRevokedSerial(keys.Ca.PublicKey, 8)
            .AddRevokedSerials(keys.Ca.PublicKey, 100, 200)
            .AddRevokedSerial(keys.Ca.PublicKey, 1000)
            .AddRevokedKeyId(keys.Ca.PublicKey, "alice")
            .AddRevokedSerial(keys.EcdsaCa.PublicKey, 42)
            .AddRevokedKeyId(null, "anywhere")
            .AddRevokedSerial(null, 77)
            .AddRevokedKey(keys.RevokedCa.PublicKey)
            .AddRevokedKey(keys.ExplicitKey.PublicKey)
            .AddRevokedFingerprint(keys.Sha1Key.PublicKey, HashAlgorithmName.SHA1)
            .AddRevokedFingerprint(keys.Sha256Key.PublicKey, HashAlgorithmName.SHA256)
            .AddRevokedFingerprint(keys.FingerprintKey.PublicKey.GetFingerprint())
            .Create();

        await AssertRevokesExpectedSetAsync(keys, krl);
    }


    [Test]
    public async Task Load_ReadsAKrlFromSshKeygen_AndAgreesWithSshKeygen()
    {
        using var keys = new Keys();
        using var directory = new TemporaryDirectory();
        var krlPath = System.IO.Path.Combine(directory.Path, "revoked.krl");

        await GenerateAsync(directory, krlPath, keys.Ca.PublicKey, ["-z", "9"], $"""
            serial: 1
            serial: 3-5
            serial: 8
            serial: 100-200
            serial: 1000
            id: alice
            key: {keys.RevokedCa.PublicKey}
            key: {keys.ExplicitKey.PublicKey}
            sha1: {keys.Sha1Key.PublicKey}
            sha256: {keys.Sha256Key.PublicKey}
            hash: {keys.FingerprintKey.PublicKey.GetFingerprint()}
            """);
        await GenerateAsync(directory, krlPath, keys.EcdsaCa.PublicKey, ["-u"], "serial: 42");
        await GenerateAsync(directory, krlPath, null, ["-u"], """
            id: anywhere
            serial: 77
            """);

        var krl = SshKrl.Load(await File.ReadAllBytesAsync(krlPath));

        await Assert.That(krl.Version).IsEqualTo(9UL);
        await AssertRevokesExpectedSetAsync(keys, krl);
    }


    /// <summary>Asks <c>ssh-keygen -Q</c> whether the KRL revokes the key or certificate on <paramref name="line"/>.</summary>
    private static async Task<bool> QueryAsync(TemporaryDirectory directory, string krlPath, string line)
    {
        var keyPath = directory.Write("query.pub", line + "\n");
        var (exitCode, output, error) = await SshKeygen.RunAsync(null, "-Q", "-f", krlPath, keyPath);
        return exitCode switch {
            0 => false,
            1 => true,
            _ => throw new InvalidOperationException($"ssh-keygen -Q failed with exit code {exitCode}: {output}{error}")
        };
    }


    /// <summary>Runs <c>ssh-keygen -k</c> with a spec file, scoping serials and key IDs to <paramref name="ca"/> or, when it is <see langword="null"/>, to any CA.</summary>
    private static async Task GenerateAsync(TemporaryDirectory directory, string krlPath, SshPublicKey? ca, string[] options, string spec)
    {
        var caArgument = ca != null ? directory.Write("ca.pub", ca + "\n") : "none";
        var specPath = directory.Write("spec.txt", spec + "\n");
        var (exitCode, output, error) = await SshKeygen.RunAsync(null, ["-k", "-f", krlPath, "-s", caArgument, .. options, specPath]);
        if (exitCode != 0) {
            throw new InvalidOperationException($"ssh-keygen -k failed with exit code {exitCode}: {output}{error}");
        }
    }


    /// <summary>Issues a user certificate with <c>ssh-keygen -s</c> and parses it with <see cref="SshCertificate.Parse"/>.</summary>
    private static async Task<SshCertificate> IssueWithSshKeygenAsync(TemporaryDirectory directory, SshKey ca, ulong serial, string keyId, SshPublicKey subject)
    {
        //An ECDSA CA, since OpenSSH 9.7 and earlier cannot load an Ed25519 key from PKCS#8 (9.8 is untested)
        var caPath = directory.WritePrivateKey("issuer", ca.ExportPkcs8PrivateKeyPem());
        var subjectPath = directory.Write("subject.pub", subject + "\n");
        var (exitCode, output, error) = await SshKeygen.RunAsync(null, "-q", "-s", caPath, "-I", keyId, "-z", serial.ToString(), "-n", "alice", subjectPath);
        if (exitCode != 0) {
            throw new InvalidOperationException($"ssh-keygen -s failed with exit code {exitCode}: {output}{error}");
        }

        return SshCertificate.Parse((await File.ReadAllTextAsync(System.IO.Path.Combine(directory.Path, "subject-cert.pub"))).Trim());
    }


    /// <summary>
    /// Checks certificates and keys against the KRL with both <c>ssh-keygen -Q</c> and
    /// <see cref="SshKrl.IsRevoked(SshCertificate)"/>, expecting exactly the revocations both tests make.
    /// </summary>
    private static async Task AssertRevokesExpectedSetAsync(Keys keys, SshKrl krl)
    {
        var certificates = new List<SshCertificate>();
        try {
            SshCertificate Issue(SshKey issuer, ulong serial, string keyId = "", SshPublicKey? subject = null)
            {
                var builder = new SshCertificateBuilder().SetCertificateAuthority(issuer).SetSerial(serial).SetKeyId(keyId);
                var certificate = (subject != null ? builder.SetPublicKey(subject) : builder).Create();
                certificates.Add(certificate);
                return certificate;
            }

            var cases = new List<(string Name, string Line, bool Expected, Func<bool> Parsed)>();
            void AddCertificate(string name, SshCertificate certificate, bool expected)
                => cases.Add((name, certificate.ToString(), expected, () => krl.IsRevoked(certificate)));
            void AddKey(string name, SshPublicKey key, bool expected)
                => cases.Add((name, key.ToString(), expected, () => krl.IsRevoked(key)));

            foreach (var serial in (ulong[])[1, 2, 3, 5, 6, 7, 8, 9, 99, 100, 150, 200, 201, 1000, 1001]) {
                var expected = serial is 1 or (>= 3 and <= 5) or 8 or (>= 100 and <= 200) or 1000;
                AddCertificate($"serial {serial}", Issue(keys.Ca, serial), expected);
            }
            AddCertificate("key ID alice", Issue(keys.Ca, 5000, "alice"), true);
            AddCertificate("key ID alice from another CA", Issue(keys.EcdsaCa, 5000, "alice"), false);
            AddCertificate("key ID bob", Issue(keys.Ca, 5000, "bob"), false);
            AddCertificate("ECDSA CA serial 42", Issue(keys.EcdsaCa, 42), true);
            AddCertificate("ECDSA CA serial 1", Issue(keys.EcdsaCa, 1), false);
            AddCertificate("any CA key ID", Issue(keys.EcdsaCa, 5000, "anywhere"), true);
            AddCertificate("any CA serial", Issue(keys.EcdsaCa, 77), true);
            AddCertificate("serial 0", Issue(keys.Ca, 0), false);
            AddCertificate("revoked CA", Issue(keys.RevokedCa, 5000), true);
            AddCertificate("explicitly revoked key", Issue(keys.Ca, 5000, subject: keys.ExplicitKey.PublicKey), true);
            AddCertificate("SHA-1 revoked key", Issue(keys.Ca, 5000, subject: keys.Sha1Key.PublicKey), true);
            AddKey("revoked CA key", keys.RevokedCa.PublicKey, true);
            AddKey("explicitly revoked key", keys.ExplicitKey.PublicKey, true);
            AddKey("SHA-1 revoked key", keys.Sha1Key.PublicKey, true);
            AddKey("SHA-256 revoked key", keys.Sha256Key.PublicKey, true);
            AddKey("fingerprint revoked key", keys.FingerprintKey.PublicKey, true);
            AddKey("kept key", keys.KeptKey.PublicKey, false);
            AddKey("CA key", keys.Ca.PublicKey, false);

            using var directory = new TemporaryDirectory();
            async Task AddSshKeygenCertificateAsync(string name, ulong serial, string keyId, bool expected)
            {
                var certificate = await IssueWithSshKeygenAsync(directory, keys.EcdsaCa, serial, keyId, keys.KeptKey.PublicKey);
                certificates.Add(certificate);
                AddCertificate(name, certificate, expected);
            }
            await AddSshKeygenCertificateAsync("ssh-keygen certificate, ECDSA CA serial 42", 42, "kept", true);
            await AddSshKeygenCertificateAsync("ssh-keygen certificate, ECDSA CA serial 43", 43, "kept", false);
            await AddSshKeygenCertificateAsync("ssh-keygen certificate, any CA key ID", 43, "anywhere", true);

            var krlPath = System.IO.Path.Combine(directory.Path, "revoked.krl");
            await File.WriteAllBytesAsync(krlPath, krl.RawData.ToArray());

            var mismatches = new List<string>();
            foreach (var (name, line, expected, parsed) in cases) {
                var reported = await QueryAsync(directory, krlPath, line);
                if (reported != expected) {
                    mismatches.Add($"ssh-keygen -Q: {name} revoked={reported}, expected {expected}");
                }
                if (parsed() != expected) {
                    mismatches.Add($"SshKrl.IsRevoked: {name} revoked={!expected}, expected {expected}");
                }
            }

            await Assert.That(mismatches).IsEmpty();

        } finally {
            certificates.ForEach(certificate => certificate.Dispose());
        }
    }


    private sealed class Keys : IDisposable
    {
        public SshKey Ca { get; } = SshKey.CreateEd25519();
        public SshKey EcdsaCa { get; } = SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP256));
        public SshKey RevokedCa { get; } = SshKey.Create(KeyAlgorithm.RSA(2048));
        public SshKey ExplicitKey { get; } = SshKey.CreateEd25519();
        public SshKey Sha1Key { get; } = SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP384));
        public SshKey Sha256Key { get; } = SshKey.Create(KeyAlgorithm.RSA(2048));
        public SshKey FingerprintKey { get; } = SshKey.Create(KeyAlgorithm.ECDsa(ECCurve.NamedCurves.nistP521));
        public SshKey KeptKey { get; } = SshKey.CreateEd25519();

        public void Dispose()
        {
            foreach (var key in (SshKey[])[Ca, EcdsaCa, RevokedCa, ExplicitKey, Sha1Key, Sha256Key, FingerprintKey, KeptKey]) {
                key.Dispose();
            }
        }
    }
}
