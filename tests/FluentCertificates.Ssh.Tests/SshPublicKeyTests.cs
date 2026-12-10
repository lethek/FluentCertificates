namespace FluentCertificates;

/// <summary>
/// The fixture lines and their fingerprints were produced by OpenSSH 10.2p1's <c>ssh-keygen</c>, so they are
/// an independent source of truth for both the format and the fingerprint.
/// </summary>
public class SshPublicKeyTests
{
    public const string Rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCgnlLnUyGYqXtnTgfSd93bRBrBB8py8GLprCIHtDGSjB+/BFehZIzvjs+zxQM6og6cEjBItJLWcMKu7XHDaF8dzIdjQHROmP5j2Eea8aqp13f1DKmykMNbEuTLy1x4qP1hFL/gnE47P/s1NtgNDn6wIvG223sEoqSs0oYVRQl+tdzM0+4thcvQcKitLprHDFPCFIb5qi7bi6eedOl6tekQXF29VJQOI9OF0eygjD8xuqPhXSXQLy+cW2tkbLGu9YSUDxvL5DmsTYYEoFGGz4Wi2mmNitfMWC6cu+lgISLsGFEqBKRZGiAjdgG1riDekr0NSpez/JZV6fSWTzkIrIgN rsa@example";
    public const string NistP256 = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJlqghv8d2wLMfLYYTUqtkceA0+kFfLVwHy9+Wbzs5SkG+5aoIfb9KKqGs2nBKZizT+wG4u1qygezgNO7imFLA4= p256@example";
    public const string NistP384 = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBOjqx6gj5gOvqnUFvoCGarD9bL+16Ld9gsqSlhu8U2bYifbaKr56b5uXL7oBpmxqFaLvVR52loICtrOLv8EiPpiVXV569gZKSIoq61Ig8vyVJiKE14HqykY0RVvhVFeJRg== p384 with spaces";
    //ssh-keygen -C "" writes the separator and then an empty comment
    public const string NistP521 = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAGGIImNRD8VL26qYmwKEg7pJx6+8fMoDKO9VKqUT2EZatpiz/1VpuPA6bYS8xVQ7xm+1fvDJvHHWIhvYV3E9VNRmAAg/JeVFxYI3uDEk0QdgNkUnC6doa96P9YXk1o5W0sscpnI4k5bltXBUA4byBop6slfkjG1flnmhoP6P+7iiDUE/w== ";
    public const string Ed25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB9u2omaPHc7oE4Revl++lHklMM03agyoz+AXWtDAc7l ed25519@example";

    private const string Ed25519Certificate = "ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIGOT64SxPDnVoH/OFQ5rcLSL6ybiO9WlHi4lNZWQ1qWRAAAAIB9u2omaPHc7oE4Revl++lHklMM03agyoz+AXWtDAc7lAAAAAAAAAAAAAAABAAAAAmlkAAAACAAAAAR1c2VyAAAAAAAAAAD//////////wAAAAAAAACCAAAAFXBlcm1pdC1YMTEtZm9yd2FyZGluZwAAAAAAAAAXcGVybWl0LWFnZW50LWZvcndhcmRpbmcAAAAAAAAAFnBlcm1pdC1wb3J0LWZvcndhcmRpbmcAAAAAAAAACnBlcm1pdC1wdHkAAAAAAAAADnBlcm1pdC11c2VyLXJjAAAAAAAAAAAAAAAzAAAAC3NzaC1lZDI1NTE5AAAAINfOUzBTs3P+ztPX5kiZ2AFDDilPSTvBdOpDAM4lLnyKAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEAfg7J8MLWGgeBi4tJ+lTqB2mtfko3KWTfI2GZGusI1FmGPDOeBGb0tt8BVh/j55Zc2hJU/jBGh/xhliMJRUeED ed25519@example";


    [Test]
    [Arguments(Rsa)]
    [Arguments(NistP256)]
    [Arguments(NistP384)]
    [Arguments(NistP521)]
    [Arguments(Ed25519)]
    public async Task Parse_ThenToString_RoundTripsTheLine(string line)
    {
        var key = SshPublicKey.Parse(line);

        await Assert.That(key.ToString()).IsEqualTo(line);
    }


    [Test]
    [Arguments(Rsa, "ssh-rsa", "rsa@example")]
    [Arguments(NistP256, "ecdsa-sha2-nistp256", "p256@example")]
    [Arguments(NistP384, "ecdsa-sha2-nistp384", "p384 with spaces")]
    [Arguments(NistP521, "ecdsa-sha2-nistp521", "")]
    [Arguments(Ed25519, "ssh-ed25519", "ed25519@example")]
    public async Task Parse_ReadsTheKeyTypeAndComment(string line, string keyType, string comment)
    {
        var key = SshPublicKey.Parse(line);

        await Assert.That(key.KeyType).IsEqualTo(keyType);
        await Assert.That(key.Comment).IsEqualTo(comment);
    }


    [Test]
    public async Task Parse_WithoutAComment_HasANullComment()
    {
        var line = Ed25519[..Ed25519.LastIndexOf(' ')];

        var key = SshPublicKey.Parse(line);

        await Assert.That(key.Comment).IsNull();
        await Assert.That(key.ToString()).IsEqualTo(line);
    }


    [Test]
    [Arguments(Rsa, "SHA256:6YslwdzYIiBP0/yRv6ntN20PiyrdCTZhJAu2EFlJkXQ")]
    [Arguments(NistP256, "SHA256:gfhULItp8PK8HMpQ2WLroMm0C3Bk6LC0KV9Z3wjdgeQ")]
    [Arguments(NistP384, "SHA256:7OgfLPxlbt6HV8WrNr+KXZFa/+HtP3IQmvxt8cUKgDc")]
    [Arguments(NistP521, "SHA256:BZBiHveTyay8YeMN+ejerFhXB3VmS41POx+ul5K/dis")]
    [Arguments(Ed25519, "SHA256:iyUuaLw/s0LGjuhJWHAo+aFsdBsH45galU87rmyyMf4")]
    public async Task GetFingerprint_MatchesSshKeygen(string line, string fingerprint)
    {
        await Assert.That(SshPublicKey.Parse(line).GetFingerprint()).IsEqualTo(fingerprint);
    }


    [Test]
    public async Task Parse_RefusesACertificate()
    {
        await Assert.That(() => SshPublicKey.Parse(Ed25519Certificate))
            .Throws<NotSupportedException>()
            .WithMessageContaining("certificate");
    }


    [Test]
    public async Task Parse_RefusesACertificateBlobUnderAPlainKeyType()
    {
        var blob = Ed25519Certificate.Split(' ')[1];

        await Assert.That(() => SshPublicKey.Parse($"ssh-ed25519 {blob}"))
            .Throws<NotSupportedException>()
            .WithMessageContaining("certificate");
    }


    [Test]
    [Arguments("ssh-dss AAAAB3NzaC1kc3MAAACBAP")]
    [Arguments("sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t")]
    public async Task Parse_RefusesAnUnsupportedKeyType(string line)
    {
        await Assert.That(() => SshPublicKey.Parse(line))
            .Throws<NotSupportedException>()
            .WithMessageContaining(line.Split(' ')[0]);
    }


    [Test]
    public async Task Parse_RefusesALineWhoseTypeDisagreesWithItsBlob()
    {
        var blob = NistP256.Split(' ')[1];

        await Assert.That(() => SshPublicKey.Parse($"ecdsa-sha2-nistp384 {blob}")).Throws<FormatException>();
    }


    [Test]
    [Arguments("")]
    [Arguments("ssh-ed25519")]
    [Arguments("ssh-ed25519 not*base64")]
    [Arguments("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB9u2omaPHc7oE4Revl")]
    public async Task Parse_RefusesAMalformedLine(string line)
    {
        await Assert.That(() => SshPublicKey.Parse(line)).Throws<FormatException>();
    }


    [Test]
    public async Task Parse_RefusesTrailingBytesInTheBlob()
    {
        var blob = Convert.FromBase64String(Ed25519.Split(' ')[1]);
        var padded = Convert.ToBase64String([..blob, 0]);

        await Assert.That(() => SshPublicKey.Parse($"ssh-ed25519 {padded}")).Throws<FormatException>();
    }
}
