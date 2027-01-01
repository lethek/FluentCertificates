using System.Security.Cryptography;

using FluentCertificates.Internals;

namespace FluentCertificates;

public class KeyImporterTests
{
    /// <summary>The copy of a private key taken for decoding is this library's to clear, even when it is refused.</summary>
    [Test]
    public async Task ReadPkcs8_WithTrailingData_ClearsItsBuffer()
    {
        using var rsa = RSA.Create(2048);
        byte[] der = [.. rsa.ExportPkcs8PrivateKey(), 0];

        await Assert.That(() => KeyImporter.ReadPkcs8(der)).Throws<CryptographicException>();
        await Assert.That(der.All(x => x == 0)).IsTrue();
    }


    [Test]
    public async Task ReadPkcs8_WithMalformedData_ClearsItsBuffer()
    {
        byte[] der = [1, 2, 3, 4];

        await Assert.That(() => KeyImporter.ReadPkcs8(der)).Throws<CryptographicException>();
        await Assert.That(der.All(x => x == 0)).IsTrue();
    }
}
