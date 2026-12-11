namespace FluentCertificates;

/// <summary>
/// The expected values are NIST SP 800-38A appendix F.5.5, CTR-AES256.Encrypt. The counter's last byte wraps
/// from <c>ff</c> to <c>00</c> after the first block, so the vector also covers the carry. <c>openssl enc
/// -aes-256-ctr</c> gives the same ciphertext.
/// </summary>
public class AesCtrTests
{
    private const string Key = "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4";
    private const string Counter = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";
    private const string Plaintext = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    private const string Ciphertext = "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c52b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6";


    [Test]
    [Arguments(Plaintext, Ciphertext)]
    [Arguments(Ciphertext, Plaintext)]
    public async Task Transform_MatchesTheSp800_38AVector(string input, string expected)
    {
        var output = new byte[input.Length / 2];

        AesCtr.Transform(Convert.FromHexString(Key), Convert.FromHexString(Counter), Convert.FromHexString(input), output);

        await Assert.That(Convert.ToHexString(output).ToLowerInvariant()).IsEqualTo(expected);
    }
}
