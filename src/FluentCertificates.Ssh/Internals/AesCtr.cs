using System.Security.Cryptography;


namespace FluentCertificates;

/// <summary>
/// AES in counter mode, as OpenSSH's <c>aes256-ctr</c> uses it: the whole 16-byte counter block increments as
/// one big-endian integer (RFC 4344 s4). Built on the platform's AES-ECB, since .NET has no CTR mode.
/// </summary>
internal static class AesCtr
{
    /// <summary>
    /// Encrypts or decrypts <paramref name="input"/> into <paramref name="output"/>, which are the same
    /// operation in counter mode.
    /// </summary>
    public static void Transform(ReadOnlySpan<byte> key, ReadOnlySpan<byte> counter, ReadOnlySpan<byte> input, Span<byte> output)
    {
        const int blockSize = 16;
        var blocks = (input.Length + blockSize - 1) / blockSize;
        var counters = new byte[blocks * blockSize];
        var keyStream = new byte[counters.Length];
        var keyCopy = key.ToArray();

        try {
            Span<byte> block = stackalloc byte[blockSize];
            counter.CopyTo(block);
            for (var i = 0; i < blocks; i++) {
                block.CopyTo(counters.AsSpan(i * blockSize));
                IncrementBigEndian(block);
            }

            using var aes = Aes.Create();
            aes.Key = keyCopy;
            aes.EncryptEcb(counters, keyStream, PaddingMode.None);

            for (var i = 0; i < input.Length; i++) {
                output[i] = (byte)(input[i] ^ keyStream[i]);
            }
        } finally {
            CryptographicOperations.ZeroMemory(keyCopy);
            CryptographicOperations.ZeroMemory(counters);
            CryptographicOperations.ZeroMemory(keyStream);
        }
    }


    private static void IncrementBigEndian(Span<byte> value)
    {
        for (var i = value.Length - 1; i >= 0 && ++value[i] == 0; i--) {
        }
    }
}
