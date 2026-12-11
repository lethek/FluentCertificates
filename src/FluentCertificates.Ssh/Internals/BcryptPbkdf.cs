using System.Buffers.Binary;
using System.Security.Cryptography;


namespace FluentCertificates;

/// <summary>
/// OpenBSD's <c>bcrypt_pbkdf</c>, the key derivation function OpenSSH uses for an encrypted private key: PBKDF2
/// with a bcrypt-based hash in place of HMAC, and its output interleaved rather than concatenated. Follows
/// <c>bcrypt_pbkdf</c> and <c>bcrypt_hash</c> in OpenSSH's <c>openbsd-compat/bcrypt_pbkdf.c</c>.
/// </summary>
internal static class BcryptPbkdf
{
    /// <summary>Fills <paramref name="key"/> with key material derived from a password and salt.</summary>
    /// <exception cref="ArgumentException">
    /// Thrown when the password, salt or key is empty, the key is longer than 1024 bytes, or there are no rounds.
    /// </exception>
    public static void DeriveKey(ReadOnlySpan<byte> password, ReadOnlySpan<byte> salt, int rounds, Span<byte> key)
    {
        if (password.IsEmpty || salt.IsEmpty || key.IsEmpty || key.Length > HashSize * HashSize || rounds < 1) {
            throw new ArgumentException("bcrypt_pbkdf needs a password, a salt, a key of 1 to 1024 bytes, and at least one round");
        }

        var stride = (key.Length + HashSize - 1) / HashSize;
        var amount = (key.Length + stride - 1) / stride;

        Span<byte> sha2Password = stackalloc byte[SHA512.HashSizeInBytes];
        Span<byte> sha2Salt = stackalloc byte[SHA512.HashSizeInBytes];
        Span<byte> output = stackalloc byte[HashSize];
        Span<byte> roundOutput = stackalloc byte[HashSize];
        var countSalt = new byte[salt.Length + 4];
        salt.CopyTo(countSalt);

        using var state = new Blowfish();
        try {
            SHA512.HashData(password, sha2Password);

            var remaining = key.Length;
            for (var count = 1; remaining > 0; count++) {
                BinaryPrimitives.WriteInt32BigEndian(countSalt.AsSpan(salt.Length), count);
                SHA512.HashData(countSalt, sha2Salt);
                ComputeHash(state, sha2Password, sha2Salt, roundOutput);
                roundOutput.CopyTo(output);

                for (var round = 1; round < rounds; round++) {
                    SHA512.HashData(roundOutput, sha2Salt);
                    ComputeHash(state, sha2Password, sha2Salt, roundOutput);
                    for (var i = 0; i < output.Length; i++) {
                        output[i] ^= roundOutput[i];
                    }
                }

                //Unlike PBKDF2, each block's bytes are spread across the whole key rather than written in sequence
                amount = Math.Min(amount, remaining);
                int written;
                for (written = 0; written < amount; written++) {
                    var destination = written * stride + (count - 1);
                    if (destination >= key.Length) {
                        break;
                    }
                    key[destination] = output[written];
                }
                remaining -= written;
            }
        } finally {
            CryptographicOperations.ZeroMemory(sha2Password);
            CryptographicOperations.ZeroMemory(sha2Salt);
            CryptographicOperations.ZeroMemory(output);
            CryptographicOperations.ZeroMemory(roundOutput);
            CryptographicOperations.ZeroMemory(countSalt);
        }
    }


    /// <summary>
    /// The bcrypt hash: keys eksblowfish with the hashed password and salt over 64 rounds, then encrypts a
    /// fixed 32-byte string 64 times. Writes the result as little-endian words.
    /// </summary>
    private static void ComputeHash(Blowfish state, ReadOnlySpan<byte> sha2Password, ReadOnlySpan<byte> sha2Salt, Span<byte> output)
    {
        state.Reset();
        state.ExpandState(sha2Salt, sha2Password);
        for (var i = 0; i < 64; i++) {
            state.ExpandState(sha2Salt);
            state.ExpandState(sha2Password);
        }

        Span<uint> data = stackalloc uint[HashSize / 4];
        var position = 0;
        for (var i = 0; i < data.Length; i++) {
            data[i] = Blowfish.ReadStreamWord(Magic, ref position);
        }

        for (var i = 0; i < 64; i++) {
            state.Encrypt(data);
        }

        for (var i = 0; i < data.Length; i++) {
            BinaryPrimitives.WriteUInt32LittleEndian(output[(4 * i)..], data[i]);
        }
        data.Clear();
    }


    /// <summary>The bcrypt hash's output size in bytes, and the size of each block of derived key.</summary>
    private const int HashSize = 32;

    private static ReadOnlySpan<byte> Magic => "OxychromaticBlowfishSwatDynamite"u8;
}
