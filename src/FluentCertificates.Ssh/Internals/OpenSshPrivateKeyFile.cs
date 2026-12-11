using System.Security.Cryptography;
using System.Text;


namespace FluentCertificates;

/// <summary>
/// OpenSSH's own private key format, <c>openssh-key-v1</c>, in an <c>OPENSSH PRIVATE KEY</c> PEM block. Holds
/// one key, unencrypted or encrypted with <c>aes256-ctr</c> under a <c>bcrypt</c> key derivation, as
/// <c>ssh-keygen</c> writes it.
/// </summary>
/// <remarks>
/// The layout is OpenSSH's <c>PROTOCOL.key</c>, and the details it leaves out are those of
/// <c>sshkey_private_to_blob2</c>, <c>private2_decrypt</c> and <c>sshkey_parse_private2</c> in
/// <c>sshkey.c</c>: the magic includes its terminating zero byte, and the private section is padded with
/// 1, 2, 3, ... to the cipher's block size, 8 for <c>none</c> and 16 for AES.
/// </remarks>
internal static class OpenSshPrivateKeyFile
{
    public const string Label = "OPENSSH PRIVATE KEY";


    /// <summary>Exports <paramref name="key"/> with an empty comment, encrypted when <paramref name="encrypt"/> is set.</summary>
    /// <exception cref="ObjectDisposedException">Thrown when <paramref name="key"/> has been disposed.</exception>
    public static string ExportPem(SshKey key, ReadOnlySpan<char> password, bool encrypt)
    {
        var section = new SshWriter(SecretCapacity);
        var file = new SshWriter(SecretCapacity);
        try {
            Span<byte> check = stackalloc byte[4];
            RandomNumberGenerator.Fill(check);
            section.WriteRaw(check);
            section.WriteRaw(check);
            SshPrivateKeyEncoding.WritePrivateKey(section, key);
            section.WriteString("");

            var blockSize = encrypt ? AesBlockSize : UnencryptedBlockSize;
            for (byte pad = 1; section.WrittenSpan.Length % blockSize != 0; pad++) {
                section.WriteByte(pad);
            }

            var salt = encrypt ? RandomNumberGenerator.GetBytes(SaltLength) : [];
            var options = new SshWriter();
            if (encrypt) {
                options.WriteString(salt);
                options.WriteUInt32(DefaultRounds);
            }

            file.WriteRaw(Magic);
            file.WriteString(encrypt ? Aes256Ctr : None);
            file.WriteString(encrypt ? Bcrypt : None);
            file.WriteString(options.WrittenSpan);
            file.WriteUInt32(1);
            file.WriteString(key.PublicKey.Blob.Span);

            if (encrypt) {
                var encrypted = new byte[section.WrittenSpan.Length];
                Transform(section.WrittenSpan, salt, DefaultRounds, password, encrypted);
                file.WriteString(encrypted);
            } else {
                file.WriteString(section.WrittenSpan);
            }

            //OpenSSH's private2_uudecode finds the end marker only with its line ending, which PemEncoding leaves off
            return PemEncoding.WriteString(Label, file.WrittenSpan) + "\n";
        } finally {
            section.Clear();
            file.Clear();
        }
    }


    /// <summary>
    /// Imports the key in <paramref name="data"/>, the decoded contents of an <c>OPENSSH PRIVATE KEY</c> block.
    /// </summary>
    /// <param name="data">The block's decoded contents.</param>
    /// <param name="password">The password, used only when <paramref name="encrypted"/> is set.</param>
    /// <param name="encrypted">Whether the caller expects an encrypted key.</param>
    /// <exception cref="ArgumentException">Thrown when the key's encryption is not what <paramref name="encrypted"/> says.</exception>
    /// <exception cref="CryptographicException">Thrown when the password is wrong or the data is not a well-formed key.</exception>
    /// <exception cref="NotSupportedException">
    /// Thrown for a cipher other than <c>aes256-ctr</c>, a key derivation other than <c>bcrypt</c>, more than one
    /// key, or an unsupported key type.
    /// </exception>
    public static SshKey Import(ReadOnlySpan<byte> data, ReadOnlySpan<char> password, bool encrypted)
    {
        try {
            return ImportWithoutWrapping(data, password, encrypted);
        } catch (FormatException ex) {
            throw new CryptographicException($"The {Label} block is not well formed: {ex.Message}", ex);
        }
    }


    private static SshKey ImportWithoutWrapping(ReadOnlySpan<byte> data, ReadOnlySpan<char> password, bool encrypted)
    {
        var reader = new SshReader(data);
        if (!reader.ReadBytes(Magic.Length).SequenceEqual(Magic)) {
            throw new FormatException("it does not start with 'openssh-key-v1'");
        }

        var cipher = reader.ReadUtf8String();
        var kdf = reader.ReadUtf8String();
        var kdfOptions = reader.ReadString();
        var keyCount = reader.ReadUInt32();

        if (cipher is not (None or Aes256Ctr)) {
            throw new NotSupportedException($"OpenSSH private keys encrypted with '{cipher}' are not supported, only those with {Aes256Ctr}");
        }
        if (kdf is not (None or Bcrypt)) {
            throw new NotSupportedException($"OpenSSH private keys using key derivation '{kdf}' are not supported, only those using {Bcrypt}");
        }
        if (keyCount != 1) {
            throw new NotSupportedException($"The {Label} block holds {keyCount} keys; only a block holding one key is supported");
        }
        if ((cipher == None) != (kdf == None)) {
            throw new FormatException($"cipher '{cipher}' does not go with key derivation '{kdf}'");
        }

        var isEncrypted = cipher != None;
        if (isEncrypted != encrypted) {
            throw new ArgumentException(isEncrypted
                ? $"The {Label} block is encrypted; import it with {nameof(SshKey.ImportFromEncryptedPem)}"
                : $"The {Label} block is not encrypted; import it with {nameof(SshKey.ImportFromPem)}");
        }

        var publicKey = reader.ReadString();
        var section = reader.ReadString();
        if (!reader.IsEmpty) {
            throw new FormatException("data follows the private key section");
        }

        var blockSize = isEncrypted ? AesBlockSize : UnencryptedBlockSize;
        if (section.Length < blockSize || section.Length % blockSize != 0) {
            throw new FormatException($"the private key section is not a whole number of {blockSize}-byte blocks");
        }

        var plaintext = new byte[section.Length];
        try {
            if (isEncrypted) {
                var options = new SshReader(kdfOptions);
                var salt = options.ReadString();
                var rounds = options.ReadUInt32();
                if (!options.IsEmpty || salt.IsEmpty || rounds is < 1 or > MaxRounds) {
                    throw new FormatException($"the {Bcrypt} options are not a salt and 1 to {MaxRounds} rounds");
                }
                if (password.IsEmpty) {
                    throw new CryptographicException($"The {Label} block is encrypted and no password was given");
                }
                Transform(section, salt, rounds, password, plaintext);
            } else {
                section.CopyTo(plaintext);
            }

            return ReadPrivateSection(plaintext, publicKey, isEncrypted);
        } finally {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }


    private static SshKey ReadPrivateSection(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> publicKey, bool isEncrypted)
    {
        var reader = new SshReader(plaintext);
        if (reader.ReadUInt32() != reader.ReadUInt32()) {
            throw new CryptographicException(isEncrypted
                ? "The password is wrong, or the private key is corrupt"
                : "The private key is corrupt: its check values differ");
        }

        var key = SshPrivateKeyEncoding.ReadPrivateKey(ref reader);
        try {
            reader.ReadString();

            for (byte expected = 1; !reader.IsEmpty; expected++) {
                if (reader.ReadByte() != expected) {
                    throw new FormatException("the private key section's padding is not 1, 2, 3, ...");
                }
            }

            if (!key.PublicKey.Blob.Span.SequenceEqual(publicKey)) {
                throw new CryptographicException("The private key does not match the public key stored with it");
            }

            return key;
        } catch {
            key.Dispose();
            throw;
        }
    }


    /// <summary>
    /// Derives the AES key and counter from the password with <c>bcrypt_pbkdf</c>, then encrypts or decrypts
    /// with <c>aes256-ctr</c>.
    /// </summary>
    private static void Transform(ReadOnlySpan<byte> input, ReadOnlySpan<byte> salt, uint rounds, ReadOnlySpan<char> password, Span<byte> output)
    {
        var passwordBytes = new byte[Encoding.UTF8.GetByteCount(password)];
        Span<byte> keyAndCounter = stackalloc byte[AesKeySize + AesBlockSize];
        try {
            Encoding.UTF8.GetBytes(password, passwordBytes);
            BcryptPbkdf.DeriveKey(passwordBytes, salt, (int)rounds, keyAndCounter);
            AesCtr.Transform(keyAndCounter[..AesKeySize], keyAndCounter[AesKeySize..], input, output);
        } finally {
            CryptographicOperations.ZeroMemory(passwordBytes);
            CryptographicOperations.ZeroMemory(keyAndCounter);
        }
    }


    private const string None = "none";
    private const string Aes256Ctr = "aes256-ctr";
    private const string Bcrypt = "bcrypt";

    private const int AesKeySize = 32;
    private const int AesBlockSize = 16;
    private const int UnencryptedBlockSize = 8;
    private const int SaltLength = 16;

    /// <summary>
    /// The rounds <c>ssh-keygen</c> writes by default since OpenSSH 10.6 (<c>DEFAULT_ROUNDS</c> in
    /// <c>sshkey.c</c>). Releases from 9.5 or earlier to 10.5 wrote 24.
    /// </summary>
    private const uint DefaultRounds = 32;

    /// <summary>
    /// The most rounds accepted, as OpenSSH 10.6's <c>MAX_KDF_ROUNDS</c>, so that a file asking for billions of
    /// rounds fails instead of running for days.
    /// </summary>
    private const uint MaxRounds = 1 << 20;

    /// <summary>
    /// Enough for the private section of the largest RSA key .NET makes, 16384 bits, so a writer holding one
    /// never grows and leaves an unzeroed copy behind.
    /// </summary>
    private const int SecretCapacity = 16 * 1024;

    private static ReadOnlySpan<byte> Magic => "openssh-key-v1\0"u8;
}
