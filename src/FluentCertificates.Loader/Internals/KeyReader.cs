using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text.RegularExpressions;

namespace FluentCertificates.Internals;

/// <summary>Finds the keys an input holds, decrypting them as needed, without importing any.</summary>
internal static class KeyReader
{
    /// <summary>Adds each key an input holds to <paramref name="found"/>, passing over what is not a key.</summary>
    /// <param name="item">The input.</param>
    /// <param name="found">Receives the keys. The caller clears them, including after an exception.</param>
    /// <exception cref="CryptographicException">A key is damaged, needs another password, or is in a format that cannot be read.</exception>
    internal static void ReadKeys(InputContents item, List<InputKey> found)
    {
        var input = item.Input;
        foreach (var content in item.Contents) {
            var der = content.Der;
            switch (content.Kind) {
                case ContentKind.PrivateKey:
                    found.Add(new(input, input.RunAndNameFailure("private key", () => KeyImporter.ReadPkcs8(der))));
                    break;
                case ContentKind.EncryptedPrivateKey:
                    found.Add(new(input, ReadEncryptedKey(input, der)));
                    break;
                case ContentKind.RsaPrivateKey:
                    found.Add(new(input, new(KeyEncoding.RsaPrivateKey, der, KeyAlgorithmFamily.Rsa)));
                    break;
                case ContentKind.EcPrivateKey:
                    found.Add(new(input, new(KeyEncoding.EcPrivateKey, der, KeyAlgorithmFamily.ECDsa)));
                    break;
                case ContentKind.PublicKey:
                    found.Add(new(input, input.RunAndNameFailure("public key", () => KeyImporter.ReadSubjectPublicKeyInfo(der))));
                    break;
                case ContentKind.RsaPublicKey:
                    found.Add(new(input, new(KeyEncoding.RsaPublicKey, der, KeyAlgorithmFamily.Rsa)));
                    break;
                case ContentKind.Pkcs12:
                    ReadPkcs12Keys(input, der, found);
                    break;
                case ContentKind.LegacyEncryptedPrivateKey:
                    throw new CryptographicException(
                        $"The key in {input.Name} is encrypted in OpenSSL's old format, which .NET cannot read. "
                        + LoaderInput.OpenSslConversion);
                case ContentKind.Unknown or ContentKind.DamagedBlock when content.Label?.EndsWith("PRIVATE KEY", StringComparison.Ordinal) == true:
                    throw input.CreateUnreadableBlockException(content);
            }
        }
    }


    private static KeyCandidate ReadEncryptedKey(LoaderInput input, byte[] der)
    {
        try {
            return KeyImporter.ReadEncryptedPkcs8(input.Password, der);
        } catch (CryptographicException ex) when (IsUnsupportedScheme(ex)) {
            throw new CryptographicException(
                $"The key in {input.Name} is encrypted in a way that .NET does not support. {LoaderInput.OpenSslConversion}", ex);
        } catch (CryptographicException ex) {
            throw input.CreatePasswordException(ex);
        }
    }


    /// <summary>Whether decryption failed because of how the key is encrypted, and not because of the password.</summary>
    /// <remarks>
    /// .NET blames the password for both, but its inner exception quotes an algorithm's identifier only when it does not
    /// support the scheme. That identifier is no use in an error: for scrypt it names the cipher, which is supported.
    /// </remarks>
    private static bool IsUnsupportedScheme(CryptographicException ex)
        => ex.InnerException is CryptographicException inner && Regex.IsMatch(inner.Message, @"\d+(\.\d+){3,}");


    /// <summary>Takes the keys straight out of a PFX, where loading it as certificates would put them in a key store.</summary>
    private static void ReadPkcs12Keys(LoaderInput input, byte[] der, List<InputKey> found)
    {
        var pfx = input.RunAndNameFailure("PFX", () => Pkcs12Info.Decode(der, out _, skipCopy: true));
        var hasMac = pfx.IntegrityMode == Pkcs12IntegrityMode.Password;
        var password = hasMac ? GetPkcs12Password(input, pfx) : input.Password;

        try {
            foreach (var safe in pfx.AuthenticatedSafe) {
                if (safe.ConfidentialityMode == Pkcs12ConfidentialityMode.Password) {
                    safe.Decrypt(password);
                }
                foreach (var bag in safe.GetBags()) {
                    if (bag is Pkcs12KeyBag plain) {
                        found.Add(new(input, KeyImporter.ReadPkcs8(plain.Pkcs8PrivateKey.ToArray())));
                    } else if (bag is Pkcs12ShroudedKeyBag shrouded) {
                        found.Add(new(input, KeyImporter.ReadEncryptedPkcs8(password, shrouded.EncryptedPkcs8PrivateKey.ToArray())));
                    }
                }
            }
        } catch (CryptographicException ex) when (!hasMac) {
            //Without a MAC to check the password against, this is how a wrong one shows
            throw input.CreatePasswordException(ex);
        } catch (Exception ex) when (ex is CryptographicException or InvalidOperationException) {
            //InvalidOperationException means that a part is encrypted to a certificate and not by password
            throw new CryptographicException($"Could not read the PFX in {input.Name}: {ex.Message}", ex);
        }
    }


    /// <summary>Finds the form of the input's password that the PFX was protected with.</summary>
    /// <remarks>
    /// An absent password and an empty one are encoded differently, and tools disagree on which to use for a PFX that
    /// has none, so each stands for both.
    /// </remarks>
    private static string? GetPkcs12Password(LoaderInput input, Pkcs12Info pfx)
    {
        string?[] candidates = string.IsNullOrEmpty(input.Password) ? [null, ""] : [input.Password];
        foreach (var candidate in candidates) {
            if (input.RunAndNameFailure("PFX", () => pfx.VerifyMac(candidate))) {
                return candidate;
            }
        }
        throw input.CreatePasswordException();
    }
}
