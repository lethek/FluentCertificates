using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Text.RegularExpressions;

namespace FluentCertificates.Internals;

/// <summary>What to do about the public keys of an input.</summary>
internal enum PublicKeys
{
    /// <summary>Leave them undecoded, as they are not wanted.</summary>
    Skip,

    /// <summary>Take those that decode, to check a private key against, and pass over the rest.</summary>
    Try,

    /// <summary>Take them all, and refuse one that cannot be decoded.</summary>
    Require
}

/// <summary>Finds the keys an input holds, decrypting them as needed, without importing any.</summary>
internal static class KeyReader
{
    /// <summary>Adds each key an input holds to <paramref name="found"/>, passing over what is not a key.</summary>
    /// <param name="item">The input.</param>
    /// <param name="found">Receives the keys. The caller clears them, including after an exception.</param>
    /// <param name="publicKeys">What to do about public keys.</param>
    /// <exception cref="CryptographicException">A key is damaged, needs another password, or is in a format that cannot be read.</exception>
    internal static void ReadKeys(InputContents item, List<InputKey> found, PublicKeys publicKeys)
    {
        var input = item.Input;
        if (input is SuppliedKeyInput supplied) {
            var key = supplied.CreateKey();
            if (key.IsPrivate || publicKeys != PublicKeys.Skip) {
                found.Add(key);
            } else {
                key.Clear();
            }
            return;
        }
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
                case ContentKind.PublicKey when publicKeys != PublicKeys.Skip:
                    //Anything of the right shape is taken for one, so it may be something else altogether
                    try {
                        found.Add(new(input, input.RunAndNameFailure("public key", () => KeyImporter.ReadSubjectPublicKeyInfo(der))));
                    } catch (CryptographicException) when (publicKeys == PublicKeys.Try) { }
                    break;
                case ContentKind.RsaPublicKey when publicKeys != PublicKeys.Skip:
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
        var iterations = Pkcs12Iterations.Read(der);
        if (iterations.Mac > Pkcs12Iterations.IndividualLimit) {
            throw CreateIterationException(input);
        }

        var hasMac = pfx.IntegrityMode == Pkcs12IntegrityMode.Password;
        //Without a MAC, only decrypting tells which form of no password was used
        string?[] passwords = hasMac ? [GetPkcs12Password(input, pfx)] : GetPasswordForms(input);
        var before = found.Count;

        for (var i = 0; ; i++) {
            try {
                //Decoded again each time, as decrypting changes what was decoded
                ReadSafes(input, Pkcs12Info.Decode(der, out _, skipCopy: true), iterations, passwords[i], found);
                return;

            } catch (IterationLimitException) {
                throw;
            } catch (CryptographicException ex) when (!hasMac) {
                if (i == passwords.Length - 1) {
                    //Without a MAC to check the password against, this is how a wrong one shows
                    throw input.CreatePasswordException(ex);
                }
                found.GetRange(before, found.Count - before).ForEach(x => x.Clear());
                found.RemoveRange(before, found.Count - before);
            } catch (Exception ex) when (ex is CryptographicException or InvalidOperationException) {
                //InvalidOperationException means that a part is encrypted to a certificate and not by password
                throw new CryptographicException($"Could not read the PFX in {input.Name}: {ex.Message}", ex);
            }
        }
    }


    private static void ReadSafes(LoaderInput input, Pkcs12Info pfx, Pkcs12Iterations iterations, string? password, List<InputKey> found)
    {
        BigInteger remaining = Pkcs12Iterations.TotalLimit;

        //Counts an encrypted part or key against the limits, before it is decrypted
        void Spend(BigInteger count)
        {
            if (count > Pkcs12Iterations.IndividualLimit || count > remaining) {
                throw CreateIterationException(input);
            }
            remaining -= count;
        }

        for (var i = 0; i < pfx.AuthenticatedSafe.Count; i++) {
            var safe = pfx.AuthenticatedSafe[i];
            if (safe.ConfidentialityMode == Pkcs12ConfidentialityMode.Password) {
                Spend(iterations.Safes[i]);
                safe.Decrypt(password);
            }
            foreach (var bag in safe.GetBags()) {
                if (bag is Pkcs12KeyBag plain) {
                    found.Add(new(input, KeyImporter.ReadPkcs8(plain.Pkcs8PrivateKey.ToArray())));
                } else if (bag is Pkcs12ShroudedKeyBag shrouded) {
                    var encrypted = shrouded.EncryptedPkcs8PrivateKey;
                    Spend(Pkcs12Iterations.ReadCount(new AsnReader(encrypted, AsnEncodingRules.BER).ReadSequence()));
                    found.Add(new(input, KeyImporter.ReadEncryptedPkcs8(password, encrypted.ToArray())));
                }
            }
        }
    }


    private static IterationLimitException CreateIterationException(LoaderInput input)
        => new($"Could not read the PFX in {input.Name}: it asks for more key derivation iterations than are allowed, "
            + $"which is {Pkcs12Iterations.IndividualLimit} at a time and {Pkcs12Iterations.TotalLimit} in all.");


    /// <summary>Finds the form of the input's password that the PFX's MAC was made with.</summary>
    private static string? GetPkcs12Password(LoaderInput input, Pkcs12Info pfx)
    {
        foreach (var candidate in GetPasswordForms(input)) {
            if (input.RunAndNameFailure("PFX", () => pfx.VerifyMac(candidate))) {
                return candidate;
            }
        }
        throw input.CreatePasswordException();
    }


    /// <summary>Lists the forms that the input's password may have taken in a PFX.</summary>
    /// <remarks>
    /// An absent password and an empty one are encoded differently, and tools disagree on which to use for a PFX that
    /// has none, so each stands for both.
    /// </remarks>
    private static string?[] GetPasswordForms(LoaderInput input)
        => string.IsNullOrEmpty(input.Password) ? [null, ""] : [input.Password];


    //Told apart from the failures that a wrong password causes
    private sealed class IterationLimitException(string message) : CryptographicException(message);
}
