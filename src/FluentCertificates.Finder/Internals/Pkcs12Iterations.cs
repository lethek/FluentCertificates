using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>The key derivation iterations that the parts of a PFX ask for, read without doing any of the work.</summary>
/// <remarks>
/// A file can ask for billions. The limits are those of the platform's <c>Pkcs12LoaderLimits.Defaults</c>, which its
/// finder applies to certificates and which do not reach the keys read here. They are written out because .NET 8 has
/// no such type.
/// </remarks>
/// <param name="Mac">The count of the MAC, or zero if there is none. It does not count towards the total.</param>
/// <param name="Safes">The count of each part of the authenticated safe, which is zero for an unencrypted one.</param>
internal sealed record Pkcs12Iterations(BigInteger Mac, IReadOnlyList<BigInteger> Safes)
{
    /// <summary>The most that one derivation may ask for.</summary>
    internal const int IndividualLimit = 300_000;

    /// <summary>The most that the encrypted parts and keys of one file may ask for together.</summary>
    internal const int TotalLimit = 1_000_000;

    private const string EncryptedData = "1.2.840.113549.1.7.6";
    private const string Pbes2 = "1.2.840.113549.1.5.13";
    private const string Pbkdf2 = "1.2.840.113549.1.5.12";


    /// <param name="der">A PFX that has been decoded once already, so its outline is known to be sound.</param>
    internal static Pkcs12Iterations Read(ReadOnlyMemory<byte> der)
    {
        var context0 = new Asn1Tag(TagClass.ContextSpecific, 0);
        var pfx = new AsnReader(der, AsnEncodingRules.BER).ReadSequence();
        pfx.ReadInteger();

        var authSafe = pfx.ReadSequence();
        authSafe.ReadObjectIdentifier();
        var safes = new List<BigInteger>();
        //This copy holds any private key that is not encrypted
        var contents = authSafe.ReadSequence(context0).ReadOctetString();
        try {
            var reader = new AsnReader(contents, AsnEncodingRules.BER).ReadSequence();
            while (reader.HasData) {
                var safe = reader.ReadSequence();
                if (safe.ReadObjectIdentifier() != EncryptedData) {
                    safes.Add(0);
                    continue;
                }
                var data = safe.ReadSequence(context0).ReadSequence();
                data.ReadInteger();
                var encrypted = data.ReadSequence();
                encrypted.ReadObjectIdentifier();
                safes.Add(ReadCount(encrypted));
            }
        } finally {
            CryptographicOperations.ZeroMemory(contents);
        }

        BigInteger mac = 0;
        if (pfx.HasData) {
            var macData = pfx.ReadSequence();
            macData.ReadSequence();
            macData.ReadOctetString();
            mac = macData.HasData ? macData.ReadInteger() : 1;
        }
        return new(mac, safes);
    }


    /// <summary>Reads the count from the algorithm identifier that comes next, as in a shrouded key bag.</summary>
    /// <returns>
    /// The count, or zero if this is not password-based encryption that .NET knows, which decrypting refuses without
    /// deriving anything.
    /// </returns>
    internal static BigInteger ReadCount(AsnReader reader)
    {
        try {
            var algorithm = reader.ReadSequence();
            var scheme = algorithm.ReadObjectIdentifier();
            var parameters = algorithm.ReadSequence();
            if (scheme == Pbes2) {
                var derivation = parameters.ReadSequence();
                if (derivation.ReadObjectIdentifier() != Pbkdf2) {
                    return 0;
                }
                parameters = derivation.ReadSequence();
            }
            //The salt
            parameters.ReadEncodedValue();
            return parameters.ReadInteger();

        } catch (AsnContentException) {
            return 0;
        }
    }
}
