using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>What every input of one load was found to hold.</summary>
/// <remarks>
/// Any of it may be a private key, so disposing this clears all of it. A result that outlives the load must hold a
/// copy.
/// </remarks>
internal sealed class LoaderContents : IDisposable
{
    private readonly List<InputContents> _items = [];


    /// <exception cref="InvalidOperationException">There are no inputs.</exception>
    internal static LoaderContents Read(IReadOnlyCollection<LoaderInput> inputs)
    {
        ThrowIfEmpty(inputs);

        var contents = new LoaderContents();
        try {
            foreach (var input in inputs) {
                contents._items.Add(new(input, input.ReadContents()));
            }
            return contents;
        } catch {
            contents.Dispose();
            throw;
        }
    }


    /// <summary>The asynchronous counterpart of <see cref="Read"/>.</summary>
    /// <exception cref="InvalidOperationException">There are no inputs.</exception>
    internal static async ValueTask<LoaderContents> ReadAsync(IReadOnlyCollection<LoaderInput> inputs, CancellationToken cancellationToken)
    {
        ThrowIfEmpty(inputs);

        var contents = new LoaderContents();
        try {
            foreach (var input in inputs) {
                cancellationToken.ThrowIfCancellationRequested();
                contents._items.Add(new(input, await input.ReadContentsAsync(cancellationToken).ConfigureAwait(false)));
            }
            cancellationToken.ThrowIfCancellationRequested();
            return contents;
        } catch {
            contents.Dispose();
            throw;
        }
    }


    private static void ThrowIfEmpty(IReadOnlyCollection<LoaderInput> inputs)
    {
        if (inputs.Count == 0) {
            throw new InvalidOperationException("There is nothing to load. Add an input with AddFile, AddPem or AddData first.");
        }
    }


    /// <summary>The inputs in the order they were added, each with what it holds.</summary>
    internal IReadOnlyList<InputContents> Items => _items;


    /// <summary>Refuses an input in which nothing at all is recognised, as the caller named it and it cannot be read.</summary>
    /// <remarks>
    /// Call this once what was asked for is known to be there, since <see cref="CreateNotFoundException"/> says more when
    /// it is not. Call it before reporting any other mistake, which the input may be the cause of.
    /// </remarks>
    /// <exception cref="CryptographicException">An input holds neither a PEM block nor binary data of a known kind.</exception>
    internal void ThrowIfAnyUnrecognised()
    {
        var unrecognised = _items.Find(item => item.Contents.All(x => x is { Kind: ContentKind.Unknown, Label: null }));
        if (unrecognised != null) {
            throw new CryptographicException($"Could not read {unrecognised.Input.Name}, which holds {DescribeContents(unrecognised)}.");
        }
    }


    /// <summary>Creates the error for inputs that do not hold what was asked for, saying what each does hold.</summary>
    /// <param name="wanted">What was asked for, with its article, such as "a private key".</param>
    internal CryptographicException CreateNotFoundException(string wanted)
    {
        var inputs = _items.Select(x => $"{x.Input.Name} holds {DescribeContents(x)}");
        return new($"Expected {wanted}, but {string.Join(", ", inputs)}.");
    }


    private static string DescribeContents(InputContents item)
        => item.Contents.Count == 0 ? "nothing recognisable" : string.Join(" and ", item.Contents.Select(Describe).Distinct());


    private static string Describe(Content content)
        => content.Kind switch {
            ContentKind.Certificate => "a certificate",
            ContentKind.CertificateBundle => "a PKCS#7 bundle",
            ContentKind.OtherPkcs7 => "a PKCS#7 message that is not a certificate bundle",
            ContentKind.Pkcs12 => "a PFX without one",
            ContentKind.PrivateKey or ContentKind.RsaPrivateKey or ContentKind.EcPrivateKey => "a private key",
            ContentKind.EncryptedPrivateKey or ContentKind.LegacyEncryptedPrivateKey => "an encrypted private key",
            ContentKind.PublicKey or ContentKind.RsaPublicKey => "a public key",
            ContentKind.CertificateSigningRequest => "a certificate signing request",
            ContentKind.CertificateRevocationList => "a certificate revocation list",
            ContentKind.DamagedBlock => $"a damaged {content.Label} block",
            _ => content.Label is null ? "binary data that is not recognised" : $"an unrecognised {content.Label} block"
        };


    public void Dispose()
    {
        foreach (var content in _items.SelectMany(x => x.Contents)) {
            CryptographicOperations.ZeroMemory(content.Der);
        }
    }
}
