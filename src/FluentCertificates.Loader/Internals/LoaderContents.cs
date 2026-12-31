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


    /// <summary>Creates the error for inputs that do not hold what was asked for, saying what each does hold.</summary>
    /// <param name="wanted">What was asked for, with its article, such as "a private key".</param>
    internal CryptographicException CreateNotFoundException(string wanted)
    {
        var inputs = _items.Select(item => {
            var kinds = item.Contents.Select(Describe).Distinct().ToList();
            return $"{item.Input.Name} holds {(kinds.Count == 0 ? "nothing recognisable" : string.Join(" and ", kinds))}";
        });
        return new($"Expected {wanted}, but {string.Join(", ", inputs)}.");
    }


    private static string Describe(Content content)
        => content.Kind switch {
            ContentKind.Certificate => "a certificate",
            ContentKind.CertificateBundle => "a PKCS#7 bundle",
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
