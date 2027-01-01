using System.Security.Cryptography;

namespace FluentCertificates.Internals;

/// <summary>What every input of one load was found to hold.</summary>
/// <remarks>
/// Any of it may be a private key, so disposing this clears all of it. A result that outlives the load must hold a
/// copy.
/// </remarks>
internal sealed class FinderContents : IDisposable
{
    private readonly List<ReadItem> _items = [];


    /// <param name="requests">What to read.</param>
    /// <param name="filter">
    /// What to search the sources that hold certificates only with, or <see langword="null"/> not to read them.
    /// </param>
    internal static FinderContents Read(IReadOnlyCollection<ReadRequest> requests, CertificateFilter? filter = null)
    {
        var contents = new FinderContents();
        try {
            foreach (var (input, holder) in requests) {
                try {
                    if (input != null) {
                        contents._items.Add(new InputContents(input, input.ReadContents()));
                    } else if (filter != null) {
                        var held = new HeldContents();
                        contents._items.Add(held);
                        foreach (var result in holder!.Find(filter)) {
                            held.Results.Enqueue(result);
                        }
                    }
                } catch (Exception ex) when (input is { SkipsFailures: true }) {
                    input.Report(ex);
                }
            }
            return contents;
        } catch {
            contents.Dispose();
            throw;
        }
    }


    /// <summary>The asynchronous counterpart of <see cref="Read"/>.</summary>
    internal static async ValueTask<FinderContents> ReadAsync(
        IReadOnlyCollection<ReadRequest> requests,
        CancellationToken cancellationToken,
        CertificateFilter? filter = null)
    {
        var contents = new FinderContents();
        try {
            foreach (var (input, holder) in requests) {
                cancellationToken.ThrowIfCancellationRequested();
                try {
                    if (input != null) {
                        contents._items.Add(new InputContents(input, await input.ReadContentsAsync(cancellationToken).ConfigureAwait(false)));
                    } else if (filter != null) {
                        var held = new HeldContents();
                        contents._items.Add(held);
                        await foreach (var result in holder!.FindAsync(filter, cancellationToken).ConfigureAwait(false)) {
                            held.Results.Enqueue(result);
                        }
                    }
                } catch (Exception ex) when (ex is not OperationCanceledException && input is { SkipsFailures: true }) {
                    input.Report(ex);
                }
            }
            cancellationToken.ThrowIfCancellationRequested();
            return contents;
        } catch {
            contents.Dispose();
            throw;
        }
    }


    /// <summary>The inputs in the order they were added, each with what it holds.</summary>
    internal IEnumerable<InputContents> Inputs => _items.OfType<InputContents>();


    /// <summary>
    /// Reads each input in turn. A directory file that cannot be read is dropped and reported, and one the caller
    /// named throws.
    /// </summary>
    /// <param name="read">
    /// Reads one input, and must keep nothing of it if it throws. It returns what to report of a directory file that
    /// is read all the same, or null.
    /// </param>
    /// <param name="take">Takes the certificates of a source that holds nothing else, in its turn.</param>
    internal void ReadEach(Func<InputContents, Exception?> read, Action<HeldContents>? take = null)
    {
        for (var i = 0; i < _items.Count;) {
            if (_items[i] is not InputContents item) {
                take?.Invoke((HeldContents)_items[i++]);
                continue;
            }
            Exception? failure;
            try {
                failure = read(item);
                i++;
            } catch (Exception ex) when (item.Input.SkipsFailures) {
                Clear(item.Contents);
                _items.RemoveAt(i);
                failure = ex;
            }
            //Outside the try, so that an exception from the caller's callback is not taken for a bad file
            if (failure != null) {
                item.Input.Report(failure);
            }
        }
    }


    /// <summary>Refuses a named input in which nothing at all is recognised, as the caller named it and it cannot be read.</summary>
    /// <remarks>
    /// Call this once what was asked for is known to be there, since <see cref="CreateNotFoundException"/> says more when
    /// it is not. Call it before reporting any other mistake, which the input may be the cause of.
    /// </remarks>
    /// <exception cref="CryptographicException">An input holds neither a PEM block nor binary data of a known kind.</exception>
    internal void ThrowIfAnyUnrecognised()
    {
        var unrecognised = Inputs.FirstOrDefault(item => !item.Input.SkipsFailures
            && item.Contents.All(x => x is { Kind: ContentKind.Unknown, Label: null }));
        if (unrecognised != null) {
            throw new CryptographicException($"Could not read {unrecognised.Input.Name}, which holds {DescribeContents(unrecognised)}.");
        }
    }


    /// <summary>Creates the error for inputs that do not hold what was asked for, saying what each does hold.</summary>
    /// <param name="wanted">What was asked for, with its article, such as "a private key".</param>
    internal CryptographicException CreateNotFoundException(string wanted)
    {
        var inputs = Inputs.Select(x => $"{x.Input.Name} holds {DescribeContents(x)}")
            .ToList();
        //Empty where no file, PEM text or data was read, as with a store or an empty directory
        return new($"Expected {wanted}, but {(inputs.Count == 0 ? "nothing was read" : string.Join(", ", inputs))}.");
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
        foreach (var item in Inputs) {
            Clear(item.Contents);
        }
        //Read, but never taken into a certificate set
        foreach (var held in _items.OfType<HeldContents>()) {
            while (held.Results.TryDequeue(out var result)) {
                result.Source.Release(result);
            }
        }
    }


    /// <summary>Zeroes the bytes of each structure, any of which may be a private key.</summary>
    internal static void Clear(IEnumerable<Content> contents)
    {
        foreach (var content in contents) {
            CryptographicOperations.ZeroMemory(content.Der);
        }
    }
}
