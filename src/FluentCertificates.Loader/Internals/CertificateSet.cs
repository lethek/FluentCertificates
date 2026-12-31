using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>The distinct certificates that the inputs of one load hold, each matched with its private key.</summary>
/// <remarks>Disposing this disposes every certificate that was not taken.</remarks>
internal sealed class CertificateSet : IDisposable
{
    private readonly List<InputCertificate> _certs = [];
    private readonly List<InputKey> _keys = [];
    private readonly List<MatchableKey> _discoveredKeys = [];
    private readonly X509KeyStorageFlags? _flags;


    private CertificateSet(X509KeyStorageFlags? flags)
        => _flags = flags;


    /// <param name="contents">What the inputs hold. It must outlive the returned set, and loses any directory file that cannot be read.</param>
    /// <param name="flags">How to store private keys, or <see langword="null"/> for the platform's default.</param>
    /// <param name="mustHavePrivateKey">Whether to throw if there is no private key.</param>
    /// <exception cref="CryptographicException">
    /// There is no certificate, there is no private key and there must be, a named private key belongs to none, or
    /// a named input cannot be read.
    /// </exception>
    internal static CertificateSet Read(LoaderContents contents, X509KeyStorageFlags? flags, bool mustHavePrivateKey = false)
    {
        var set = new CertificateSet(flags);
        try {
            //Keys first, as reading them tells a missing password from a wrong one
            foreach (var item in contents.Items.Where(x => x.Input is not DiscoveredFileInput)) {
                KeyReader.ReadKeys(item, set._keys);
            }
            contents.ReadEach(item => {
                if (item.Input is DiscoveredFileInput file) {
                    return set.AddDiscovered(item, file);
                }
                ReadCertificates(item, flags, set.Add);
                while (item.Results.TryDequeue(out var result)) {
                    set.Add(new InputCertificate(result));
                }
                return null;
            });
            if (set._certs.Count == 0) {
                throw contents.CreateNotFoundException("a certificate");
            }
            //A store or held certificate may have its own key, or else TakeOne says that none has
            if (mustHavePrivateKey && !set._keys.Exists(x => x.Candidate.IsPrivate) && set._discoveredKeys.Count == 0
                && set._certs.TrueForAll(x => x.IsFromFile && !x.Certificate.HasPrivateKey)) {
                throw contents.CreateNotFoundException("a private key");
            }
            contents.ThrowIfAnyUnrecognised();
            //A directory's keys first, so that a named one is kept where both hold it. One that belongs to no
            //certificate is passed over
            set._discoveredKeys.ForEach(x => set.Assign(x));
            foreach (var key in set._keys.Where(x => x.Candidate.IsPrivate)) {
                set.Match(key);
            }
            return set;
        } catch {
            set.Dispose();
            throw;
        }
    }


    /// <summary>Hands over the certificate with a private key or, with no private key, the leaf.</summary>
    /// <param name="mustHavePrivateKey">Whether the certificate must come with its private key.</param>
    /// <exception cref="CryptographicException">Several certificates qualify, or none does.</exception>
    internal X509Certificate2 TakeOne(bool mustHavePrivateKey)
    {
        var candidates = _certs.FindAll(x => x.HasPrivateKey);
        if (candidates.Count == 0) {
            //A directory may hold private keys that belong to nothing
            if (mustHavePrivateKey) {
                throw new CryptographicException(
                    "Expected a private key, but none could be attached to any certificate supplied: "
                    + $"{string.Join(", ", _certs.Select(x => x.Certificate.Subject))}.");
            }
            candidates = GetLeaves(FindIssuers());
        }
        if (candidates.Count != 1) {
            //Certificates that issued each other leave no leaf at all
            var described = (candidates.Count == 0 ? _certs : candidates)
                .Select(x => $"{x.Certificate.Subject} (thumbprint {x.Certificate.Thumbprint})");
            throw new CryptographicException(
                $"Expected one certificate, but any of these could be meant: {string.Join(", ", described)}. "
                + "Use LoadCertificates() to load them all, or FindCertificates() to pick one.");
        }

        var chosen = candidates[0];
        if (!TryAttachKey(chosen)) {
            //Chosen again, as it no longer counts as having a key
            return TakeOne(mustHavePrivateKey);
        }
        return Take(chosen);
    }


    /// <summary>Hands over every certificate, each leaf followed by its issuers.</summary>
    internal X509Certificate2Collection TakeAll()
    {
        _certs.ForEach(x => TryAttachKey(x));
        var result = new X509Certificate2Collection();
        foreach (var item in OrderLeafFirst()) {
            result.Add(Take(item));
        }
        return result;
    }


    /// <summary>Hands a certificate to the caller, who owns what is returned.</summary>
    private X509Certificate2 Take(InputCertificate item)
    {
        //A borrowed one stays here, to be released with everything else that is not taken
        if (item.IsBorrowed) {
            return new X509Certificate2(item.Certificate);
        }
        _certs.Remove(item);
        return item.Certificate;
    }


    /// <summary>Loads each certificate an input holds, passing over what holds none.</summary>
    /// <param name="item">The input.</param>
    /// <param name="flags">How to store the private keys of a PFX, or <see langword="null"/> for the default.</param>
    /// <param name="add">Takes each certificate, which it then owns.</param>
    /// <exception cref="CryptographicException">A certificate cannot be read.</exception>
    internal static void ReadCertificates(InputContents item, X509KeyStorageFlags? flags, Action<X509Certificate2> add)
    {
        var input = item.Input;
        foreach (var content in item.Contents) {
            if (content.IsUnreadableCertificate) {
                throw input.CreateUnreadableBlockException(content);
            }
            //A structure of another kind loads nothing, so what it would be called is never used
            var what = content.Kind switch {
                ContentKind.CertificateBundle => "PKCS#7 bundle",
                ContentKind.Pkcs12 => "PFX",
                _ => "certificate"
            };
            var found = input.RunAndNameFailure(content.AddLine(what),
                () => LoadContent(content, input.Password, flags ?? X509KeyStorageFlags.DefaultKeySet));
            foreach (var cert in found) {
                add(cert);
            }
        }
    }


    /// <summary>Loads the certificates one structure holds, which is none if it is of another kind.</summary>
    internal static X509Certificate2Collection LoadContent(Content content, string? password, X509KeyStorageFlags flags)
        => content.Kind switch {
            ContentKind.Certificate => [CertTools.LoadCertificate(content.Der)],
            ContentKind.CertificateBundle => CertTools.LoadPkcs7Collection(content.Der),
            ContentKind.Pkcs12 => CertTools.LoadPkcs12Collection(content.Der, password, flags),
            _ => []
        };


    private void Add(X509Certificate2 cert)
        => Add(new InputCertificate(cert));


    /// <summary>Adds a certificate, or keeps the better of it and the copy already here and releases the other.</summary>
    private void Add(InputCertificate item)
    {
        var index = _certs.FindIndex(x => x.Certificate.RawDataMemory.Span.SequenceEqual(item.Certificate.RawDataMemory.Span));
        if (index < 0) {
            _certs.Add(item);
            return;
        }
        var (kept, dropped) = item.IsPreferredTo(_certs[index]) ? (item, _certs[index]) : (_certs[index], item);
        kept.IsFromFile |= dropped.IsFromFile;
        _certs[index] = kept;
        dropped.Release();
    }


    /// <summary>Reads one directory file, keeping nothing of it unless all of it can be read.</summary>
    /// <returns>What to report of the file, or null.</returns>
    private Exception? AddDiscovered(InputContents item, DiscoveredFileInput file)
    {
        var certs = file.ReadCertificates(item.Contents, _flags);
        var keys = new List<MatchableKey>();
        try {
            keys = MatchableKey.ReadAll(item);

            var failure = certs.Count == 0 ? file.GetNoCertificateFailure(item.Contents) : null;
            foreach (var cert in certs) {
                Add(cert);
            }
            certs.Clear();
            _discoveredKeys.AddRange(keys);
            keys.Clear();
            return failure;

        } finally {
            foreach (var cert in certs) {
                cert.Dispose();
            }
            keys.ForEach(x => x.Key.Clear());
        }
    }


    private void Match(InputKey key)
    {
        var matchable = MatchableKey.Import(key);
        if (Assign(matchable)) {
            return;
        }
        //No file holds it, or Assign would have found it
        if (_certs.Find(x => matchable.BelongsTo(x.Certificate)) is { } other) {
            throw new CryptographicException(
                $"The {key.Describe()} belongs to {other.Certificate.Subject}, which came from a store, held certificates "
                + "or a custom source. A key is attached only to a certificate from a file, PEM text or data.");
        }
        throw new CryptographicException(
            $"The {key.Describe()} does not belong to any certificate supplied: "
            + $"{string.Join(", ", _certs.Select(x => x.Certificate.Subject))}.");
    }


    /// <summary>Gives a private key to each certificate from a file, PEM text or data that it belongs to.</summary>
    /// <returns>Whether it belongs to any.</returns>
    private bool Assign(MatchableKey key)
    {
        var matches = _certs.FindAll(x => x.IsFromFile && key.BelongsTo(x.Certificate));
        matches.ForEach(x => x.Key = key.Key);
        return matches.Count > 0;
    }


    /// <summary>Copies a certificate with its private key attached, and disposes the one given.</summary>
    /// <param name="key">The certificate's private key.</param>
    /// <param name="bare">The certificate without it.</param>
    /// <param name="loaderFlags">How the loader stores keys, which a directory's own flags override.</param>
    /// <returns>
    /// The copy, or null if a directory's key could not be attached, which is reported and leaves the certificate as it
    /// was. A named key throws.
    /// </returns>
    internal static X509Certificate2? AttachKey(InputKey key, X509Certificate2 bare, X509KeyStorageFlags? loaderFlags)
    {
        var flags = (key.Input as DiscoveredFileInput)?.Directory.KeyStorageFlags ?? loaderFlags;
        try {
            using var imported = key.Import(GetKeyFamily(key, bare));
            var withKey = key.Input.RunAndNameFailure("private key", () => Store(imported.CopyToCertificate(bare), flags));
            bare.Dispose();
            return withKey;
        } catch (Exception ex) when (key.Input is DiscoveredFileInput file) {
            file.Report(ex);
            return null;
        }
    }


    /// <summary>Attaches the key found for a certificate, if there is one and it has none yet.</summary>
    /// <returns>False if the key could not be attached, which leaves the certificate without it.</returns>
    private bool TryAttachKey(InputCertificate item)
    {
        if (item.Key is not { } key || item.Certificate.HasPrivateKey) {
            return true;
        }
        if (AttachKey(key, item.Certificate, _flags) is { } withKey) {
            item.Certificate = withKey;
            return true;
        }
        item.Key = null;
        return false;
    }


    /// <summary>
    /// Finds the family to import a key as. .NET will attach an elliptic-curve key only as the kind that the
    /// certificate's key usage allows.
    /// </summary>
    private static KeyAlgorithmFamily? GetKeyFamily(InputKey key, X509Certificate2 cert)
    {
        if (key.Candidate.Family != KeyAlgorithmFamily.ECDsa) {
            return null;
        }
        using var ecdsa = cert.GetECDsaPublicKey();
        return ecdsa is null ? KeyAlgorithmFamily.ECDiffieHellman : null;
    }


    /// <summary>Stores a certificate's private key as asked. Takes ownership of the certificate.</summary>
    private static X509Certificate2 Store(X509Certificate2 cert, X509KeyStorageFlags? flags)
    {
        //Windows TLS refuses a key held only in memory
        flags ??= OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : null;
        if (flags is null) {
            return cert;
        }
        using (cert) {
            return CertTools.ReloadWithFlags(cert, flags.Value);
        }
    }


    /// <summary>Finds the certificates that issued none of the others.</summary>
    private static List<InputCertificate> GetLeaves(Dictionary<InputCertificate, List<InputCertificate>> issuers)
    {
        var haveIssued = issuers.Values.SelectMany(x => x).ToHashSet();
        return issuers.Keys.Where(x => !haveIssued.Contains(x)).ToList();
    }


    private List<InputCertificate> OrderLeafFirst()
    {
        var issuers = FindIssuers();
        var ordered = new List<InputCertificate>();
        foreach (var leaf in GetLeaves(issuers).OrderByDescending(x => x.HasPrivateKey)) {
            ordered.Add(leaf);
            for (var i = ordered.Count - 1; i < ordered.Count; i++) {
                ordered.AddRange(issuers[ordered[i]].FindAll(x => !ordered.Contains(x)));
            }
        }
        //Certificates that issued each other are reached from no leaf
        ordered.AddRange(_certs.FindAll(x => !ordered.Contains(x)));
        return ordered;
    }


    /// <summary>Finds which certificates issued each one, going by name. A self-issued certificate has no issuers.</summary>
    private Dictionary<InputCertificate, List<InputCertificate>> FindIssuers()
    {
        var names = X500NameComparer.Values;
        var bySubject = _certs.ToLookup(x => x.Certificate.SubjectName, names);
        return _certs.ToDictionary(x => x, x => names.Equals(x.Certificate.IssuerName, x.Certificate.SubjectName)
            ? []
            : bySubject[x.Certificate.IssuerName].ToList());
    }


    public void Dispose()
    {
        _certs.ForEach(x => x.Release());
        _keys.ForEach(x => x.Clear());
        _discoveredKeys.ForEach(x => x.Key.Clear());
    }
}
