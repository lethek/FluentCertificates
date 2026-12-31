using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>The distinct certificates that the inputs of one load hold, each matched with its private key.</summary>
/// <remarks>Disposing this disposes every certificate that was not taken.</remarks>
internal sealed class CertificateSet : IDisposable
{
    private readonly List<InputCertificate> _certs = [];
    private readonly List<InputKey> _keys = [];
    private readonly List<(InputKey Key, byte[] PublicKey)> _discoveredKeys = [];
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
            foreach (var (key, publicKey) in set._discoveredKeys) {
                set.Assign(key, publicKey);
            }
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
            var der = content.Der;
            X509Certificate2Collection found = content.Kind switch {
                ContentKind.Certificate => [input.RunAndNameFailure(content.AddLine("certificate"), () => CertTools.LoadCertificate(der))],
                ContentKind.CertificateBundle => input.RunAndNameFailure(content.AddLine("PKCS#7 bundle"), () => CertTools.LoadPkcs7Collection(der)),
                ContentKind.Pkcs12 => input.RunAndNameFailure(content.AddLine("PFX"), () => CertTools.LoadPkcs12Collection(
                    der, input.Password, flags ?? X509KeyStorageFlags.DefaultKeySet)),
                _ => []
            };
            foreach (var cert in found) {
                add(cert);
            }
        }
    }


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
        var certs = new List<X509Certificate2>();
        var keys = new List<InputKey>();
        try {
            foreach (var content in item.Contents) {
                certs.AddRange(file.Directory.ReadContent(content, file.Directory.GetPkcs12Flags(_flags)));
            }
            KeyReader.ReadKeys(item, keys);
            //Imported now, so that a file holding a key this platform cannot import is skipped whole
            var privateKeys = keys.Where(x => x.Candidate.IsPrivate).Select(x => (Key: x, PublicKey: GetPublicKey(x))).ToList();

            var failure = certs.Count == 0 ? file.GetNoCertificateFailure(item.Contents) : null;
            certs.ForEach(Add);
            certs.Clear();
            _discoveredKeys.AddRange(privateKeys);
            keys.RemoveAll(x => x.Candidate.IsPrivate);
            return failure;

        } finally {
            certs.ForEach(x => x.Dispose());
            keys.ForEach(x => x.Clear());
        }
    }


    private void Match(InputKey key)
    {
        if (!Assign(key, GetPublicKey(key))) {
            throw new CryptographicException(
                $"The {key.Describe()} does not belong to any certificate supplied: "
                + $"{string.Join(", ", _certs.Select(x => x.Certificate.Subject))}.");
        }
    }


    /// <summary>Gives a private key to each certificate from a file, PEM text or data that it belongs to.</summary>
    /// <returns>Whether it belongs to any.</returns>
    private bool Assign(InputKey key, byte[] publicKey)
    {
        var matches = _certs.FindAll(x => x.IsFromFile && x.Certificate.GetPublicKey().AsSpan().SequenceEqual(publicKey));
        matches.ForEach(x => x.Key = key);
        return matches.Count > 0;
    }


    /// <summary>The key alone and not its algorithm identifier, which can be written in more than one way.</summary>
    internal static byte[] GetPublicKey(InputKey key)
    {
        using var imported = key.Import(null);
        return PublicKey.CreateFromSubjectPublicKeyInfo(imported.ExportSubjectPublicKeyInfo(), out _).EncodedKeyValue.RawData;
    }


    /// <summary>Copies a certificate with its private key attached, leaving the one given to the caller to dispose.</summary>
    /// <param name="key">The certificate's private key.</param>
    /// <param name="bare">The certificate without it.</param>
    /// <param name="loaderFlags">How the loader stores keys, which a directory's own flags override.</param>
    internal static X509Certificate2 CopyWithKey(InputKey key, X509Certificate2 bare, X509KeyStorageFlags? loaderFlags)
    {
        var flags = (key.Input as DiscoveredFileInput)?.Directory.KeyStorageFlags ?? loaderFlags;
        using var imported = key.Import(GetKeyFamily(key, bare));
        return key.Input.RunAndNameFailure("private key", () => Store(imported.CopyToCertificate(bare), flags));
    }


    /// <summary>Attaches the key found for a certificate, if there is one and it has none yet.</summary>
    /// <returns>
    /// False if a directory's key could not be attached, which is reported and leaves the certificate without it. A
    /// named key throws.
    /// </returns>
    private bool TryAttachKey(InputCertificate item)
    {
        if (item.Key is not { } key || item.Certificate.HasPrivateKey) {
            return true;
        }
        var bare = item.Certificate;
        Exception failure;
        try {
            item.Certificate = CopyWithKey(key, bare, _flags);
            bare.Dispose();
            return true;
        } catch (Exception ex) when (key.Input is DiscoveredFileInput) {
            failure = ex;
        }
        item.Key = null;
        ((DiscoveredFileInput)key.Input).Report(failure);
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
