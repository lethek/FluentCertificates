using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>The distinct certificates that the inputs of one load hold, each matched with its private key.</summary>
/// <remarks>Disposing this disposes every certificate that was not taken.</remarks>
internal sealed class CertificateSet : IDisposable
{
    private readonly List<InputCertificate> _certs = [];
    private readonly List<InputKey> _keys = [];
    private readonly KeyRing _ring = new();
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
            foreach (var item in contents.Inputs.Where(x => !x.Input.SkipsFailures)) {
                KeyReader.ReadKeys(item, set._keys, PublicKeys.Skip);
            }
            contents.ReadEach(item => {
                if (item.Input.SkipsFailures) {
                    return set.AddDiscovered(item);
                }
                foreach (var cert in item.Input.ReadCertificates(item.Contents, flags)) {
                    set.Add(cert);
                }
                return null;
            }, held => {
                while (held.Results.TryDequeue(out var result)) {
                    set.Add(new InputCertificate(result));
                }
            });
            if (set._certs.Count == 0) {
                throw contents.CreateNotFoundException("a certificate");
            }
            //A store or held certificate may have its own key, or else TakeOne says that none has
            if (mustHavePrivateKey && !set._keys.Exists(x => x.IsPrivate) && set._ring.IsEmpty
                && set._certs.TrueForAll(x => x.IsFromFile && !x.Certificate.HasPrivateKey)) {
                throw contents.CreateNotFoundException("a private key");
            }
            contents.ThrowIfAnyUnrecognised();
            //A named key must belong to a certificate, and a directory's that belongs to none is passed over
            foreach (var key in set._keys.Where(x => x.IsPrivate)) {
                set.AddNamed(key);
            }
            set.AssignKeys();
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
    private Exception? AddDiscovered(InputContents item)
    {
        var certs = item.Input.ReadCertificates(item.Contents, _flags);
        var keys = new List<MatchableKey>();
        try {
            keys = MatchableKey.ReadAll(item);

            var failure = certs.Count == 0 ? item.Input.GetNoCertificateFailure(item.Contents) : null;
            foreach (var cert in certs) {
                Add(cert);
            }
            certs.Clear();
            _ring.AddRange(keys);
            keys.Clear();
            return failure;

        } finally {
            foreach (var cert in certs) {
                cert.Dispose();
            }
            keys.ForEach(x => x.Key.Clear());
        }
    }


    /// <summary>Adds a named key, and refuses one that belongs to no certificate it can be attached to.</summary>
    private void AddNamed(InputKey key)
    {
        var matchable = MatchableKey.Import(key);
        _ring.AddRange([matchable]);
        if (_certs.Exists(x => matchable.BelongsTo(x.Certificate))) {
            return;
        }
        throw new CryptographicException(
            $"The {key.Describe()} does not belong to any certificate supplied: "
            + $"{string.Join(", ", _certs.Select(x => x.Certificate.Subject))}.");
    }


    /// <summary>Gives each certificate the private key that belongs to it.</summary>
    private void AssignKeys()
    {
        foreach (var item in _certs) {
            item.Key = _ring.Find(item.Certificate.GetPublicKey())?.Key;
        }
    }


    /// <summary>Copies a certificate with its private key attached. The one given stays the caller's to let go of.</summary>
    /// <param name="key">The certificate's private key.</param>
    /// <param name="bare">The certificate without it.</param>
    /// <param name="loaderFlags">How the loader stores keys, which a directory's own flags override.</param>
    /// <returns>
    /// The copy, or null if a directory's key could not be attached, which is reported and leaves the certificate as it
    /// was. A named key throws.
    /// </returns>
    internal static X509Certificate2? AttachKey(InputKey key, X509Certificate2 bare, X509KeyStorageFlags? loaderFlags)
    {
        var flags = key.Input.GetKeyStorageFlags(loaderFlags);
        try {
            if (key.Held is { } held) {
                return AttachHeldKey(key, held, bare);
            }
            using var imported = key.Import(GetKeyFamily(key, bare));
            return key.Input.RunAndNameFailure("private key", () => Store(imported.CopyToCertificate(bare), flags));
        } catch (Exception ex) when (key.Input.SkipsFailures) {
            key.Input.Report(ex);
            return null;
        }
    }


    /// <summary>
    /// Attaches the caller's key as it is, where it cannot be exported. The storage flags do not apply, as applying them
    /// takes an export.
    /// </summary>
    /// <exception cref="NotSupportedException">The platform cannot attach a key that it cannot export.</exception>
    private static X509Certificate2 AttachHeldKey(InputKey key, CertificateKey held, X509Certificate2 bare)
    {
        try {
            return held.CopyToCertificate(bare);
        } catch (Exception ex) when (ex is CryptographicException or ArgumentException) {
            //An ArgumentException is an ECDSA key refused for a certificate which only agrees keys, or the reverse
            throw new NotSupportedException(
                $"The {key.Describe()} cannot be exported, and this platform cannot attach it as it is: {ex.Message}", ex);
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
            item.Replace(withKey);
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
        if (key.Candidate.Family is not (KeyAlgorithmFamily.ECDsa or KeyAlgorithmFamily.ECDiffieHellman)) {
            return null;
        }
        try {
            using var ecdsa = cert.GetECDsaPublicKey();
            return ecdsa is null ? KeyAlgorithmFamily.ECDiffieHellman : KeyAlgorithmFamily.ECDsa;

        } catch (CryptographicException) {
            //Windows cannot read a compressed point, which it only tries to do where the key usage allows ECDSA
            return KeyAlgorithmFamily.ECDsa;
        }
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
        _ring.Dispose();
    }
}
