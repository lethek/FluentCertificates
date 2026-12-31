using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>The distinct certificates that the inputs of one load hold, each matched with its private key.</summary>
/// <remarks>Disposing this disposes every certificate that was not taken.</remarks>
internal sealed class CertificateSet : IDisposable
{
    private readonly List<InputCertificate> _certs = [];
    private readonly List<InputKey> _keys = [];
    private readonly X509KeyStorageFlags? _flags;


    private CertificateSet(X509KeyStorageFlags? flags)
        => _flags = flags;


    /// <param name="contents">What the inputs hold. It must outlive the returned set.</param>
    /// <param name="flags">How to store private keys, or <see langword="null"/> for the platform's default.</param>
    /// <param name="mustHavePrivateKey">Whether to throw if there is no private key.</param>
    /// <exception cref="CryptographicException">
    /// There is no certificate, there is no private key and there must be, a private key belongs to none, or something
    /// cannot be read.
    /// </exception>
    internal static CertificateSet Read(LoaderContents contents, X509KeyStorageFlags? flags, bool mustHavePrivateKey = false)
    {
        var set = new CertificateSet(flags);
        try {
            //Keys first, as reading them tells a missing password from a wrong one
            foreach (var item in contents.Items) {
                KeyReader.ReadKeys(item, set._keys);
            }
            foreach (var item in contents.Items) {
                ReadCertificates(item, flags, set.Add);
            }
            if (set._certs.Count == 0) {
                throw contents.CreateNotFoundException("a certificate");
            }
            if (mustHavePrivateKey && !set._keys.Exists(x => x.Candidate.IsPrivate)) {
                throw contents.CreateNotFoundException("a private key");
            }
            contents.ThrowIfAnyUnrecognised();
            foreach (var key in set._keys.Where(x => x.Candidate.IsPrivate)) {
                set.Match(key);
            }
            return set;
        } catch {
            set.Dispose();
            throw;
        }
    }


    /// <summary>Hands over the certificate a private key belongs to or, with no private key, the leaf.</summary>
    /// <exception cref="CryptographicException">Several certificates qualify.</exception>
    internal X509Certificate2 TakeOne()
    {
        var candidates = _certs.FindAll(x => x.Key != null);
        if (candidates.Count == 0) {
            candidates = GetLeaves(FindIssuers());
        }
        if (candidates.Count != 1) {
            //Certificates that issued each other leave no leaf at all
            var described = (candidates.Count == 0 ? _certs : candidates)
                .Select(x => $"{x.Certificate.Subject} (thumbprint {x.Certificate.Thumbprint})");
            throw new CryptographicException(
                $"Expected one certificate, but any of these could be meant: {string.Join(", ", described)}. "
                + "Use LoadCertificates() to load them all.");
        }

        var chosen = candidates[0];
        AttachKey(chosen);
        _certs.Remove(chosen);
        return chosen.Certificate;
    }


    /// <summary>Hands over every certificate, each leaf followed by its issuers.</summary>
    internal X509Certificate2Collection TakeAll()
    {
        _certs.ForEach(AttachKey);
        var result = new X509Certificate2Collection();
        foreach (var item in OrderLeafFirst()) {
            result.Add(item.Certificate);
        }
        _certs.Clear();
        return result;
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


    /// <summary>Adds a certificate, or disposes it if it is already here.</summary>
    /// <remarks>Which copy came with a private key does not matter, as the key is matched to the one that is kept.</remarks>
    private void Add(X509Certificate2 cert)
    {
        if (_certs.Exists(x => x.Certificate.RawDataMemory.Span.SequenceEqual(cert.RawDataMemory.Span))) {
            cert.Dispose();
        } else {
            _certs.Add(new(cert));
        }
    }


    private void Match(InputKey key)
    {
        using var imported = key.Import(null);
        //The key alone and not its algorithm identifier, which can be written in more than one way
        var publicKey = PublicKey.CreateFromSubjectPublicKeyInfo(imported.ExportSubjectPublicKeyInfo(), out _).EncodedKeyValue.RawData;
        var matches = _certs.FindAll(x => x.Certificate.GetPublicKey().AsSpan().SequenceEqual(publicKey));
        if (matches.Count == 0) {
            throw new CryptographicException(
                $"The {key.Describe()} does not belong to any certificate supplied: "
                + $"{string.Join(", ", _certs.Select(x => x.Certificate.Subject))}.");
        }
        matches.ForEach(x => x.Key = key);
    }


    private void AttachKey(InputCertificate item)
    {
        if (item.Key is not { } key || item.Certificate.HasPrivateKey) {
            return;
        }
        var bare = item.Certificate;
        using var imported = key.Import(GetKeyFamily(key, bare));
        item.Certificate = key.Input.RunAndNameFailure("private key", () => Store(imported.CopyToCertificate(bare)));
        bare.Dispose();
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
    private X509Certificate2 Store(X509Certificate2 cert)
    {
        //Windows TLS refuses a key held only in memory
        var flags = _flags ?? (OperatingSystem.IsWindows() ? X509KeyStorageFlags.DefaultKeySet : null);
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
        foreach (var leaf in GetLeaves(issuers).OrderByDescending(x => x.Key != null)) {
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
        _certs.ForEach(x => x.Certificate.Dispose());
        _keys.ForEach(x => x.Clear());
    }
}
