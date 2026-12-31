using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>
/// Something to read for content, and the rules for what it yields. This one is named by the caller, so what is wrong
/// with it is thrown.
/// </summary>
/// <param name="name">What errors call this input.</param>
/// <param name="password">The password given with it.</param>
//Not a record, whose generated ToString would print the password
internal abstract class LoaderInput(string name, string? password)
{
    /// <summary>The advice for a private key that OpenSSL can read and this library cannot.</summary>
    internal const string OpenSslConversion = "Convert it with: openssl pkcs8 -topk8 -in old.key -out new.key";


    internal string Name { get; } = name;

    internal string? Password { get; } = password;


    /// <summary>Reads the input and recognises what it holds. Each item is a new copy, for the caller to clear.</summary>
    internal abstract List<Content> ReadContents();


    /// <summary>The asynchronous counterpart of <see cref="ReadContents"/>, which an input that waits for nothing need not override.</summary>
    internal virtual ValueTask<List<Content>> ReadContentsAsync(CancellationToken cancellationToken)
        => new(ReadContents());


    /// <summary>Whether what cannot be read is reported and passed over rather than thrown.</summary>
    internal virtual bool SkipsFailures => false;


    /// <summary>Tells whoever is to hear of it that this input was passed over.</summary>
    internal virtual void Report(Exception failure) { }


    /// <summary>The flags to store this input's private keys with, or <see langword="null"/> for the default.</summary>
    internal virtual X509KeyStorageFlags? GetKeyStorageFlags(X509KeyStorageFlags? loaderFlags)
        => loaderFlags;


    /// <summary>
    /// Reads every certificate of this input, or none if a structure in it cannot be read. A search has to accept
    /// what a load does, so both read through here.
    /// </summary>
    /// <param name="contents">What the input holds, of which a structure of another kind is passed over.</param>
    /// <param name="loaderFlags">How the loader stores keys.</param>
    /// <returns>The certificates, which the caller owns.</returns>
    internal X509Certificate2Collection ReadCertificates(IEnumerable<Content> contents, X509KeyStorageFlags? loaderFlags)
    {
        var flags = GetKeyStorageFlags(loaderFlags) ?? X509KeyStorageFlags.DefaultKeySet;
        var certs = new X509Certificate2Collection();
        try {
            foreach (var content in contents) {
                if (content.IsUnreadableCertificate) {
                    throw CreateUnreadableCertificateException(content);
                }
                certs.AddRange(LoadAndNameFailure(content, () => content.Kind switch {
                    ContentKind.Certificate => [CertTools.LoadCertificate(content.Der)],
                    ContentKind.CertificateBundle => CertTools.LoadPkcs7Collection(content.Der),
                    ContentKind.Pkcs12 => CertTools.LoadPkcs12Collection(content.Der, Password, flags),
                    _ => []
                }));
            }
            return certs;

        } catch {
            //The caller never gets these, so nothing else can release what was read before the bad block.
            //Unobservable from a test, so a mutation run reports the loop below as a survivor.
            foreach (var cert in certs) {
                cert.Dispose();
            }
            throw;
        }
    }


    /// <summary>Throws what <see cref="ReadCertificates"/> would, keeping no certificate.</summary>
    internal void CheckCertificates(IEnumerable<Content> contents, X509KeyStorageFlags? loaderFlags)
    {
        foreach (var cert in ReadCertificates(contents, loaderFlags)) {
            cert.Dispose();
        }
    }


    protected virtual CryptographicException CreateUnreadableCertificateException(Content content)
        => CreateUnreadableBlockException(content);


    protected virtual X509Certificate2Collection LoadAndNameFailure(Content content, Func<X509Certificate2Collection> load)
    {
        //A structure of another kind loads nothing, so what it would be called is never used
        var what = content.Kind switch {
            ContentKind.CertificateBundle => "PKCS#7 bundle",
            ContentKind.Pkcs12 => "PFX",
            _ => "certificate"
        };
        return RunAndNameFailure(content.AddLine(what), load);
    }


    /// <summary>
    /// What to report if this input holds no certificate, or <see langword="null"/> if it may hold none, as a named
    /// one always may.
    /// </summary>
    internal virtual CryptographicException? GetNoCertificateFailure(IReadOnlyList<Content> contents)
        => null;


    /// <summary>
    /// What a load of something other than certificates reports of this input, or <see langword="null"/>. One holding
    /// what is wanted is not reported for holding no certificate.
    /// </summary>
    /// <param name="contents">What the input holds.</param>
    /// <param name="holdsWanted">Whether that includes what is being loaded.</param>
    internal CryptographicException? GetFailureUnlessWanted(IReadOnlyList<Content> contents, bool holdsWanted)
    {
        //A PFX is not opened here, so it is taken to hold certificates
        var holdsCertificate = contents.Any(x => x.IsUnreadableCertificate
            || x.Kind is ContentKind.Certificate or ContentKind.CertificateBundle or ContentKind.Pkcs12);
        return holdsWanted || holdsCertificate ? null : GetNoCertificateFailure(contents);
    }


    /// <summary>Runs an operation on something this input holds, naming both if it fails.</summary>
    /// <param name="what">What is being read, with no article, such as "certificate".</param>
    /// <param name="read">The operation.</param>
    internal T RunAndNameFailure<T>(string what, Func<T> read)
    {
        try {
            return read();
        } catch (CryptographicException ex) {
            throw new CryptographicException(DescribeFailure(ex), ex);
        } catch (PlatformNotSupportedException ex) {
            throw new PlatformNotSupportedException(DescribeFailure(ex), ex);
        } catch (NotSupportedException ex) {
            throw new NotSupportedException(DescribeFailure(ex), ex);
        }

        string DescribeFailure(Exception ex)
            => $"Could not read the {what} in {Name}: {ex.Message}";
    }


    /// <summary>Creates the error for a PEM block that is needed, going by its label, but cannot be made out.</summary>
    internal CryptographicException CreateUnreadableBlockException(Content content)
    {
        var block = content.AddLine($"{content.Label} block");
        if (content.Kind == ContentKind.DamagedBlock) {
            return new($"The {block} in {Name} is damaged.");
        }
        var advice = content.Label switch {
            "DSA PRIVATE KEY" => $" {OpenSslConversion}",
            //ssh-keygen has no option to write a private key to another file, and leaves Ed25519 keys in this format
            "OPENSSH PRIVATE KEY" => " If it is an RSA or ECDSA key, convert a copy of the file with: ssh-keygen -p -m PKCS8 -f copy.key. "
                + "This overwrites the file it is given. Other kinds, such as Ed25519, cannot be loaded.",
            _ => ""
        };
        return new($"The {block} in {Name} is not in a format that can be read.{advice}");
    }


    /// <summary>Creates the error for something the password did not open, which tells a missing one from a wrong one.</summary>
    internal CryptographicException CreatePasswordException(Exception? cause = null)
        => new(Password is null
            ? $"A password is needed to open {Name}. Give it when adding the input."
            : $"Could not open {Name} with the password given. {cause?.Message}".TrimEnd(), cause);
}
