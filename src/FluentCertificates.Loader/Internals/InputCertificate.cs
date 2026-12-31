using System.Security.Cryptography.X509Certificates;

namespace FluentCertificates.Internals;

/// <summary>A certificate found in the inputs, and the private key found for it.</summary>
internal sealed class InputCertificate
{
    private readonly CertificateFinderResult? _result;


    /// <param name="certificate">A certificate read from a file, PEM text or data, which this then owns.</param>
    internal InputCertificate(X509Certificate2 certificate)
    {
        Certificate = certificate;
        IsFromFile = true;
    }


    /// <param name="result">A certificate from a source that holds certificates only, which stays that source's to release.</param>
    internal InputCertificate(CertificateFinderResult result)
    {
        Certificate = result.Certificate;
        _result = result;
    }


    /// <summary>The certificate, which may already carry its private key, as from a PFX or a store.</summary>
    internal X509Certificate2 Certificate { get; set; }

    /// <summary>The key to attach, or <see langword="null"/> if no file, PEM text or data holds it.</summary>
    internal InputKey? Key { get; set; }

    internal bool HasPrivateKey => Key != null || Certificate.HasPrivateKey;

    /// <summary>Whether any copy came from a file, PEM text or data, which is what lets a key from one be attached.</summary>
    internal bool IsFromFile { get; set; }

    /// <summary>
    /// Whether the instance belongs to a held or custom source, so that the caller gets a copy. A store's are new
    /// each time it is read.
    /// </summary>
    internal bool IsBorrowed => _result is { Source: not CertificateStoreSource };


    /// <summary>Whether to keep this copy of a certificate rather than the other one.</summary>
    /// <remarks>
    /// A copy with a private key comes first, and then a file's, which a key can be attached to without disposing
    /// an instance that a source owns.
    /// </remarks>
    internal bool IsPreferredTo(InputCertificate other)
        => (Certificate.HasPrivateKey, _result is null).CompareTo((other.Certificate.HasPrivateKey, other._result is null)) > 0;


    /// <summary>Lets go of a certificate that the caller is not getting.</summary>
    internal void Release()
    {
        if (_result is null) {
            Certificate.Dispose();
        } else {
            _result.Source.Release(_result);
        }
    }
}
