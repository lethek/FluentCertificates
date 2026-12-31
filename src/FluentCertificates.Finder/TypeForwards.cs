using System.Runtime.CompilerServices;

using FluentCertificates;

//These types moved to the Loader package. Forwarding them keeps the references of already built callers working.
[assembly: TypeForwardedTo(typeof(AbstractCertificateSource))]
[assembly: TypeForwardedTo(typeof(CertificateBatch))]
[assembly: TypeForwardedTo(typeof(CertificateCollectionSource))]
[assembly: TypeForwardedTo(typeof(CertificateDirectorySource))]
[assembly: TypeForwardedTo(typeof(CertificateFilter))]
[assembly: TypeForwardedTo(typeof(CertificateFinderPredicate))]
[assembly: TypeForwardedTo(typeof(CertificateFinderResult))]
[assembly: TypeForwardedTo(typeof(CertificateStoreSource))]
