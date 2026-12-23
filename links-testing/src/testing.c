#include <openssl/is_awslc.h>
#include <openssl/evp.h>
#ifdef LINKS_TESTING_NATIVE_LINK
#include <openssl/x509.h>
#endif

int testing_evp_key_type(int nid) {
#ifdef LINKS_TESTING_NATIVE_LINK
    // aws-lc-rs does not use X.509, so only `native-link` guarantees this.
    X509_free(NULL);
#endif
    return EVP_PKEY_type(nid);
}
