#include <stddef.h>
#include <openssl/sha.h>

typedef void (*observer)(void *);

int provider_digest(observer observe, const unsigned char *bytes, size_t length) {
    unsigned char digest[SHA512_DIGEST_LENGTH];

observed:
    observe(&&observed);
#ifdef CANDIDATE
    if (SHA512(bytes, length, digest) == NULL) {
        return -1;
    }
#else
    if (SHA256(bytes, length, digest) == NULL) {
        return -1;
    }
#endif
    return digest[0];
}
