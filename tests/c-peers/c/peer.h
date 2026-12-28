/* What both peers have in common. src/lib.rs has the same declarations. */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum { AUTH_PSK = 0, AUTH_RAW_PUBLIC_KEY = 1, AUTH_CERTIFICATE = 2 };

struct config {
    int is_server;
    /* DTLS 1.3 instead of 1.2. Only for wolfSSL. */
    int is_13;
    int auth;
    /* A certificate or a SubjectPublicKeyInfo, and the private key, all in DER. */
    const uint8_t *own;
    size_t own_len;
    const uint8_t *private_key;
    size_t private_key_len;
    const uint8_t *trusted;
    size_t trusted_len;
    /* Ends with a zero, as wolfSSL wants it. */
    const char *psk_identity;
    const uint8_t *psk;
    size_t psk_len;
    uint16_t mtu;
};

/* Datagrams, which Rust takes and gives. */
struct io {
    void *link;
    /* Copies the next datagram and gives its length, or 0 if there is none. */
    size_t (*receive)(void *link, uint8_t *data, size_t capacity);
    void (*send)(void *link, const uint8_t *data, size_t len);
};
