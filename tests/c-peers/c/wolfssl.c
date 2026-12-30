/* A wolfSSL endpoint for DTLS 1.2 and 1.3. */
#include "peer.h"

#include <stdlib.h>

#include "user_settings.h"
#include "wolfssl/ssl.h"

struct wolfssl_peer {
    WOLFSSL_CTX *ctx;
    WOLFSSL *ssl;
    struct io io;
    char identity[64];
    uint8_t psk[64];
    size_t psk_len;
};

static int take(WOLFSSL *ssl, char *data, int capacity, void *context)
{
    struct wolfssl_peer *peer = context;
    size_t len = peer->io.receive(peer->io.link, (uint8_t *) data, (size_t) capacity);
    (void) ssl;
    return len == 0 ? WOLFSSL_CBIO_ERR_WANT_READ : (int) len;
}

static int give(WOLFSSL *ssl, char *data, int len, void *context)
{
    struct wolfssl_peer *peer = context;
    (void) ssl;
    peer->io.send(peer->io.link, (const uint8_t *) data, (size_t) len);
    return len;
}

static unsigned int client_psk(WOLFSSL *ssl, const char *hint, char *identity,
                               unsigned int identity_capacity, unsigned char *key,
                               unsigned int key_capacity)
{
    struct wolfssl_peer *peer = wolfSSL_get_psk_callback_ctx(ssl);
    (void) hint;
    if (strlen(peer->identity) >= identity_capacity || peer->psk_len > key_capacity)
        return 0;
    strcpy(identity, peer->identity);
    memcpy(key, peer->psk, peer->psk_len);
    return (unsigned int) peer->psk_len;
}

static unsigned int server_psk(WOLFSSL *ssl, const char *identity, unsigned char *key,
                               unsigned int key_capacity)
{
    struct wolfssl_peer *peer = wolfSSL_get_psk_callback_ctx(ssl);
    if (strcmp(identity, peer->identity) != 0 || peer->psk_len > key_capacity)
        return 0;
    memcpy(key, peer->psk, peer->psk_len);
    return (unsigned int) peer->psk_len;
}


static WOLFSSL_METHOD *method(const struct config *config)
{
    if (config->is_13)
        return config->is_server ? wolfDTLSv1_3_server_method() : wolfDTLSv1_3_client_method();
    return config->is_server ? wolfDTLSv1_2_server_method() : wolfDTLSv1_2_client_method();
}

/* 0, or the number of the step that failed. */
static int set_up(struct wolfssl_peer *peer, const struct config *config)
{
    const char *suite = config->auth == AUTH_PSK ? "PSK-AES128-CCM-8" : "ECDHE-ECDSA-AES128-CCM-8";

    peer->ctx = wolfSSL_CTX_new(method(config));
    if (peer->ctx == NULL)
        return 1;
    if (!config->is_13 && wolfSSL_CTX_set_cipher_list(peer->ctx, suite) != WOLFSSL_SUCCESS)
        return 2;
    wolfSSL_CTX_SetIORecv(peer->ctx, take);
    wolfSSL_CTX_SetIOSend(peer->ctx, give);

    if (config->auth == AUTH_PSK) {
        if (strlen(config->psk_identity) >= sizeof(peer->identity)
            || config->psk_len > sizeof(peer->psk))
            return 3;
        strcpy(peer->identity, config->psk_identity);
        memcpy(peer->psk, config->psk, config->psk_len);
        peer->psk_len = config->psk_len;
        if (config->is_server)
            wolfSSL_CTX_set_psk_server_callback(peer->ctx, server_psk);
        else
            wolfSSL_CTX_set_psk_client_callback(peer->ctx, client_psk);
    } else {
        int mode = WOLFSSL_VERIFY_PEER | WOLFSSL_VERIFY_FAIL_IF_NO_PEER_CERT;
        wolfSSL_CTX_set_verify(peer->ctx, mode, NULL);
        if (wolfSSL_CTX_use_certificate_buffer(peer->ctx, config->own, (long) config->own_len,
                                               WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
            return 4;
        if (wolfSSL_CTX_use_PrivateKey_buffer(peer->ctx, config->private_key,
                                              (long) config->private_key_len,
                                              WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
            return 5;
        if (config->auth == AUTH_CERTIFICATE) {
            if (wolfSSL_CTX_load_verify_buffer(peer->ctx, config->trusted,
                                               (long) config->trusted_len,
                                               WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
                return 6;
        } else {
            char type = WOLFSSL_CERT_TYPE_RPK;
            if (wolfSSL_CTX_set_client_cert_type(peer->ctx, &type, 1) != WOLFSSL_SUCCESS
                || wolfSSL_CTX_set_server_cert_type(peer->ctx, &type, 1) != WOLFSSL_SUCCESS
                || wolfSSL_CTX_set_expected_rpk(peer->ctx, config->trusted,
                                                (unsigned int) config->trusted_len)
                    != WOLFSSL_SUCCESS)
                return 7;
        }
    }

    peer->ssl = wolfSSL_new(peer->ctx);
    if (peer->ssl == NULL)
        return 8;
    wolfSSL_SetIOReadCtx(peer->ssl, peer);
    wolfSSL_SetIOWriteCtx(peer->ssl, peer);
    wolfSSL_set_psk_callback_ctx(peer->ssl, peer);
    wolfSSL_dtls_set_using_nonblock(peer->ssl, 1);
    if (wolfSSL_dtls_set_mtu(peer->ssl, config->mtu) != WOLFSSL_SUCCESS)
        return 9;
    return 0;
}

void wolfssl_peer_free(struct wolfssl_peer *peer)
{
    wolfSSL_free(peer->ssl);
    wolfSSL_CTX_free(peer->ctx);
    free(peer);
}

struct wolfssl_peer *wolfssl_peer_new(const struct config *config, struct io io, int *error)
{
    struct wolfssl_peer *peer = calloc(1, sizeof(*peer));
    if (peer == NULL)
        return NULL;
    peer->io = io;
    *error = set_up(peer, config);
    if (*error != 0) {
        wolfssl_peer_free(peer);
        return NULL;
    }
    return peer;
}

/* What a call of wolfSSL that did not succeed gives: 0 if it waits, otherwise the error. */
static int reason(struct wolfssl_peer *peer, int ret)
{
    int error = wolfSSL_get_error(peer->ssl, ret);
    if (error == WOLFSSL_ERROR_WANT_READ || error == WOLFSSL_ERROR_WANT_WRITE)
        return 0;
    return error > 0 ? -error : error;
}

/* 1 once the handshake is complete, 0 while it goes on, otherwise the error. */
int wolfssl_peer_handshake(struct wolfssl_peer *peer)
{
    int ret = wolfSSL_negotiate(peer->ssl);
    /* wolfSSL can have completed the handshake though this says that it waits: it has gone on to the record
     * behind the Finished of the other side, in the same datagram, and dropped that. It has no timer any
     * more, so nothing else would call it. The next call says that it is done. */
    if (ret != WOLFSSL_SUCCESS && reason(peer, ret) == 0 && wolfSSL_is_init_finished(peer->ssl))
        ret = wolfSSL_negotiate(peer->ssl);
    return ret == WOLFSSL_SUCCESS ? 1 : reason(peer, ret);
}

/* Call it when the time of wolfssl_peer_timeout has passed. 0, or the error. */
int wolfssl_peer_timed_out(struct wolfssl_peer *peer)
{
    int ret = wolfSSL_dtls_got_timeout(peer->ssl);
    return ret == WOLFSSL_SUCCESS ? 0 : reason(peer, ret);
}

/* The length of the data, 0 if there is none, otherwise the error. */
int wolfssl_peer_read(struct wolfssl_peer *peer, uint8_t *data, size_t capacity)
{
    int ret = wolfSSL_read(peer->ssl, data, (int) capacity);
    return ret > 0 ? ret : reason(peer, ret);
}

int wolfssl_peer_write(struct wolfssl_peer *peer, const uint8_t *data, size_t len)
{
    int ret = wolfSSL_write(peer->ssl, data, (int) len);
    return ret > 0 ? ret : reason(peer, ret);
}

void wolfssl_peer_set_mtu(struct wolfssl_peer *peer, uint16_t mtu)
{
    wolfSSL_dtls_set_mtu(peer->ssl, mtu);
}

/* How long to wait for the other side, in milliseconds. 0 if it waits for nothing. */
uint32_t wolfssl_peer_timeout(struct wolfssl_peer *peer)
{
    uint32_t timeout = (uint32_t) wolfSSL_dtls_get_current_timeout(peer->ssl) * 1000;
    if (wolfSSL_is_init_finished(peer->ssl) && !wolfSSL_dtls13_has_pending_msg(peer->ssl))
        return 0;
    return wolfSSL_dtls13_use_quick_timeout(peer->ssl) ? timeout / 4 : timeout;
}
