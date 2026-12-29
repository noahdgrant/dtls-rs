/* An mbedTLS endpoint for DTLS 1.2. */
#include "peer.h"

#include <stdlib.h>

#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/platform_time.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_cookie.h"

struct mbedtls_peer {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ssl_cookie_ctx cookies;
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context random;
    mbedtls_x509_crt own;
    mbedtls_x509_crt trusted;
    mbedtls_pk_context private_key;
    struct io io;
    int suites[2];
    /* The time that Rust gave last, and the two timers, in milliseconds. */
    uint32_t now, intermediate, final;
    int is_timer_on;
};

/* The time of the link, in seconds. Each test has a thread of its own. */
static _Thread_local mbedtls_time_t link_time;

/* For the certificates and the cookies. The link starts when the certificates are good. */
static mbedtls_time_t get_time(mbedtls_time_t *out)
{
    const mbedtls_time_t start = 1800000000;
    if (out != NULL)
        *out = start + link_time;
    return start + link_time;
}

static void set_now(struct mbedtls_peer *peer, uint32_t now)
{
    peer->now = now;
    link_time = now / 1000;
}

static int receive(void *context, unsigned char *data, size_t capacity)
{
    struct mbedtls_peer *peer = context;
    size_t len = peer->io.receive(peer->io.link, data, capacity);
    return len == 0 ? MBEDTLS_ERR_SSL_WANT_READ : (int) len;
}

static int send(void *context, const unsigned char *data, size_t len)
{
    struct mbedtls_peer *peer = context;
    peer->io.send(peer->io.link, data, len);
    return (int) len;
}

static void set_timer(void *context, uint32_t intermediate, uint32_t final)
{
    struct mbedtls_peer *peer = context;
    peer->is_timer_on = final != 0;
    peer->intermediate = peer->now + intermediate;
    peer->final = peer->now + final;
}

static int get_timer(void *context)
{
    struct mbedtls_peer *peer = context;
    if (!peer->is_timer_on)
        return -1;
    return (peer->now >= peer->intermediate) + (peer->now >= peer->final);
}

void mbedtls_peer_free(struct mbedtls_peer *peer)
{
    mbedtls_ssl_free(&peer->ssl);
    mbedtls_ssl_config_free(&peer->conf);
    mbedtls_ssl_cookie_free(&peer->cookies);
    mbedtls_x509_crt_free(&peer->own);
    mbedtls_x509_crt_free(&peer->trusted);
    mbedtls_pk_free(&peer->private_key);
    mbedtls_ctr_drbg_free(&peer->random);
    mbedtls_entropy_free(&peer->entropy);
    free(peer);
}

static int set_up(struct mbedtls_peer *peer, const struct config *config)
{
    int is_psk = config->auth == AUTH_PSK;
    int role = config->is_server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;
    int ret;

    if (config->is_13 || config->auth == AUTH_RAW_PUBLIC_KEY)
        return MBEDTLS_ERR_SSL_FEATURE_UNAVAILABLE;

    ret = mbedtls_ctr_drbg_seed(&peer->random, mbedtls_entropy_func, &peer->entropy, NULL, 0);
    if (ret != 0)
        return ret;
    ret = mbedtls_ssl_config_defaults(&peer->conf, role, MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                      MBEDTLS_SSL_PRESET_DEFAULT);
    if (ret != 0)
        return ret;
    mbedtls_ssl_conf_rng(&peer->conf, mbedtls_ctr_drbg_random, &peer->random);
    mbedtls_ssl_conf_max_tls_version(&peer->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    /* It does not give up before the link is good again. */
    mbedtls_ssl_conf_handshake_timeout(&peer->conf, 1000, 400000);
    peer->suites[0] = is_psk ? MBEDTLS_TLS_PSK_WITH_AES_128_CCM_8
                             : MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8;
    mbedtls_ssl_conf_ciphersuites(&peer->conf, peer->suites);

    if (is_psk) {
        const unsigned char *identity = (const unsigned char *) config->psk_identity;
        ret = mbedtls_ssl_conf_psk(&peer->conf, config->psk, config->psk_len, identity,
                                   strlen(config->psk_identity));
    } else {
        mbedtls_ssl_conf_authmode(&peer->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
        ret = mbedtls_x509_crt_parse_der(&peer->own, config->own, config->own_len);
        if (ret == 0)
            ret = mbedtls_x509_crt_parse_der(&peer->trusted, config->trusted, config->trusted_len);
        if (ret == 0)
            ret = mbedtls_pk_parse_key(&peer->private_key, config->private_key,
                                       config->private_key_len, NULL, 0, mbedtls_ctr_drbg_random,
                                       &peer->random);
        if (ret == 0)
            ret = mbedtls_ssl_conf_own_cert(&peer->conf, &peer->own, &peer->private_key);
        mbedtls_ssl_conf_ca_chain(&peer->conf, &peer->trusted, NULL);
    }
    if (ret != 0)
        return ret;

    if (config->is_server) {
        ret = mbedtls_ssl_cookie_setup(&peer->cookies, mbedtls_ctr_drbg_random, &peer->random);
        if (ret != 0)
            return ret;
        mbedtls_ssl_conf_dtls_cookies(&peer->conf, mbedtls_ssl_cookie_write,
                                      mbedtls_ssl_cookie_check, &peer->cookies);
    }

    ret = mbedtls_ssl_setup(&peer->ssl, &peer->conf);
    if (ret != 0)
        return ret;
    /* No name to look for: the certificate itself is trusted. */
    ret = mbedtls_ssl_set_hostname(&peer->ssl, NULL);
    if (ret != 0)
        return ret;
    mbedtls_ssl_set_bio(&peer->ssl, peer, send, receive, NULL);
    mbedtls_ssl_set_timer_cb(&peer->ssl, peer, set_timer, get_timer);
    mbedtls_ssl_set_mtu(&peer->ssl, config->mtu);
    if (config->is_server)
        ret = mbedtls_ssl_set_client_transport_id(&peer->ssl, (const unsigned char *) "client", 6);
    return ret;
}

struct mbedtls_peer *mbedtls_peer_new(const struct config *config, struct io io, int *error)
{
    struct mbedtls_peer *peer = calloc(1, sizeof(*peer));
    if (peer == NULL)
        return NULL;
    /* The same function each time. */
    mbedtls_platform_set_time(get_time);
    peer->io = io;
    mbedtls_ssl_init(&peer->ssl);
    mbedtls_ssl_config_init(&peer->conf);
    mbedtls_ssl_cookie_init(&peer->cookies);
    mbedtls_entropy_init(&peer->entropy);
    mbedtls_ctr_drbg_init(&peer->random);
    mbedtls_x509_crt_init(&peer->own);
    mbedtls_x509_crt_init(&peer->trusted);
    mbedtls_pk_init(&peer->private_key);
    *error = set_up(peer, config);
    if (*error != 0) {
        mbedtls_peer_free(peer);
        return NULL;
    }
    return peer;
}

/* 1 once the handshake is complete, 0 while it goes on, otherwise the error. */
int mbedtls_peer_handshake(struct mbedtls_peer *peer, uint32_t now)
{
    int ret;
    set_now(peer, now);
    ret = mbedtls_ssl_handshake(&peer->ssl);
    if (ret == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED) {
        /* The cookie is sent. The server starts anew with the next hello. */
        ret = mbedtls_ssl_session_reset(&peer->ssl);
        if (ret == 0)
            ret = mbedtls_ssl_set_client_transport_id(&peer->ssl,
                                                      (const unsigned char *) "client", 6);
        return ret;
    }
    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE)
        return 0;
    return ret == 0 ? 1 : ret;
}

/* The length of the data, 0 if there is none, otherwise the error. */
int mbedtls_peer_read(struct mbedtls_peer *peer, uint32_t now, uint8_t *data, size_t capacity)
{
    int ret;
    set_now(peer, now);
    ret = mbedtls_ssl_read(&peer->ssl, data, capacity);
    return ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ? 0 : ret;
}

int mbedtls_peer_write(struct mbedtls_peer *peer, uint32_t now, const uint8_t *data, size_t len)
{
    set_now(peer, now);
    return mbedtls_ssl_write(&peer->ssl, data, len);
}

void mbedtls_peer_set_mtu(struct mbedtls_peer *peer, uint16_t mtu)
{
    mbedtls_ssl_set_mtu(&peer->ssl, mtu);
}

/* When a timer ends, in milliseconds. 0 if none runs. */
uint32_t mbedtls_peer_deadline(const struct mbedtls_peer *peer)
{
    return peer->is_timer_on ? peer->final : 0;
}
