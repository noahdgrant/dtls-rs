/* What the mbedTLS peer has otherwise than the default. */

/* With it, a hello that arrives late ends a session that is complete, as if the client had started
 * again (RFC 6347, section 4.2.8). The link of the tests delays datagrams that long. */
#undef MBEDTLS_SSL_DTLS_CLIENT_PORT_REUSE

/* The time of the link, which mbedtls.c sets. */
#define MBEDTLS_PLATFORM_TIME_ALT
