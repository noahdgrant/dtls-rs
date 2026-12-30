/* What the wolfSSL peer has. */
#pragma once

#define WOLFSSL_DTLS
#define WOLFSSL_DTLS_MTU
#define WOLFSSL_TLS13
#define WOLFSSL_DTLS13
#define WOLFSSL_SEND_HRR_COOKIE
/* It would not send a flight again within a second of the clock of the computer. */
#define DTLS13_MIN_RTX_INTERVAL 0
/* How many record numbers it remembers for each message that it has sent. The usual 3 are forgotten when
 * it sends a flight again often, and then an acknowledgement that names one of them counts for nothing,
 * against RFC 9147, section 7.2. What hangs is not the fault of dtls-rs then. */
#define DTLS13_RETRANS_RN_SIZE 200
#define NO_OLD_TLS
#define HAVE_TLS_EXTENSIONS
#define HAVE_SUPPORTED_CURVES
#define HAVE_EXTENDED_MASTER
#define HAVE_ENCRYPT_THEN_MAC
/* Without it, its server does not acknowledge renegotiation_info. */
#define HAVE_SERVER_RENEGOTIATION_INFO

/* Pre-shared keys in DTLS 1.2, and raw public keys (RFC 7250). */
#define WOLFSSL_STATIC_PSK
#define HAVE_RPK

#define HAVE_AESGCM
#define GCM_TABLE_4BIT
#define HAVE_AESCCM
#define HAVE_CHACHA
#define HAVE_POLY1305
#define HAVE_ONE_TIME_AUTH
#define HAVE_HKDF
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define ECC_SHAMIR
#define HAVE_CURVE25519
#define CURVE25519_TIMING_RESISTANT
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define HAVE_ECC384
#define ECC_USER_CURVES
#define WOLFSSL_SP_MATH_ALL
#define WC_NO_HARDEN_CHECK
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_DES3
#define NO_MD4
#define NO_MD5
#define NO_SHA
#define NO_PWDBASED

#define HAVE_SYS_TIME_H
/* The tests run in several threads, so SINGLE_THREADED is not here: it takes the locks away. */
#define HAVE_GMTIME_R
#define WOLFSSL_USER_IO
#define NO_ERROR_QUEUE
#define NO_SESSION_CACHE
#define WOLFSSL_IGNORE_FILE_WARN
