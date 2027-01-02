# Updates

What other RFCs have changed in DTLS 1.2 since RFC 5246 and RFC 6347, rule by rule. [CONFORMANCE.md](../CONFORMANCE.md) says how to read this, and has the totals. `scripts/conformance.sh "Updates"` runs the tests, and `scripts/conformance.sh "Updates, section 9155"` those of one RFC: a rule has the number of the RFC in front.

Those that have a page of their own are not here: [RFC 5746](rfc5746.md), [RFC 7627](rfc7627.md) and [RFC 8422](rfc8422.md), and the extensions and cipher suites that [CONFORMANCE.md](../CONFORMANCE.md) lists. Nor are those that only update TLS or say nothing to a client or server:

- RFC 6176 and RFC 7568 forbid SSL 2.0 and 3.0, which DTLS never had.
- RFC 7507 has a value for clients that try again with an older version. RFC 8996 has made it obsolete.
- RFC 8447 is about the registries of IANA.

## 5878 Authorization Extensions

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 5878-1 | The extensions client_authz and server_authz are there on both sides if one of them wants to send what allows it to do something | Both | Does not apply | We never want to. A client does not offer them, and a server leaves them out of its ServerHello, which says so |

## 7465 Prohibiting RC4 Cipher Suites

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 7465-1 | A client offers no suite with RC4 | Client | Yes | No test. There is none |
| 7465-2 | A server takes none, and ends the handshake if the client has no other | Server | Yes | `dtls12::a_server_refuses_what_it_does_not_have`, `a_server_tells_a_client_without_a_cipher_suite_of_ours_so`. There is none |

## 7685 A ClientHello Padding Extension

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 7685-1 | A client that sends padding fills it with zeros | Client | Does not apply | It sends none |
| 7685-2 | A server does not send it back | Server | Yes | No test. A server passes over it, as over any extension that it does not know |

## 7905 ChaCha20-Poly1305 Cipher Suites

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 7905-1 | The nonce is the IV of the sender, XORed with the epoch and the number of the record. No part of it is in the record | Both | Yes | `dtls12::an_honest_peer_connects`, `each_record_has_another_nonce_and_sequence_number`, `dtls12_all_cipher_suites` |
| 7905-2 | No nonce comes twice with one key | Both | Yes | `each_record_has_another_nonce_and_sequence_number`, `numbers_that_are_set_and_that_run_out` |
| 7905-3 | The PRF of these suites has SHA-256 | Both | Yes | `dtls12_all_cipher_suites`, `dtls12_psk_dtls_rs_client_vs_ossl_server` |

## 7919 Negotiated Finite Field Diffie-Hellman Ephemeral Parameters

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 7919-1 | A client that offers such a group can use it, and checks the public key of the server | Client | Does not apply | No Diffie-Hellman without curves, which RFC 10015 forbids |
| 7919-2 | A server goes by the groups of the client when it takes a suite of this kind, and ends the handshake with a fatal insufficient_security alert when nothing is left | Server | Does not apply | A server takes no such suite, and passes over these groups. A client that has nothing else gets handshake_failure |

## 8996 Deprecating TLS 1.0 and TLS 1.1

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 8996-1 | DTLS 1.0 is never agreed on, and no hello has that version | Both | Yes | `dtls12::alerts::a_server_is_told_what_is_wrong_with_its_hello`, `dtls12::alerts::a_client_is_told_what_is_wrong_with_its_hello`, `a_wrong_hello_of_dtls_12_leaves_room_for_the_one_with_the_cookie`, `dtls12_ossl_client_handshake`. A HelloVerifyRequest is written in that version, and does not choose it: rule 4.2.1-5 of [RFC 6347](rfc6347.md) |
| 8996-2 | Who gets such a hello answers with a protocol_version alert, and closes | Both | Partly | `dtls12::alerts::a_server_is_told_what_is_wrong_with_its_hello`, `dtls12::alerts::a_client_is_told_what_is_wrong_with_its_hello`. Before the cookie a server has nothing to close, and waits on: see rule E.1-3 of [RFC 5246](rfc5246.md) |
| 8996-3 | A server takes a ClientHello in a record of any minor version | Server | Yes | `a_plaintext_record_has_a_version_of_dtls` |

## 9146 Connection Identifier

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9146-1 | Two sides that have agreed on connection IDs send records with them, and take such records by the rules of the RFC | Both | Does not apply | There are none, as the [README](../README.md#what-does-not) says. A client does not offer them, and a server passes over the offer |

## 9155 Deprecating MD5 and SHA-1 Signature Hashes

### 9155.2 Signature Algorithms

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9155.2-1 | A client sends signature_algorithms | Client | Yes | `a_client_says_what_it_takes_in_a_chain` |
| 9155.2-2 | It has neither MD5 nor SHA-1 in there | Client | Yes | `a_client_says_what_it_takes_in_a_chain`, `a_list_that_no_peer_may_get_is_refused`. An application can say that it takes SHA-1 in a chain. Then that is in signature_algorithms_cert alone |

### 9155.4 Server Key Exchange

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9155.4-1 | No ServerKeyExchange is signed with MD5 or SHA-1 | Server | Yes | `a_server_refuses_a_client_that_cannot_check_its_signature`, `a_server_signs_with_what_the_client_can_check` |
| 9155.4-2 | A client that gets such a one ends the handshake with an illegal_parameter alert | Client | Yes | `a_message_with_an_old_hash_is_refused` |

### 9155.5 Certificate Verify

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9155.5-1 | No CertificateVerify is signed with MD5 or SHA-1 | Client | Yes | `dtls12::a_client_without_a_suitable_certificate_sends_an_empty_list` |
| 9155.5-2 | A server that gets such a one ends the handshake with an illegal_parameter alert | Server | Yes | `a_message_with_an_old_hash_is_refused` |

## 9846 The TLS Protocol Version 1.3

It has made RFC 5246 obsolete, with RFC 5077, RFC 7627 and RFC 8422. What these say of DTLS 1.2 still holds (section 1), and has its own pages. Here is only what RFC 9846 itself says of version 1.2 (sections 1.4 and 9.3). Its other rules are for DTLS 1.3, which has no page yet. The master secret is called main secret there, and the premaster secret preliminary secret: nothing else changes with that.

### 9846.4.2.3 Server Hello

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9846.4.2.3-1 | A server that has version 1.3 too and chooses 1.2 ends its random with bytes that say so | Server | Yes | `a_server_with_dtls_13_says_so_when_it_takes_12` |
| 9846.4.2.3-2 | A client that has version 1.3 too refuses such a random with an illegal_parameter alert | Client | Yes | `a_client_with_dtls_13_does_not_take_12_from_a_server_that_has_it` |

### 9846.4.3.3 Signature Algorithms

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9846.4.3.3-1 | No signature with MD5, SHA-224 or DSA is offered or taken | Both | Yes | `a_client_says_what_it_takes_in_a_chain`, `a_message_with_an_old_hash_is_refused`, `a_list_that_no_peer_may_get_is_refused`. There is only ECDSA, with SHA-256 and SHA-384 |
| 9846.4.3.3-2 | In version 1.2, a signature can have any curve that the client has in supported_groups, whatever its hash | Both | Yes | `openssl_and_we_sign_with_each_hash_and_curve` |

### 9846.9.3 Protocol Invariants

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 9846.9.3-1 | A client supports all that its ClientHello offers | Client | Yes | `dtls12_all_cipher_suites`, `a_client_lists_its_protocols_in_their_order`, `a_client_asks_for_its_size` |
| 9846.9.3-2 | A server ignores the cipher suites, extensions and other values that it does not know | Server | Yes | `a_server_passes_over_what_it_does_not_know`, `a_server_finds_the_value_only_where_a_cipher_suite_is`, `dtls12_ossl_server_handshake` |

## 10015 Deprecating Obsolete Key Exchange Methods

### 10015.2 Non-Ephemeral Diffie-Hellman

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 10015.2-1 | No suite with static Diffie-Hellman is offered or taken | Both | Yes | No test. There is none, neither without curves nor with them |

### 10015.3 Ephemeral Finite Field Diffie-Hellman

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 10015.3-1 | No suite with ephemeral Diffie-Hellman without curves is offered or taken | Both | Yes | No test. There is none |

### 10015.4 RSA

| Rule | What it says | For | Have | Shown by |
|---|---|---|---|---|
| 10015.4-1 | No suite with a key exchange by RSA is offered or taken | Both | Yes | No test. There is none |
