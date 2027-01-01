# Conformance

What this crate has of the rules of DTLS, one by one, and which tests show it. `scripts/conformance.sh` runs these tests, and only these, and prints a result for each rule.

**This is our own claim.** Nobody else has checked it. It is about what is on `main`.

Each text gets a page with a row for each of its rules, in the order of its sections. They are all for DTLS 1.2: RFC 6347, RFC 5246 (TLS 1.2) for what DTLS takes from it, RFC 8422 for its ECC cipher suites, RFC 4279 and 5489 for those with a pre-shared key, the extensions of RFC 5077 (session tickets), 5746 (renegotiation), 5764 (SRTP), 6066 (server name, size of records and URL of a certificate), 7250 (raw public keys), 7301 (ALPN), 7366 (encrypt-then-MAC), 7627 (extended master secret) and 7924 (cached information), the profile of RFC 7925 for small devices, and the recommendations of RFC 9325. One more page has the small RFCs that have changed DTLS 1.2 since. DTLS 1.3 is experimental, and its pages come later (RFC 9147, and RFC 9846 for TLS 1.3). No page says anything of a text that has none yet.

| Text | Rules | Yes | Partly | No | Does not apply | Yes or partly, and no test |
|---|---|---|---|---|---|---|
| [RFC 4279](conformance/rfc4279.md) | 10 | 7 | 0 | 0 | 3 | 0 |
| [RFC 5077](conformance/rfc5077.md) | 23 | 19 | 1 | 0 | 3 | 0 |
| [RFC 5246](conformance/rfc5246.md) | 125 | 87 | 18 | 3 | 17 | 3 |
| [RFC 5489](conformance/rfc5489.md) | 4 | 3 | 0 | 0 | 1 | 0 |
| [RFC 5746](conformance/rfc5746.md) | 27 | 15 | 0 | 0 | 12 | 0 |
| [RFC 5764](conformance/rfc5764.md) | 37 | 17 | 0 | 0 | 20 | 2 |
| [RFC 6066](conformance/rfc6066.md) | 32 | 24 | 0 | 0 | 8 | 0 |
| [RFC 6347](conformance/rfc6347.md) | 68 | 47 | 13 | 3 | 5 | 1 |
| [RFC 7250](conformance/rfc7250.md) | 12 | 10 | 0 | 0 | 2 | 0 |
| [RFC 7301](conformance/rfc7301.md) | 7 | 6 | 0 | 0 | 1 | 0 |
| [RFC 7366](conformance/rfc7366.md) | 7 | 6 | 0 | 0 | 1 | 0 |
| [RFC 7627](conformance/rfc7627.md) | 16 | 12 | 0 | 0 | 4 | 0 |
| [RFC 7924](conformance/rfc7924.md) | 12 | 9 | 0 | 0 | 3 | 0 |
| [RFC 7925](conformance/rfc7925.md) | 48 | 26 | 7 | 3 | 12 | 4 |
| [RFC 8422](conformance/rfc8422.md) | 50 | 42 | 1 | 0 | 7 | 0 |
| [RFC 9325](conformance/rfc9325.md) | 39 | 20 | 8 | 3 | 8 | 4 |
| [Updates](conformance/updates.md) | 29 | 23 | 1 | 0 | 5 | 5 |
| All | 546 | 373 | 49 | 12 | 112 | 19 |

`scripts/check.sh` counts the rows, and fails with the right table when this one differs.

## How to read the pages

- A rule is what the text says with MUST, SHALL or REQUIRED, or in other words that plainly mean it. A SHOULD has a row only when we do not follow it, or not in full, and the row says "should". What is only allowed has none.
- A rule has the number of its section, and then its own in that section: `scripts/conformance.sh "RFC 6347, section 4.2"` runs the tests of a section with those below it, and `scripts/conformance.sh "RFC 6347, section 4.2.1-3"` those of one rule.
- "For" is who has to follow it, a client, a server or both. "Both" with a yes means that both do.
- **Yes**: the code follows it. **Partly**: it does so but for what the last column names. **No**: it does not. **Does not apply**: it is about something that we do not do, and need not. The last column says what. What only the program can do does not apply either (see below). When a rule has a part for this crate and one for the program, the answer is for the part of this crate, and the row says what is left.
- The last column has the names of tests, and not all that there are. "No test" is what we have and no test shows. `grep -rn "fn <name>" src tests` finds one. When several tests have the same name, modules are in front of it, as in `dtls12::a_record_is_taken_once` in `tests/refusals/dtls12.rs`. `scripts/check.sh` fails when one of them is not there, or is ignored.
- Most tests run against our own client or server, or a peer in `tests/peer` that is made for them. Those in files with the name of another library, such as `tests/interop_openssl.rs`, run against that. `scripts/conformance.sh` leaves them out, and says so, unless it has `--interop`. A few in other files use OpenSSL too, such as `pre_shared_keys_work_with_openssl`, and always run.

## Which build this is about

The pages are about the crate with the features `std`, `rust-crypto` and `cbc`. The last two are off by default. Without `cbc` there is no cipher suite with CBC, and a rule about these has nothing to apply to.

They are also about what the configuration has by default. Where a setting changes the answer, the row names it.

DTLS is between two programs, and this crate is a part of one: it has no socket and no clock. What only the program that uses it can do does not apply, and the row says what is left to that program.

## Where a text contradicts itself

- **The version of a HelloVerifyRequest** (RFC 6347, section 4.2.1). A server should give it as DTLS 1.0, whatever version it will choose. A client uses it only to know how the message is written, and must not take it for the version of the server. But the same section also says that the server must give the version that its ServerHello will have, and that the client must check that the two are the same. Nobody can do both with DTLS 1.2. We go by the first, as it gives its reason: it is there so that nobody has to choose a version before the cookie. So rules 4.2.1-7 and 4.2.1-8 are a no.
