//! DTLS 1.2 protocol implementation.
//!

// This is the full DTLS 1.2 handshake flow
//
// Client                                               Server
//
// 1     ClientHello                  -------->
//
// 2                                  <--------   HelloVerifyRequest
//                                                 (contains cookie)
//
// 3     ClientHello                  -------->
//       (with cookie)
// 4                                                     ServerHello
//                                                      Certificate*
//                                                ServerKeyExchange*
//                                               CertificateRequest*
//                                    <--------      ServerHelloDone
// 5     Certificate*
//       ClientKeyExchange
//       CertificateVerify*
//       [ChangeCipherSpec]
//       Finished                     -------->
// 6                                              [ChangeCipherSpec]
//                                    <--------             Finished
//       Application Data             <------->     Application Data
//
// If both go on with an earlier session, this comes after the hellos (RFC 5246, section 7.3):
//
// 4                                                     ServerHello
//                                                [ChangeCipherSpec]
//                                    <--------             Finished
// 5     [ChangeCipherSpec]
//       Finished                     -------->

mod auth;
mod client;
mod context;
mod engine;
pub mod message;
mod proof;
mod resume;
mod secrets;
mod server;
mod step;

pub use client::Client;
pub use server::Server;
