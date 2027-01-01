use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dtls::SrtpProfile;
use openssl::dh::Dh;
use openssl::ssl::{
    NameType, SniError, Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslVerifyMode,
    SslVersion,
};

use super::cert::OsslDtlsCert;
use super::io_buf::IoBuffer;
use super::stream::TlsStream;
use super::{CryptoError, DATAGRAM_MTU, DATAGRAM_MTU_WARN, DtlsEvent};

// We restrict cipher suites to those that include ephemeral Diffie-Hellman or
// ephemeral Elliptic Curve Diffie-Hellman and modern AEAD ciphers.
//
// OpenSSL 3 only has CCM_8 (an 8-byte tag) at security level 0. It comes last, so that
// OpenSSL does not choose it when there is another.
const DTLS_CIPHERS: &str = "ECDHE+CHACHA20:DHE+CHACHA20:ECDHE+AESGCM:DHE+AESGCM:\
     ECDHE+AES256:DHE+AES256:ECDHE-ECDSA-AES128-CCM8:@SECLEVEL=0";

/// SSL_OP_NO_ENCRYPT_THEN_MAC, which the openssl crate has no name for.
pub const NO_ENCRYPT_THEN_MAC: SslOptions = SslOptions::from_bits_retain(1 << 19);

pub struct OsslDtlsImpl {
    /// Certificate for the DTLS session; `None` for PSK sessions.
    _cert: Option<OsslDtlsCert>,

    /// PSK identity hint the server sent, as seen by a PSK client.
    psk_hint: Arc<Mutex<Option<Vec<u8>>>>,

    /// Context belongs together with Fingerprint.
    ///
    /// This just needs to be kept alive since it pins the entire openssl context
    /// from which `Ssl` is created.
    _context: SslContext,

    /// The actual openssl TLS stream.
    tls: TlsStream<IoBuffer>,
}

impl OsslDtlsImpl {
    pub fn new(cert: OsslDtlsCert) -> Result<Self, CryptoError> {
        Self::new_with_groups(cert, None)
    }

    pub fn new_with_groups(
        cert: OsslDtlsCert,
        groups_list: Option<&str>,
    ) -> Result<Self, CryptoError> {
        let context = dtls_create_ctx_with_groups(&cert, groups_list)?;
        let ssl = dtls_ssl_create(&context)?;
        Ok(OsslDtlsImpl {
            _cert: Some(cert),
            psk_hint: Arc::default(),
            _context: context,
            tls: TlsStream::new(ssl, IoBuffer::default()),
        })
    }

    /// A server that takes only a client that asks for this name, and tells it that it used the name.
    pub fn new_named(cert: OsslDtlsCert, name: &'static str) -> Result<Self, CryptoError> {
        let mut ctx = dtls_ctx_builder(&cert, None)?;
        ctx.set_servername_callback(move |ssl, _| {
            let is_ours = ssl.servername(NameType::HOST_NAME) == Some(name);
            is_ours.then_some(()).ok_or(SniError::ALERT_FATAL)
        });
        let context = ctx.build();
        let ssl = dtls_ssl_create(&context)?;
        Ok(OsslDtlsImpl {
            _cert: Some(cert),
            psk_hint: Arc::default(),
            _context: context,
            tls: TlsStream::new(ssl, IoBuffer::default()),
        })
    }

    /// A DTLS 1.2 endpoint with `cert`, without SRTP, that a test can configure. The peer must show a
    /// certificate or key, and any will do, unless `configure` says otherwise.
    pub fn new_configured(
        cert: OsslDtlsCert,
        cipher_list: &str,
        configure: impl FnOnce(&mut SslContextBuilder),
    ) -> Result<Self, CryptoError> {
        let mut ctx = SslContextBuilder::new(SslMethod::dtls())?;
        ctx.set_cipher_list(cipher_list)?;
        ctx.set_options(SslOptions::NO_DTLSV1);
        ctx.set_max_proto_version(Some(SslVersion::DTLS1_2))?;
        let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
        ctx.set_verify_callback(mode, |_ok, _ctx| true);
        ctx.set_private_key(&cert.pkey)?;
        ctx.set_certificate(&cert.x509)?;
        configure(&mut ctx);
        let context = ctx.build();
        let ssl = dtls_ssl_create(&context)?;
        Ok(OsslDtlsImpl {
            _cert: Some(cert),
            psk_hint: Arc::default(),
            _context: context,
            tls: TlsStream::new_without_srtp(ssl, IoBuffer::default()),
        })
    }

    /// An endpoint that authenticates with `identity` and `key` only: no certificate and no
    /// SRTP. It can act as either client or server.
    pub fn new_psk(cipher_list: &str, identity: &[u8], key: &[u8]) -> Result<Self, CryptoError> {
        Self::new_psk_with_options(cipher_list, identity, key, SslOptions::empty())
    }

    pub fn new_psk_with_options(
        cipher_list: &str,
        identity: &[u8],
        key: &[u8],
        options: SslOptions,
    ) -> Result<Self, CryptoError> {
        let psk_hint = Arc::default();
        let hint = Arc::clone(&psk_hint);
        let context = dtls_create_psk_ctx(cipher_list, identity, key, hint, options)?;
        let ssl = dtls_ssl_create(&context)?;
        Ok(OsslDtlsImpl {
            _cert: None,
            psk_hint,
            _context: context,
            tls: TlsStream::new_without_srtp(ssl, IoBuffer::default()),
        })
    }
}

impl OsslDtlsImpl {
    /// Another connection without SRTP, which as a client asks to go on with the session of this one. OpenSSL forgets
    /// a session if its connection goes without a close_notify.
    pub fn another(&self) -> Result<Self, CryptoError> {
        let mut ssl = dtls_ssl_create(&self._context)?;
        if self.is_active() == Some(true) {
            let session = self.tls.ssl().session().expect("a session");
            // SAFETY: the session is of the same context.
            unsafe { ssl.set_session(session) }?;
        }
        Ok(OsslDtlsImpl {
            _cert: None,
            psk_hint: Arc::default(),
            _context: self._context.clone(),
            tls: TlsStream::new_without_srtp(ssl, IoBuffer::default()),
        })
    }

    /// Whether this connection goes on with the session of another one.
    pub fn is_resumed(&self) -> bool {
        self.tls.ssl().session_reused()
    }

    /// The PSK identity hint the server sent, if this PSK client received one.
    pub fn psk_hint(&self) -> Option<Vec<u8>> {
        self.psk_hint.lock().unwrap().clone()
    }

    pub fn set_active(&mut self, active: bool) {
        self.tls.set_active(active);
    }

    /// Override the default MTU. Must be called before the handshake starts.
    pub fn set_mtu(&mut self, mtu: u32) -> Result<(), CryptoError> {
        self.tls.set_mtu(mtu)
    }

    /// Send this name in the server_name extension of our ClientHello.
    pub fn set_host_name(&mut self, name: &str) -> Result<(), CryptoError> {
        Ok(self.tls.ssl_mut().set_hostname(name)?)
    }

    pub fn is_active(&self) -> Option<bool> {
        self.tls.is_active()
    }

    pub fn handle_receive(
        &mut self,
        m: &[u8],
        o: &mut VecDeque<DtlsEvent>,
    ) -> Result<(), CryptoError> {
        self.tls.inner_mut().set_incoming(m);

        if self.handle_handshake(o)? {
            // early return as long as we're handshaking
            return Ok(());
        }

        // A datagram can hold several records, and each read returns one.
        loop {
            let mut buf = vec![0; 2000];
            let n = match self.tls.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(v) => v,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(());
                }
                Err(e) => return Err(e.into()),
            };
            buf.truncate(n);

            o.push_back(DtlsEvent::Data(buf));
        }
    }

    pub fn poll_datagram(&mut self) -> Option<super::DatagramSend> {
        let x = self.tls.inner_mut().pop_outgoing();
        if let Some(x) = &x
            && x.len() > DATAGRAM_MTU_WARN
        {
            eprintln!("DTLS above MTU {}: {}", DATAGRAM_MTU_WARN, x.len());
        }
        x
    }

    pub fn poll_timeout(&mut self, now: Instant) -> Option<Instant> {
        // OpenSSL has a built-in timeout of 1 second that is doubled for
        // each retry. There is a way to get direct control over the
        // timeout (using DTLS_set_timer_cb), but that function doesn't
        // appear to be exposed in openssl crate yet.
        // TODO: the openssl crate would have to change to be able to use this
        // callback to make a tighter timeout handling here.
        self.tls
            .is_handshaking()
            .then(|| now + Duration::from_millis(500))
    }

    pub fn handle_input(&mut self, data: &[u8]) -> Result<(), CryptoError> {
        Ok(self.tls.write_all(data)?)
    }

    pub fn is_connected(&self) -> bool {
        self.tls.is_connected()
    }

    pub fn handle_handshake(
        &mut self,
        output: &mut VecDeque<DtlsEvent>,
    ) -> Result<bool, CryptoError> {
        if self.tls.is_connected() {
            // Nice. Nothing to do.
            Ok(false)
        } else if self.tls.complete_handshake_until_block()? {
            output.push_back(DtlsEvent::Connected);

            // PSK sessions skip the SRTP export, so they have no keying material
            if let Some((keying_material, srtp_profile, fingerprint)) =
                self.tls.take_srtp_keying_material()
            {
                output.push_back(DtlsEvent::RemoteFingerprint(fingerprint));

                output.push_back(DtlsEvent::SrtpKeyingMaterial(keying_material, srtp_profile));
            }
            Ok(false)
        } else {
            Ok(true)
        }
    }
}

pub fn dtls_create_ctx(cert: &OsslDtlsCert) -> Result<SslContext, CryptoError> {
    dtls_create_ctx_with_groups(cert, None)
}

pub fn dtls_create_ctx_with_groups(
    cert: &OsslDtlsCert,
    groups_list: Option<&str>,
) -> Result<SslContext, CryptoError> {
    Ok(dtls_ctx_builder(cert, groups_list)?.build())
}

fn dtls_ctx_builder(
    cert: &OsslDtlsCert,
    groups_list: Option<&str>,
) -> Result<SslContextBuilder, CryptoError> {
    // TODO: Technically we want to disallow DTLS < 1.2, but that requires
    // us to use this commented out unsafe. We depend on browsers disallowing
    // it instead.
    // let method = unsafe { SslMethod::from_ptr(DTLSv1_2_method()) };
    let mut ctx = SslContextBuilder::new(SslMethod::dtls())?;

    ctx.set_cipher_list(DTLS_CIPHERS)?;
    if let Some(groups) = groups_list {
        ctx.set_groups_list(groups)?;
    }
    let srtp_profiles = {
        // Rust can't join directly to a string, need to allocate a vec first :(
        // This happens very rarely so the extra allocations don't matter
        let all: Vec<_> = SrtpProfile::ALL.iter().map(openssl_name).collect();

        all.join(":")
    };
    ctx.set_tlsext_use_srtp(&srtp_profiles)?;

    let mut mode = SslVerifyMode::empty();
    mode.insert(SslVerifyMode::PEER);
    mode.insert(SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    ctx.set_verify_callback(mode, |_ok, _ctx| true);

    ctx.set_private_key(&cert.pkey)?;
    ctx.set_certificate(&cert.x509)?;

    let mut options = SslOptions::empty();
    options.insert(SslOptions::SINGLE_ECDH_USE);
    options.insert(SslOptions::NO_DTLSV1);
    // Without this OpenSSL ignores the configured MTU and falls back to 256 bytes.
    options.insert(SslOptions::NO_QUERY_MTU);
    ctx.set_options(options);

    // Enable DHE cipher suites by setting temporary DH parameters
    if let Ok(dh) = Dh::get_2048_256() {
        ctx.set_tmp_dh(dh.as_ref())?;
    }

    Ok(ctx)
}

/// A DTLS context with PSK callbacks for both roles. The client callback records the
/// server's identity hint in `psk_hint`.
pub fn dtls_create_psk_ctx(
    cipher_list: &str,
    identity: &[u8],
    key: &[u8],
    psk_hint: Arc<Mutex<Option<Vec<u8>>>>,
    options: SslOptions,
) -> Result<SslContext, CryptoError> {
    let mut ctx = SslContextBuilder::new(SslMethod::dtls())?;
    ctx.set_cipher_list(cipher_list)?;
    ctx.set_options(SslOptions::NO_DTLSV1 | options);
    ctx.set_max_proto_version(Some(SslVersion::DTLS1_2))?;

    let (client_identity, client_key) = (identity.to_vec(), key.to_vec());
    ctx.set_psk_client_callback(move |_ssl, hint, identity_out, psk_out| {
        *psk_hint.lock().unwrap() = hint.map(<[u8]>::to_vec);
        // OpenSSL reads the identity as a NUL-terminated string
        identity_out[..client_identity.len()].copy_from_slice(&client_identity);
        identity_out[client_identity.len()] = 0;
        psk_out[..client_key.len()].copy_from_slice(&client_key);
        Ok(client_key.len())
    });

    let (server_identity, server_key) = (identity.to_vec(), key.to_vec());
    ctx.set_psk_server_callback(move |_ssl, identity, psk_out| {
        // Returning 0 rejects an unknown identity
        if identity != Some(server_identity.as_slice()) {
            return Ok(0);
        }
        psk_out[..server_key.len()].copy_from_slice(&server_key);
        Ok(server_key.len())
    });

    Ok(ctx.build())
}

/// Raw public keys (RFC 7250), which the openssl crate has no functions for.
#[derive(Debug, Clone, Copy)]
pub enum CertificateTypes {
    /// For a client, what it can show. For a server, what it takes.
    OfClient,
    /// For a client, what it takes. For a server, what it can show.
    OfServer,
}

/// Set the certificate types of RFC 7250: 0 is X.509, 2 is a raw public key.
pub fn set_certificate_types(ctx: &mut SslContextBuilder, whose: CertificateTypes, types: &[u8]) {
    use std::ffi::{c_int, c_void};

    unsafe extern "C" {
        fn SSL_CTX_set1_client_cert_type(ctx: *mut c_void, types: *const u8, len: usize) -> c_int;
        fn SSL_CTX_set1_server_cert_type(ctx: *mut c_void, types: *const u8, len: usize) -> c_int;
    }

    let context = ctx.as_ptr().cast();
    // SAFETY: the context is valid for as long as its builder, and OpenSSL copies the types.
    let done = unsafe {
        match whose {
            CertificateTypes::OfClient => {
                SSL_CTX_set1_client_cert_type(context, types.as_ptr(), types.len())
            }
            CertificateTypes::OfServer => {
                SSL_CTX_set1_server_cert_type(context, types.as_ptr(), types.len())
            }
        }
    };
    assert_eq!(done, 1, "certificate types {types:?}");
}

/// Let a client ask for records with up to 512 bytes (RFC 6066, section 4).
pub fn ask_for_512_bytes(ctx: &mut SslContextBuilder) {
    use std::ffi::{c_int, c_void};

    const TLSEXT_MAX_FRAGMENT_LENGTH_512: u8 = 1;

    unsafe extern "C" {
        fn SSL_CTX_set_tlsext_max_fragment_length(ctx: *mut c_void, mode: u8) -> c_int;
    }

    let context = ctx.as_ptr().cast();
    // SAFETY: the context is valid for as long as its builder.
    let done =
        unsafe { SSL_CTX_set_tlsext_max_fragment_length(context, TLSEXT_MAX_FRAGMENT_LENGTH_512) };
    assert_eq!(done, 1);
}

fn openssl_name(profile: &SrtpProfile) -> &'static str {
    match profile {
        SrtpProfile::AES128_CM_SHA1_80 => "SRTP_AES128_CM_SHA1_80",
        SrtpProfile::AEAD_AES_128_GCM => "SRTP_AEAD_AES_128_GCM",
        SrtpProfile::AEAD_AES_256_GCM => "SRTP_AEAD_AES_256_GCM",
        _ => unreachable!(),
    }
}

pub fn dtls_ssl_create(ctx: &SslContext) -> Result<Ssl, CryptoError> {
    let mut ssl = Ssl::new(ctx)?;
    ssl.set_mtu(DATAGRAM_MTU as u32)?;
    Ok(ssl)
}
