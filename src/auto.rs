//! A client that does not know yet whether the server takes DTLS 1.2 or 1.3.
//!
//! [`HybridClientHello`] offers both. [`ClientPending`] sends it, and waits for the first message of the
//! server. A HelloVerifyRequest is of DTLS 1.2, and a ServerHello says itself which version it is. Then a
//! client of that version goes on.
//!
//! The first ClientHello has a classical share. With X25519MLKEM768 in the configuration it is in
//! `supported_groups`, so a server can ask for it in a HelloRetryRequest. That says that the version is
//! 1.3, so only a client of 1.3 has to send the larger share. Some embedded peers do not take a first
//! ClientHello in fragments, so it goes in one datagram if the MTU has room for it. See
//! [Pion's interoperability notes](https://joturk.net/posts/dtls#why-tls-falls-apart-on-postcards).
//!
//! A server needs nothing of this: it is one of DTLS 1.3, which asks a client without that for the cookie
//! of DTLS 1.2 too. It gives [`Error::Dtls12Fallback`] for the ClientHello that has it, or for the first
//! one if the configuration asks for no cookie.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem;

use arrayvec::ArrayVec;

use crate::Instant;
use crate::alert::{AlertQueue, ReceivedAlert};
use crate::alpn;
use crate::buffer::Buf;
use crate::crypto::ActiveKeyExchange;
use crate::dtls12::message::ServerHello as Dtls12ServerHello;
use crate::dtls12::message::SupportedGroupsExtension as Dtls12SupportedGroups;
use crate::dtls12::message::UNCOMPRESSED_ONLY;
use crate::dtls12::message::{Cookie, HelloVerifyRequest, MessageType, serialize_host_name};
use crate::dtls13::message::KeyShareClientHello;
use crate::dtls13::message::KeyShareEntry;
use crate::dtls13::message::Random;
use crate::dtls13::message::SupportedGroupsExtension;
use crate::dtls13::message::UseSrtpExtension;
use crate::dtls13::message::{Extension, ExtensionType, ServerHello};
use crate::failure;
use crate::reassembly::{FRAGMENT_HEADER_LEN, Fragment, Message, Reassembly, Seen};
use crate::records::{HEADER_LEN, first_plain, push_header, split_first};
use crate::sync::Arc;
use crate::timer::HandshakeTimers;
use crate::types::{ContentType, NamedGroup, ProtocolVersion, Sequence, SignatureScheme};
use crate::{Config, CryptoError, DtlsCertificate, Error, Output, SeededRng, TimeoutError};
use crate::{SecurityError, UnexpectedMessageError};

// Extension type constants
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_MAX_FRAGMENT_LENGTH: u16 = 0x0001;
const EXT_ALPN: u16 = 0x0010;
const EXT_SUPPORTED_GROUPS: u16 = 0x000A;
const EXT_EC_POINT_FORMATS: u16 = 0x000B;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000D;
const EXT_USE_SRTP: u16 = 0x000E;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXT_COOKIE: u16 = 0x002C;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_SIGNATURE_ALGORITHMS_CERT: u16 = 0x0032;
const EXT_RENEGOTIATION_INFO: u16 = 0xFF01;

/// A self-contained hybrid ClientHello compatible with both DTLS 1.2 and 1.3.
///
/// Holds the offer fields, the serialized message and crypto state needed to fork into either
/// version's handshake once the server responds:
///
/// - **DTLS 1.3 fork**: the message and the ECDHE private key are injected
///   into a `Client13` via `new_from_hybrid`.
/// - **DTLS 1.2 fork**: random and transcript are injected into `Client12`.
///   Both clients retain the offer for cookie retries.
///
/// These buffers are temporary probe state created before an engine exists.
/// The selected engine copies the needed bytes into its own buffers; probe
/// buffers are retained through ServerHello and never returned to the engine's pool.
pub(crate) struct HybridClientHello {
    /// Client random used in the ClientHello.
    pub random: Random,

    /// ECDHE private key from the key_share extension.
    pub active_key_exchange: Option<Box<dyn ActiveKeyExchange>>,

    cipher_suites: ArrayVec<u16, 16>,
    cookie: Cookie,
    /// As many as the settings of the application ask for, and the cookie of a server.
    extensions: Vec<Extension>,
    extension_data: Buf,

    /// DTLS handshake fragment: msg_type(1) + length(3) + message_seq(2)
    ///     + fragment_offset(3) + fragment_length(3) + CH body.
    ///     Both clients have it in their transcripts, also if it goes in fragments.
    pub handshake_fragment: Buf,
}

/// The suites of DTLS 1.2 that a client of both versions offers, none with a pre-shared key or CBC.
/// The DTLS 1.2 fallback ([`HybridClientHello`]) is certificate-auth only and cannot complete a PSK suite.
pub(crate) fn dtls12_suites(config: &Config) -> impl Iterator<Item = u16> + '_ {
    let suites = config.dtls12_cipher_suites().map(|cs| cs.suite());
    suites
        .filter(|suite| !suite.is_psk() && !suite.is_cbc())
        .map(|suite| suite.as_u16())
}

impl HybridClientHello {
    /// Build a hybrid ClientHello from the given configuration.
    ///
    /// The configuration has to have a suite of DTLS 1.3, and one of [`dtls12_suites`].
    /// Serializes the ClientHello body with both DTLS 1.2 and 1.3 cipher
    /// suites, `supported_versions` offering both versions, and 1.2-compat
    /// extensions (`ec_point_formats`, `extended_master_secret`,
    /// `renegotiation_info`).
    pub fn new(config: &Arc<Config>) -> Result<Self, Error> {
        let mut rng = SeededRng::new(config.rng_seed(), config.crypto_provider().secure_random);
        let random = Random::new(&mut rng)?;

        // Start a classical key exchange for the initial probe. There is always a group for it: each suite of
        // `dtls12_suites` needs one, and no `Config` is built without.
        let group = config
            .initial_auto_kx_group()
            .filter(|group| group.name().is_supported())
            .ok_or(Error::CryptoError(
                CryptoError::NoSupportedKeyExchangeGroups,
            ))?;
        let kx_buf = Buf::new();
        let key_exchange = group
            .start_exchange_with_rng(kx_buf, &mut |bytes| rng.fill_secret(bytes))
            .map_err(Error::CryptoError)?;

        // cipher_suites: 1.3 suites first
        let mut suites: ArrayVec<u16, 16> = ArrayVec::new();
        for cs in config.dtls13_cipher_suites() {
            suites.push(cs.suite().as_u16());
        }
        suites.extend(dtls12_suites(config));
        // ---- Extensions ----
        // Build extension data into a separate buffer, then write the
        // extensions_length + extension entries into ch_body.
        let mut ext_buf = Buf::new();
        let mut ext_entries: Vec<(u16, usize, usize)> = Vec::new();

        // 1. supported_versions: [DTLS 1.3, DTLS 1.2]
        let start = ext_buf.len();
        ext_buf.push(4); // list_len = 2 versions * 2 bytes
        ext_buf.extend_from_slice(&0xFEFCu16.to_be_bytes()); // DTLS 1.3
        ext_buf.extend_from_slice(&0xFEFDu16.to_be_bytes()); // DTLS 1.2
        ext_entries.push((EXT_SUPPORTED_VERSIONS, start, ext_buf.len()));

        // 2. supported_groups (filtered by config)
        let start = ext_buf.len();
        let groups: ArrayVec<NamedGroup, 5> = config.kx_groups().map(|g| g.name()).collect();
        let sg = SupportedGroupsExtension { groups };
        sg.serialize(&mut ext_buf);
        ext_entries.push((EXT_SUPPORTED_GROUPS, start, ext_buf.len()));

        // 3. key_share (ECDHE public key)
        let pub_key = key_exchange.pub_key();
        let mut key_data = Buf::new();
        let pub_key_start = key_data.len();
        key_data.extend_from_slice(pub_key);
        let pub_key_end = key_data.len();

        let start = ext_buf.len();
        let mut entries = ArrayVec::new();
        entries.push(KeyShareEntry {
            group: group.name(),
            key_exchange_range: pub_key_start..pub_key_end,
        });
        let ks = KeyShareClientHello::new(entries);
        ks.serialize(&key_data, &mut ext_buf);
        ext_entries.push((EXT_KEY_SHARE, start, ext_buf.len()));

        // 4. signature_algorithms
        let start = ext_buf.len();
        let ours = SignatureScheme::supported_by(config.crypto_provider());
        let chain = config.chain_algorithms();
        ext_buf.extend_from_slice(&chain.signature_algorithms(&ours));
        ext_entries.push((EXT_SIGNATURE_ALGORITHMS, start, ext_buf.len()));

        // 5. use_srtp
        let srtp_profiles = config.srtp_profiles();
        if !srtp_profiles.is_empty() {
            let start = ext_buf.len();
            let use_srtp = UseSrtpExtension::new(srtp_profiles.iter().copied(), []);
            use_srtp.serialize(&mut ext_buf);
            ext_entries.push((EXT_USE_SRTP, start, ext_buf.len()));
        }

        // 6. ec_point_formats, as the suites of DTLS 1.2 all have a curve here (RFC 8422, section 4)
        let start = ext_buf.len();
        ext_buf.extend_from_slice(&UNCOMPRESSED_ONLY);
        ext_entries.push((EXT_EC_POINT_FORMATS, start, ext_buf.len()));

        // 7. extended_master_secret (empty, DTLS 1.2 compat)
        ext_entries.push((EXT_EXTENDED_MASTER_SECRET, ext_buf.len(), ext_buf.len()));

        // 8. renegotiation_info (empty renegotiated_connection, DTLS 1.2 compat)
        let start = ext_buf.len();
        ext_buf.push(0); // renegotiated_connection length = 0
        ext_entries.push((EXT_RENEGOTIATION_INFO, start, ext_buf.len()));

        // 9. server_name (RFC 6066, section 3)
        if let Some(name) = config.server_name() {
            let start = ext_buf.len();
            ext_buf.extend_from_slice(&serialize_host_name(name));
            ext_entries.push((EXT_SERVER_NAME, start, ext_buf.len()));
        }

        // 10. max_fragment_length (RFC 6066, section 4)
        if let Some(size) = config.max_fragment_length() {
            let start = ext_buf.len();
            ext_buf.push(size.as_u8());
            ext_entries.push((EXT_MAX_FRAGMENT_LENGTH, start, ext_buf.len()));
        }

        // 11. application_layer_protocol_negotiation (RFC 7301)
        let protocols = config.alpn_protocols();
        if !protocols.is_empty() {
            let start = ext_buf.len();
            let names = protocols.iter().map(Vec::as_slice);
            ext_buf.extend_from_slice(&alpn::serialize(names));
            ext_entries.push((EXT_ALPN, start, ext_buf.len()));
        }

        // 12. signature_algorithms_cert
        if let Some(listed) = chain.signature_algorithms_cert(&ours) {
            let start = ext_buf.len();
            ext_buf.extend_from_slice(&listed);
            ext_entries.push((EXT_SIGNATURE_ALGORITHMS_CERT, start, ext_buf.len()));
        }

        let mut hello = HybridClientHello {
            random,
            active_key_exchange: Some(key_exchange),
            cipher_suites: suites,
            cookie: Cookie::empty(),
            extensions: ext_entries
                .into_iter()
                .map(|(kind, start, end)| Extension {
                    extension_type: ExtensionType::from_u16(kind),
                    extension_data_range: start..end,
                })
                .collect(),
            extension_data: ext_buf,
            handshake_fragment: Buf::new(),
        };
        let mut ch_body = Buf::new();
        hello.serialize(&mut ch_body);

        // ---- Build DTLS handshake fragment ----
        // msg_type(1) + length(3) + message_seq(2) + frag_offset(3) + frag_len(3) + body
        let body_len = ch_body.len() as u32;
        let mut handshake_fragment = Buf::new();
        handshake_fragment.push(0x01); // msg_type = ClientHello
        handshake_fragment.extend_from_slice(&body_len.to_be_bytes()[1..]); // length (3 bytes)
        handshake_fragment.extend_from_slice(&0u16.to_be_bytes()); // message_seq = 0
        handshake_fragment.extend_from_slice(&0u32.to_be_bytes()[1..]); // fragment_offset (3 bytes)
        handshake_fragment.extend_from_slice(&body_len.to_be_bytes()[1..]); // fragment_length (3 bytes)
        handshake_fragment.extend_from_slice(&ch_body);

        hello.handshake_fragment = handshake_fragment;
        Ok(hello)
    }

    /// Apply an HVR cookie after the server has selected DTLS 1.2.
    pub fn set_legacy_cookie(&mut self, cookie: Cookie, config: &Config) {
        let has_replaced_offer = !self.cookie.is_empty();
        self.cookie = cookie;
        if has_replaced_offer {
            return;
        }
        // DTLS 1.3 requires an empty legacy cookie, so stop advertising it.
        self.extensions.retain(|ext| {
            ext.extension_type != ExtensionType::SupportedVersions
                && ext.extension_type != ExtensionType::KeyShare
        });
        let advertised_hybrid = config
            .kx_groups()
            .any(|group| group.name() == NamedGroup::X25519MLKEM768);
        if advertised_hybrid {
            let groups = config
                .kx_groups()
                .filter(|group| group.name().is_supported())
                .map(|group| group.name())
                .collect();
            let supported = Dtls12SupportedGroups { groups };
            self.set_extension(EXT_SUPPORTED_GROUPS, |out| supported.serialize(out));
        }
    }

    /// Apply an HRR cookie, including its existing u16 length prefix.
    pub fn set_retry_cookie(&mut self, cookie: &[u8]) {
        self.set_extension(EXT_COOKIE, |data| data.extend_from_slice(cookie));
    }

    /// Replace the public key share when HRR selects a different group.
    pub fn set_key_share(&mut self, group: NamedGroup, public_key: &[u8]) {
        self.set_extension(EXT_KEY_SHARE, |data| {
            let mut entries = ArrayVec::new();
            entries.push(KeyShareEntry {
                group,
                key_exchange_range: 0..public_key.len(),
            });
            KeyShareClientHello::new(entries).serialize(public_key, data);
        });
    }

    fn set_extension(&mut self, kind: u16, write: impl FnOnce(&mut Buf)) {
        let start = self.extension_data.len();
        write(&mut self.extension_data);
        let entry = Extension {
            extension_type: ExtensionType::from_u16(kind),
            extension_data_range: start..self.extension_data.len(),
        };
        if let Some(existing) = self
            .extensions
            .iter_mut()
            .find(|ext| ext.extension_type == entry.extension_type)
        {
            *existing = entry;
        } else {
            self.extensions.push(entry);
        }
    }

    /// The types of the extensions that the hello has.
    pub fn extension_types(&self) -> impl Iterator<Item = u16> {
        let extensions = self.extensions.iter();
        extensions.map(|ext| ext.extension_type.as_u16())
    }

    /// The length of all extensions. [`Self::serialize`] needs one that fits in 16 bits.
    pub fn extensions_len(&self) -> usize {
        let extensions = self.extensions.iter();
        extensions
            .map(|ext| 4 + ext.extension_data_range.len())
            .sum()
    }

    /// Serialize the retained offer.
    pub fn serialize(&self, body: &mut Buf) {
        body.extend_from_slice(&0xFEFDu16.to_be_bytes());
        self.random.serialize(body);
        body.push(0); // empty session ID
        body.push(self.cookie.len() as u8);
        body.extend_from_slice(&self.cookie);
        body.extend_from_slice(&((self.cipher_suites.len() * 2) as u16).to_be_bytes());
        for suite in &self.cipher_suites {
            body.extend_from_slice(&suite.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]); // null compression

        body.extend_from_slice(&(self.extensions_len() as u16).to_be_bytes());
        for ext in &self.extensions {
            ext.serialize(&self.extension_data, body);
        }
    }
}

/// Sends a ClientHello for both versions, and waits for the first message of the server, which tells the
/// version.
///
/// Anyone can send what comes here, so all that cannot be read is as if it never came (RFC 6347, section
/// 4.1.2.7, and RFC 9147, section 4.5.2).
pub(crate) struct ClientPending {
    /// `None` if there can be none, for example without random bytes.
    hybrid: Option<Box<HybridClientHello>>,
    /// Why there is none, until the application has the error.
    failure: Option<Error>,
    config: Arc<Config>,
    certificate: DtlsCertificate,
    /// The first byte of the body of the ClientHello that has to go out, with all after it. `None` if all has
    /// gone.
    due: Option<usize>,
    /// The datagram that goes next.
    packet: Option<Buf>,
    /// The number of the next record. Each repeat of the ClientHello has one of its own (RFC 9147, section
    /// 4.2).
    next_number: u64,
    /// What has come of the first message of the server, and of those after it.
    handshakes: Reassembly,
    /// The records with that, for the client that goes on.
    kept: Vec<u8>,
    /// Last time handle_timeout was called.
    last_now: Instant,
    timers: HandshakeTimers,
    rng: SeededRng,
    has_ended: bool,
}

/// The server has told its version.
pub(crate) struct Told<'a> {
    pub version: ProtocolVersion,
    /// The records that the client of that version has to read first.
    pub kept: Vec<u8>,
    /// What it has to read then, of the datagram that told the version.
    pub rest: &'a [u8],
}

/// What a client of one version goes on with, once the server has told the version.
pub(crate) struct Begun {
    pub hybrid: Box<HybridClientHello>,
    pub config: Arc<Config>,
    pub certificate: DtlsCertificate,
    pub now: Instant,
    pub timers: HandshakeTimers,
    /// The number of the next record.
    pub next_number: u64,
}

impl ClientPending {
    /// If there can be no ClientHello, [`Self::handle_timeout`] gives the error.
    pub fn new(config: Arc<Config>, certificate: DtlsCertificate, now: Instant) -> Self {
        let (hybrid, failure) = match HybridClientHello::new(&config) {
            Ok(hybrid) => (Some(Box::new(hybrid)), None),
            Err(error) => (None, Some(error)),
        };
        let mut rng = SeededRng::new(config.rng_seed(), config.crypto_provider().secure_random);
        let mut timers = HandshakeTimers::new(&config, &mut rng);
        timers.begin_flight(&mut rng);
        let handshakes = Reassembly::new(config.max_queue_rx_bytes());
        let mut client = ClientPending {
            hybrid,
            failure,
            config,
            certificate,
            due: None,
            packet: None,
            next_number: 0,
            handshakes,
            kept: Vec::new(),
            last_now: now,
            timers,
            rng,
            has_ended: false,
        };
        client.send_hello();
        client
    }

    /// The timer of the last one only runs once that has gone, or its first fragment. What is left of it then
    /// does not go, as this one has all.
    fn send_hello(&mut self) {
        self.due = Some(0);
        self.cut_hello();
    }

    /// Make the next datagram with what is due of the ClientHello. It has all if that fits, and a fragment if
    /// not (RFC 6347, section 4.2.3, and RFC 9147, section 5.5).
    fn cut_hello(&mut self) {
        let Some(hybrid) = &self.hybrid else { return };
        let Some(offset) = self.due.take() else {
            return;
        };
        let body = &hybrid.handshake_fragment[FRAGMENT_HEADER_LEN..];
        // No `Config` has an MTU without room for some of it.
        let room = self.config.mtu() - HEADER_LEN - FRAGMENT_HEADER_LEN;
        let end = body.len().min(offset + room);
        let fragment = Fragment {
            kind: MessageType::ClientHello.as_u8(),
            seq: 0,
            total: body.len(),
            offset,
            bytes: &body[offset..end],
        };
        let content = [&fragment.header()[..], fragment.bytes];
        let number = take_number(&mut self.next_number);
        self.packet = Some(plain_record(ContentType::Handshake, number, &content));
        self.due = (end < body.len()).then_some(end);
    }

    /// Take a datagram, until the server has told its version. Alerts go to `alerts`, but not those in what
    /// is left then.
    ///
    /// Not inlined, as [`Dtls::handle_packet`](crate::Dtls::handle_packet) would need the stack of this for
    /// every datagram.
    #[inline(never)]
    pub fn handle_packet<'a>(
        &mut self,
        packet: &'a [u8],
        alerts: &mut AlertQueue,
    ) -> Result<Option<Told<'a>>, Error> {
        let result = self.take_packet(packet, alerts);
        result.map_err(|error| self.fail(error))
    }

    fn take_packet<'a>(
        &mut self,
        packet: &'a [u8],
        alerts: &mut AlertQueue,
    ) -> Result<Option<Told<'a>>, Error> {
        // Without a ClientHello nothing is an answer.
        let mut rest = if self.hybrid.is_some() { packet } else { &[] };
        while let Some((record, after)) = split_first(rest) {
            // The version of the record does not count yet, and only plaintext can come before a ServerHello.
            let plain = first_plain(record, ProtocolVersion::DTLS1_3);
            let told = match plain.map(|(plain, _)| (plain.kind, plain.content)) {
                Some((ContentType::Alert, content)) => {
                    self.take_alert(content, alerts)?;
                    None
                }
                Some((_, content)) => self.take_handshake(record, content)?,
                None => None,
            };
            if let Some(version) = told {
                let kept = mem::take(&mut self.kept);
                return Ok(Some(Told {
                    version,
                    kept,
                    rest,
                }));
            }
            rest = after;
        }
        Ok(None)
    }

    /// Take a record with this content, and say which version it tells. Then the record is not among those
    /// that are kept.
    fn take_handshake(
        &mut self,
        record: &[u8],
        content: &[u8],
    ) -> Result<Option<ProtocolVersion>, Error> {
        let is_kept = self.take_fragments(content)?;
        let Some(message) = self.handshakes.peek() else {
            if is_kept {
                self.keep(record);
            }
            return Ok(None);
        };
        // The client of the version drops a record that has another version (RFC 6347, section 4.1).
        let fits = |version: &ProtocolVersion| first_plain(record, *version).is_some();
        let version = version_of(message)?.filter(fits);
        if version.is_none() {
            debug!("Discarding the first message of the server: it cannot be read");
            // As if it never came, and so are the records with its parts. Any others in there come again.
            self.handshakes.forget_parts();
            self.kept.clear();
        }
        Ok(version)
    }

    fn take_alert(&mut self, content: &[u8], alerts: &mut AlertQueue) -> Result<(), Error> {
        let [level, description, ..] = *content else {
            return Ok(());
        };
        alerts.push(ReceivedAlert::new(level, description, false));
        // The application decides whether one that anyone can forge counts.
        if level == 2 && !self.config.ignore_unprotected_alerts() {
            return Err(SecurityError::FatalAlert { description }.into());
        }
        Ok(())
    }

    /// Whether something in it was kept.
    fn take_fragments(&mut self, mut content: &[u8]) -> Result<bool, Error> {
        let mut is_kept = false;
        while let Some((fragment, after)) = Fragment::split(content) {
            content = after;
            // It is no part of a handshake, and may be ignored (RFC 5246, section 7.4.1.1).
            if fragment.kind != HELLO_REQUEST {
                is_kept |= self.handshakes.insert(0, &fragment)? == Seen::Kept;
            }
        }
        Ok(is_kept)
    }

    /// Keep a record until the version is known. The oldest make way, as the server sends its own again.
    fn keep(&mut self, record: &[u8]) {
        let max_bytes = self.config.max_queue_rx_bytes();
        let room = max_bytes.saturating_sub(self.handshakes.memory());
        let mut gone = 0;
        while self.kept.len() - gone + record.len() > room {
            let Some((oldest, _)) = split_first(&self.kept[gone..]) else {
                break;
            };
            gone += oldest.len();
        }
        self.kept.drain(..gone);
        let len = self.kept.len() + record.len();
        self.kept.shrink_to(len);
        if len <= room {
            self.kept.reserve_exact(record.len());
            self.kept.extend_from_slice(record);
        }
    }

    /// End the session for this error, and tell the server.
    fn fail(&mut self, error: Error) -> Error {
        self.close();
        if let Some(description) = failure::alert(&error, ProtocolVersion::DTLS1_3) {
            let number = take_number(&mut self.next_number);
            let fatal = [2, description];
            self.packet = Some(plain_record(ContentType::Alert, number, &[&fatal]));
        }
        error
    }

    pub fn handle_timeout(&mut self, now: Instant) -> Result<(), Error> {
        self.last_now = now;
        if self.has_ended {
            return Ok(());
        }
        if let Some(error) = self.failure.take() {
            self.close();
            return Err(error);
        }
        match self.timers.handle_timeout(now, &mut self.rng) {
            Ok(true) => self.send_hello(),
            Ok(false) => {}
            Err(error) => {
                self.close();
                return Err(Error::Timeout(match error {
                    TimeoutError::Handshake => TimeoutError::HybridClientHello,
                    other => other,
                }));
            }
        }
        Ok(())
    }

    pub fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> Output<'a> {
        let Some(packet) = &self.packet else {
            if self.failure.is_some() {
                return Output::Timeout(self.last_now);
            }
            return Output::Timeout(self.timers.poll_timeout(self.last_now));
        };
        let len = packet.len();
        if buf.len() < len {
            return Output::BufferTooSmall { needed: len };
        }
        buf[..len].copy_from_slice(packet);
        self.packet = None;
        if !self.has_ended {
            self.timers.start_handshake(self.last_now);
            self.timers.flight_sent(self.last_now);
            self.cut_hello();
        }
        Output::Packet(&buf[..len])
    }

    pub fn has_ended(&self) -> bool {
        self.has_ended
    }

    /// Whether it has ended, and nothing is left to be sent.
    pub fn is_closed(&self) -> bool {
        self.has_ended && self.packet.is_none()
    }

    /// End without an alert. One that is still to be sent goes.
    pub fn close(&mut self) {
        if !self.has_ended {
            self.has_ended = true;
            self.failure = None;
            self.packet = None;
            self.timers.stop();
        }
    }

    /// The next ClientHello has datagrams of at most this size, and so has the client that goes on.
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), Error> {
        self.config = Arc::new(self.config.with_mtu(mtu)?);
        Ok(())
    }

    /// The ClientHello, for the client that goes on.
    pub fn take_hello(&mut self) -> Option<Box<HybridClientHello>> {
        self.hybrid.take()
    }

    pub fn into_begun(self, hybrid: Box<HybridClientHello>) -> Begun {
        // Bind the fields first: CodeQL treats a value holding `self.certificate`
        // directly as sensitive data and taints every element, including `config`.
        let Self {
            config,
            certificate,
            last_now,
            mut timers,
            next_number,
            ..
        } = self;
        // A repeat of the ClientHello that has not gone, or a part of one, is as if the network lost it.
        timers.start_handshake(last_now);
        timers.flight_sent(last_now);
        Begun {
            hybrid,
            config,
            certificate,
            now: last_now,
            timers,
            next_number,
        }
    }
}

const HELLO_REQUEST: u8 = 0;

fn take_number(next_number: &mut u64) -> Sequence {
    let sequence_number = *next_number;
    *next_number += 1;
    Sequence {
        epoch: 0,
        sequence_number,
    }
}

/// The content is in pieces, which follow each other.
fn plain_record(kind: ContentType, number: Sequence, content: &[&[u8]]) -> Buf {
    let len = content.iter().map(|piece| piece.len()).sum();
    let mut record = Buf::new();
    record.reserve_exact(HEADER_LEN + len);
    let version = ProtocolVersion::DTLS1_2;
    push_header(kind, version, number, len, &mut record);
    for piece in content {
        record.extend_from_slice(piece);
    }
    record
}

/// The version that the first message of a server tells. `None` if it cannot be read.
fn version_of(message: &Message) -> Result<Option<ProtocolVersion>, Error> {
    match MessageType::from_u8(message.kind) {
        MessageType::HelloVerifyRequest => {
            let request = HelloVerifyRequest::parse(&message.body);
            Ok(matches!(request, Ok(([], _))).then_some(ProtocolVersion::DTLS1_2))
        }
        MessageType::ServerHello => Ok(version_of_server_hello(&message.body)),
        // RFC 8446, section 4
        _ => Err(Error::UnexpectedMessage(
            UnexpectedMessageError::HandshakeOutOfOrder,
        )),
    }
}

/// `None` if it can be read in neither version.
///
/// Only a server of DTLS 1.3 has `supported_versions` in it (RFC 8446, section 4.2.1), so the client of 1.3
/// refuses another version there. The random of a HelloRetryRequest is of 1.3 too (section 4.1.3).
fn version_of_server_hello(body: &[u8]) -> Option<ProtocolVersion> {
    let Ok(([], hello)) = ServerHello::parse(body, 0) else {
        return None;
    };
    if hello.selected_version().is_some() || hello.is_hello_retry_request() {
        return Some(ProtocolVersion::DTLS1_3);
    }
    let of_12 = Dtls12ServerHello::parse(body, 0);
    matches!(of_12, Ok(([], _))).then_some(ProtocolVersion::DTLS1_2)
}

#[cfg(all(test, any(feature = "aws-lc-rs", feature = "rust-crypto")))]
mod tests {
    use super::*;
    use crate::PskResolver;
    use crate::dtls12::message::Dtls12CipherSuite;

    fn offered_cipher_suites(hybrid: &HybridClientHello) -> Vec<u16> {
        let body = &hybrid.handshake_fragment[12..];
        let mut offset = 2 + 32; // legacy_version + random

        let session_id_len = body[offset] as usize;
        offset += 1 + session_id_len;

        let cookie_len = body[offset] as usize;
        offset += 1 + cookie_len;

        let suites_len = u16::from_be_bytes([body[offset], body[offset + 1]]) as usize;
        offset += 2;

        body[offset..offset + suites_len]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|chunk| u16::from_be_bytes([chunk[0], chunk[1]]))
            .collect()
    }

    struct DummyResolver;

    impl PskResolver for DummyResolver {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(b"0123456789abcdef".to_vec())
        }
    }

    #[test]
    fn hybrid_client_hello_excludes_psk_dtls12_suites() {
        let config = Arc::new(
            Config::builder()
                .with_psk_client(b"identity".to_vec(), Arc::new(DummyResolver))
                .build()
                .expect("config with PSK should build"),
        );

        assert!(
            config.dtls12_cipher_suites().any(|cs| cs.suite().is_psk()),
            "precondition: PSK-enabled config should expose a PSK DTLS 1.2 suite"
        );

        let hybrid = HybridClientHello::new(&config).expect("hybrid ClientHello should build");
        let offered = offered_cipher_suites(&hybrid);

        assert!(
            !offered
                .iter()
                .any(|&suite| Dtls12CipherSuite::from_u16(suite).is_psk()),
            "auto client must not advertise PSK DTLS 1.2 suites it cannot use after fallback"
        );
    }
}
