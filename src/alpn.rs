//! The protocol that the two speak over the session (RFC 7301), which a client lists and a server chooses.

use alloc::vec::Vec;

use crate::ConfigError;
use crate::SecurityError::{self, MalformedProtocolNames, NoCommonProtocol, ProtocolNotOffered};

/// The most that a list can have with the length of each name, so that it leaves a ClientHello short.
const MAX_LIST_LEN: usize = 1024;

/// Check the names of an application, the preferred one first. None can be empty, or longer than 255 bytes
/// (RFC 7301, section 3.1).
pub fn check(names: &[Vec<u8>]) -> Result<(), ConfigError> {
    let has_right_length = |name: &Vec<u8>| (1..=255).contains(&name.len());
    let is_repeated = |i: usize| names[..i].contains(&names[i]);
    let len: usize = names.iter().map(|name| 1 + name.len()).sum();
    let is_right = names.iter().all(has_right_length)
        && len <= MAX_LIST_LEN
        && !(0..names.len()).any(is_repeated);
    is_right
        .then_some(())
        .ok_or(ConfigError::InvalidAlpnProtocols)
}

/// The data of the extension, for names that have been checked.
pub fn serialize<'a>(names: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut out = alloc::vec![0; 2];
    for name in names {
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    let len = (out.len() - 2) as u16;
    out[..2].copy_from_slice(&len.to_be_bytes());
    out
}

/// Which of our protocols a server speaks with a client that has this in its extension: the first that the
/// client has too (RFC 7301, section 3.2).
pub fn choose(ours: &[Vec<u8>], data: &[u8]) -> Result<usize, SecurityError> {
    let list = parse_list(data).ok_or(MalformedProtocolNames)?;
    let is_offered = |ours: &Vec<u8>| names(list).any(|name| name == ours);
    let chosen = ours.iter().position(is_offered);
    chosen.ok_or(NoCommonProtocol)
}

/// Which of our protocols the server has chosen, by the extension in its answer (RFC 7301, section 3.1).
pub fn chosen(ours: &[Vec<u8>], data: &[u8]) -> Result<usize, SecurityError> {
    let list = parse_list(data).ok_or(MalformedProtocolNames)?;
    let mut listed = names(list);
    let (Some(name), None) = (listed.next(), listed.next()) else {
        return Err(MalformedProtocolNames);
    };
    let chosen = ours.iter().position(|ours| name == ours);
    chosen.ok_or(ProtocolNotOffered)
}

/// The names with their lengths, if there is one at least and each is whole and not empty.
fn parse_list(data: &[u8]) -> Option<&[u8]> {
    let (len, list) = data.split_first_chunk()?;
    let is_whole = usize::from(u16::from_be_bytes(*len)) == list.len();
    if !is_whole || list.is_empty() {
        return None;
    }
    let mut rest = list;
    while !rest.is_empty() {
        rest = split_name(rest)?.1;
    }
    Some(list)
}

/// The names in a list from [`parse_list`].
fn names(mut list: &[u8]) -> impl Iterator<Item = &[u8]> {
    core::iter::from_fn(move || {
        let (name, rest) = split_name(list)?;
        list = rest;
        Some(name)
    })
}

/// The first name, and what is after it.
fn split_name(list: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = list.split_first()?;
    rest.split_at_checked(usize::from(*len))
        .filter(|(name, _)| !name.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ours(names: &[&str]) -> Vec<Vec<u8>> {
        names.iter().map(|name| name.as_bytes().to_vec()).collect()
    }

    #[test]
    fn a_list_reads_as_it_was_written() {
        let names = ours(&["coap", "h2"]);
        let data = serialize(names.iter().map(Vec::as_slice));
        assert_eq!(data, b"\0\x08\x04coap\x02h2");
        assert_eq!(choose(&names[1..], &data), Ok(0));
        assert_eq!(choose(&names, &data), Ok(0));
        assert_eq!(choose(&ours(&["x", "h2", "coap"]), &data), Ok(1));
    }

    #[test]
    fn a_list_that_is_not_whole_is_refused() {
        for data in [
            &b""[..],
            b"\0",
            b"\0\0",
            b"\0\x01\0",
            b"\0\x03\x01a\0",
            b"\0\x02\x02a",
            b"\0\x03\x01a",
            b"\0\x02\x01a\0",
            b"\0\x04\x01a\x02b",
        ] {
            let ours = ours(&["a"]);
            assert_eq!(choose(&ours, data), Err(MalformedProtocolNames), "{data:?}");
            assert_eq!(chosen(&ours, data), Err(MalformedProtocolNames), "{data:?}");
        }
    }
}
