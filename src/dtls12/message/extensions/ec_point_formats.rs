use nom::error::{Error, ErrorKind};
use nom::{Err, IResult};

const UNCOMPRESSED: u8 = 0;

/// What we send: a list with the uncompressed format, which is the only one that is still in use (RFC 8422,
/// section 5.1.2).
pub const UNCOMPRESSED_ONLY: [u8; 2] = [1, UNCOMPRESSED];

/// Whether the uncompressed format is in the list of the peer.
pub fn parse_has_uncompressed(input: &[u8]) -> IResult<&[u8], bool> {
    match input {
        [length, formats @ ..] if !formats.is_empty() && formats.len() == usize::from(*length) => {
            Ok((&[], formats.contains(&UNCOMPRESSED)))
        }
        _ => Err(Err::Failure(Error::new(input, ErrorKind::LengthValue))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_uncompressed_format_can_be_anywhere_in_the_list() {
        let most = [&[255][..], &[1; 254], &[0]].concat();
        for (list, expected) in [
            (&UNCOMPRESSED_ONLY[..], true),
            (&[3, 0, 1, 2], true),
            (&[3, 2, 0, 255], true),
            (&[4, 0, 0, 0, 0], true),
            (&most, true),
            (&[1, 1], false),
            (&[3, 1, 2, 255], false),
        ] {
            assert_eq!(parse_has_uncompressed(list), Ok((&[][..], expected)));
        }
    }

    #[test]
    fn a_list_with_another_length_cannot_be_read() {
        for list in [&[][..], &[0], &[1], &[0, 0], &[2, 0], &[1, 0, 0]] {
            assert!(parse_has_uncompressed(list).is_err(), "{list:?}");
        }
    }
}
