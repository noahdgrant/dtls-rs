use core::ops::Range;

use nom::IResult;
use nom::bytes::complete::take;
use nom::number::complete::{be_u16, be_u32};

use crate::buffer::Buf;

/// NewSessionTicket (RFC 5077, section 3.3).
#[derive(Debug, PartialEq, Eq)]
pub struct NewSessionTicket {
    /// For how many seconds the client should keep it. Zero says nothing.
    pub lifetime_hint: u32,
    /// It is empty if the server has changed its mind.
    pub ticket: Range<usize>,
}

impl NewSessionTicket {
    pub fn parse(input: &[u8]) -> IResult<&[u8], NewSessionTicket> {
        let (rest, lifetime_hint) = be_u32(input)?;
        let (rest, len) = be_u16(rest)?;
        let start = input.len() - rest.len();
        let (rest, ticket) = take(len)(rest)?;
        let ticket = start..start + ticket.len();
        Ok((
            rest,
            NewSessionTicket {
                lifetime_hint,
                ticket,
            },
        ))
    }

    /// The ticket has to fit in 16 bits of length.
    pub fn serialize(lifetime_hint: u32, ticket: &[u8], output: &mut Buf) {
        output.extend_from_slice(&lifetime_hint.to_be_bytes());
        output.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        output.extend_from_slice(ticket);
    }
}
