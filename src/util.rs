use arrayvec::{ArrayVec, CapacityError};
use nom::error::{ErrorKind, ParseError};
use nom::{Err, IResult, Input, Parser};

/// Collect a value of a list of the peer. No specification forbids one that comes again, so it counts once,
/// and a list with room for all that we know does not overflow.
pub fn push_once<T: PartialEq, const N: usize>(
    list: &mut ArrayVec<T, N>,
    value: T,
) -> Result<(), CapacityError<T>> {
    match list.contains(&value) {
        true => Ok(()),
        false => list.try_push(value),
    }
}

/// A combinator that parses items using the provided parser but only collects
/// items that pass a filter predicate, each of them once. Allows zero matches.
#[inline(always)]
pub fn many0<I, O, E, F, P, const N: usize>(
    mut parser: F,
    predicate: P,
) -> impl FnMut(I) -> IResult<I, ArrayVec<O, N>, E>
where
    I: Clone + Input,
    O: PartialEq,
    F: Parser<I, Output = O, Error = E>,
    P: Fn(&O) -> bool,
    E: ParseError<I>,
{
    move |mut i: I| {
        let mut acc = ArrayVec::new();

        loop {
            let len = i.input_len();
            if len == 0 {
                break;
            }

            match parser.parse(i.clone()) {
                Err(Err::Error(_)) => break,
                Err(e) => return Err(e),
                Ok((i1, o)) => {
                    // infinite loop check: the parser must always consume
                    if i1.input_len() == len {
                        return Err(Err::Error(E::from_error_kind(i, ErrorKind::Many0)));
                    }

                    i = i1;
                    // Only collect items that pass the filter, and each of them once
                    if predicate(&o) && push_once(&mut acc, o).is_err() {
                        return Err(Err::Error(E::from_error_kind(i, ErrorKind::Many0)));
                    }
                }
            }
        }

        Ok((i, acc))
    }
}

/// A combinator that parses items using the provided parser but only collects
/// items that pass a filter predicate, each of them once. Requires at least one item to pass the filter.
#[inline(always)]
pub fn many1<I, O, E, F, P, const N: usize>(
    mut parser: F,
    predicate: P,
) -> impl FnMut(I) -> IResult<I, ArrayVec<O, N>, E>
where
    I: Clone + Input,
    O: PartialEq,
    F: Parser<I, Output = O, Error = E>,
    P: Fn(&O) -> bool,
    E: ParseError<I>,
{
    move |mut i: I| {
        let mut acc = ArrayVec::new();
        let original_input = i.clone();

        loop {
            let len = i.input_len();
            if len == 0 {
                break;
            }

            match parser.parse(i.clone()) {
                Err(Err::Error(_)) => break,
                Err(e) => return Err(e),
                Ok((i1, o)) => {
                    // infinite loop check: the parser must always consume
                    if i1.input_len() == len {
                        return Err(Err::Error(E::from_error_kind(i, ErrorKind::Many1)));
                    }

                    i = i1;
                    // Only collect items that pass the filter, and each of them once
                    if predicate(&o) && push_once(&mut acc, o).is_err() {
                        return Err(Err::Error(E::from_error_kind(i, ErrorKind::Many1)));
                    }
                }
            }
        }

        // Require at least one item to pass the filter
        if acc.is_empty() {
            Err(Err::Error(E::from_error_kind(
                original_input,
                ErrorKind::Many1,
            )))
        } else {
            Ok((i, acc))
        }
    }
}
