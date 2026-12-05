use ark_ff::Field;

use crate::{
    arithcircop::vector_reveal::VectorReveal as ArithVectorReveal,
    arithpermcircop::{ArithPermCircOp, ArithPermCircState},
    net::Net,
    primitives::auth::AuthShare,
};

/// Reveal the data in `share` to all parties.
/// (Checks that the MACs are correct.)
pub struct VectorReveal<F: Field> {
    _phantom: std::marker::PhantomData<F>,
}

impl<F: Field> VectorReveal<F> {
    /// Create a new ArithCircOp instance
    pub fn new() -> Self {
        VectorReveal {
            _phantom: std::marker::PhantomData,
        }
    }
}

impl<F: Field> ArithPermCircOp<F> for VectorReveal<F> {
    type In = Vec<AuthShare<F>>;
    type Out = Vec<F>;

    fn run(net: &mut Net, state: &mut ArithPermCircState<F>, input: Self::In) -> Self::Out {
        ArithVectorReveal::reconstruct(net, state.inner_mut(), input, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        arithcircop::{ArithCircOp, ArithCircState},
        bench::Mersenne128Fq as Fr,
    };
    use std::{
        io::Write,
        net::TcpListener,
        panic::{AssertUnwindSafe, catch_unwind},
    };
    use tempfile::NamedTempFile;

    #[derive(Clone, Copy, PartialEq)]
    enum Batch {
        Valid,
        BadBlind,
        BadOpened,
        BadOutput,
    }

    #[test]
    fn both_reveal_paths_gate_output_shares() {
        for permutation_reveal in [true, false] {
            for batch in [
                Batch::Valid,
                Batch::BadBlind,
                Batch::BadOpened,
                Batch::BadOutput,
            ] {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let mut hosts = NamedTempFile::new().unwrap();
                writeln!(hosts, "127.0.0.1:0\n{}", listener.local_addr().unwrap()).unwrap();
                drop(listener);
                let filename = hosts.path().to_str().unwrap();
                std::thread::scope(|scope| {
                    for rank in 0..2 {
                        scope.spawn(move || {
                            exercise_reveal(filename, rank, permutation_reveal, batch)
                        });
                    }
                });
            }
        }
    }

    fn exercise_reveal(filename: &str, rank: usize, permutation_reveal: bool, batch: Batch) {
        let mut net = Net::init_from_file(filename, rank);
        // Measure one scalar commit/open exchange on this connection.
        let start = net.stats().bytes_sent;
        net.atomic_broadcast(&Fr::from(0));
        let scalar_bytes = net.stats().bytes_sent - start;

        let one = Fr::from(1);
        let value = Fr::from(rank as u64 + 1);
        let share = AuthShare {
            value,
            mac: value + value,
        };
        let mut inner = ArithCircState::new(one);
        inner.add_auth_coins([share; 2]);
        let mut state = ArithPermCircState::new(inner, (one, one, one + one));
        let mut blind = share;
        let mut opened_mac = Fr::from(3);
        let mut output = vec![share; 64];
        if rank == 0 {
            match batch {
                Batch::BadBlind => blind.mac += one,
                Batch::BadOpened => opened_mac += one,
                Batch::BadOutput => output[0].mac += one,
                Batch::Valid => {}
            }
        }
        state.push_to_check_blind_auth_share(blind);
        state
            .inner_mut()
            .push_to_check_auth_share((Fr::from(3), opened_mac));

        let start = net.stats().bytes_sent;
        let result = catch_unwind(AssertUnwindSafe(|| {
            if permutation_reveal {
                VectorReveal::run(&mut net, &mut state, output)
            } else {
                ArithVectorReveal::run(&mut net, state.inner_mut(), output)
            }
        }));
        if batch == Batch::Valid {
            assert_eq!(result.unwrap(), vec![Fr::from(3); 64]);
            return;
        }

        assert!(result.is_err());
        let sent = net.stats().bytes_sent - start;
        match batch {
            // Only blinded-check traffic, then (if reached) the opened check.
            Batch::BadBlind => assert_eq!(sent, 4 * scalar_bytes),
            Batch::BadOpened => assert_eq!(sent, 6 * scalar_bytes),
            Batch::BadOutput => assert!(sent > 6 * scalar_bytes),
            Batch::Valid => unreachable!(),
        }
        // Even if the caller catches the abort, the other API cannot retry.
        let retry = catch_unwind(AssertUnwindSafe(|| {
            if permutation_reveal {
                ArithVectorReveal::run(&mut net, state.inner_mut(), vec![share])
            } else {
                VectorReveal::run(&mut net, &mut state, vec![share])
            }
        }));
        assert!(retry.is_err());
        assert_eq!(net.stats().bytes_sent - start, sent);
    }
}
