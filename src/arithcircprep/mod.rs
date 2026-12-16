use crate::arithcircop::{ArithCircOp, ArithCircState, InputTuple, vector_reveal::VectorReveal};
use crate::net::Net;
use crate::utils::{rng_utils::get_random_rng, vector_utils::reduce_columns_parallel};
use ark_ff::Field;

/// Trait for general arithmetic circuit preprocessing schemes.
pub trait ArithCircPrep<F: Field> {
    /// Preprocesses a given number of auth coins, unauth triples, and auth triples for some key,
    /// and `n_input_tuples` input tuples for each party.
    /// Returns the preprocessing outputs.
    fn run(
        &mut self,
        net: &mut Net,
        n_unauth_coins: usize,
        n_auth_coins: usize,
        n_unauth_triples: usize,
        n_auth_triples: usize,
        n_inversions: usize,
        n_input_tuples: usize,
    ) -> ArithCircState<F>;
}

/// Number of auth coins that [generate_input_tuples] takes to make `n_input_tuples` per party.
pub fn auth_coins_for_input_tuples(n_parties: usize, n_input_tuples: usize) -> usize {
    if n_input_tuples == 0 {
        0
    } else {
        n_parties * (n_input_tuples + 1)
    }
}

/// Generate `n` input tuples for every party, each from `n + 1` of the state's auth coins.
///
/// The coins are opened privately to their owner. The owner then checks what it received
/// against a random linear combination of the coins that is opened publicly (and MAC-checked),
/// masked by the extra coin. A wrong share sent to the owner makes its check fail, except with
/// probability at most n/|F|.
pub fn generate_input_tuples<F: Field>(net: &mut Net, state: &mut ArithCircState<F>, n: usize) {
    if n == 0 {
        return;
    }
    for owner in 0..net.n_parties() {
        let coins = state.take_auth_coins(n + 1);
        let (masks_auth, extra) = coins.split_at(n);

        // Open the coins to the owner.
        let values = coins.iter().map(|c| c.value).collect::<Vec<F>>();
        let masks: Option<Vec<F>> = net
            .all_send_vector_to_party(owner, &values)
            .map(|v| reduce_columns_parallel(&v, || F::zero(), |a, b| a + b));

        // Joint random challenge, fixed after the shares have been sent.
        let challenge: F = net
            .atomic_broadcast(&F::rand(&mut get_random_rng()))
            .iter()
            .sum();

        // Publicly open c = s + sum_k challenge^(k+1) * r_k, which the extra coin s hides.
        let mut power = F::one();
        let mut combination = extra[0];
        for share in masks_auth {
            power *= challenge;
            combination = combination + *share * power;
        }
        let opened = VectorReveal::<F>::run(net, state, vec![combination])[0];

        if let Some(masks) = &masks {
            let mut power = F::one();
            let mut expected = masks[n];
            for mask in &masks[..n] {
                power *= challenge;
                expected += *mask * power;
            }
            assert!(opened == expected, "Input tuple check failed");
        }

        state.add_input_tuples(
            owner,
            masks_auth.iter().enumerate().map(|(k, share)| InputTuple {
                share: *share,
                mask: masks.as_ref().map(|m| m[k]),
            }),
        );
    }
}

/// Dummy implementation of preprocessing for testing purposes
pub mod dummy;

/// Real SPDZ preprocessing
pub mod spdz;
