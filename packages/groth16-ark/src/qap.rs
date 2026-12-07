//! R1CS-to-QAP reduction used for proving. It is arkworks' `LibsnarkReduction` (ark-groth16 0.5, MIT/Apache-2.0)
//! with one change: the C evaluations are computed as a_i·b_i instead of from the C matrix. For a satisfying
//! witness the two are identical. For a non-satisfying witness either variant gives a proof that does not verify,
//! because the verifying key encodes the real C. This way the proving key needs no C matrix, which makes it about
//! a third smaller.
//!
//! Setup and the instance map delegate to `LibsnarkReduction`, so the keys are ordinary arkworks keys.
use ark_ff::PrimeField;
use ark_groth16::r1cs_to_qap::{evaluate_constraint, LibsnarkReduction, R1CSToQAP};
use ark_poly::EvaluationDomain;
use ark_relations::r1cs::{ConstraintMatrices, ConstraintSystemRef, SynthesisError};
use ark_std::{cfg_iter, cfg_iter_mut, vec};
#[cfg(feature = "parallel")]
use rayon::prelude::*;

pub struct MatrixReduction;

impl R1CSToQAP for MatrixReduction {
    #[allow(clippy::type_complexity)]
    fn instance_map_with_evaluation<F: PrimeField, D: EvaluationDomain<F>>(
        cs: ConstraintSystemRef<F>,
        t: &F,
    ) -> Result<(Vec<F>, Vec<F>, Vec<F>, F, usize, usize), SynthesisError> {
        LibsnarkReduction::instance_map_with_evaluation::<F, D>(cs, t)
    }

    fn witness_map_from_matrices<F: PrimeField, D: EvaluationDomain<F>>(
        matrices: &ConstraintMatrices<F>,
        num_inputs: usize,
        num_constraints: usize,
        full_assignment: &[F],
    ) -> Result<Vec<F>, SynthesisError> {
        let zero = F::zero();
        let domain = D::new(num_constraints + num_inputs).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        let domain_size = domain.size();

        let mut a = vec![zero; domain_size];
        let mut b = vec![zero; domain_size];
        cfg_iter_mut!(a[..num_constraints])
            .zip(cfg_iter_mut!(b[..num_constraints]))
            .zip(cfg_iter!(&matrices.a))
            .zip(cfg_iter!(&matrices.b))
            .for_each(|(((a, b), at_i), bt_i)| {
                *a = evaluate_constraint(at_i, full_assignment);
                *b = evaluate_constraint(bt_i, full_assignment);
            });
        // c_i = a_i·b_i on the constraint rows; the input rows (a = input, b = 0) and the padding are zero.
        let mut c = vec![zero; domain_size];
        cfg_iter_mut!(c[..num_constraints]).zip(cfg_iter!(a)).zip(cfg_iter!(b)).for_each(|((c, a), b)| {
            *c = *a * b;
        });
        a[num_constraints..num_constraints + num_inputs].clone_from_slice(&full_assignment[..num_inputs]);

        domain.ifft_in_place(&mut a);
        domain.ifft_in_place(&mut b);
        let coset_domain = domain.get_coset(F::GENERATOR).ok_or(SynthesisError::PolynomialDegreeTooLarge)?;
        coset_domain.fft_in_place(&mut a);
        coset_domain.fft_in_place(&mut b);
        let mut ab = domain.mul_polynomials_in_evaluation_domain(&a, &b);
        drop(a);
        drop(b);

        domain.ifft_in_place(&mut c);
        coset_domain.fft_in_place(&mut c);

        let vanishing_inv = domain.evaluate_vanishing_polynomial(F::GENERATOR).inverse().unwrap();
        cfg_iter_mut!(ab).zip(c).for_each(|(ab_i, c_i)| {
            *ab_i -= &c_i;
            *ab_i *= &vanishing_inv;
        });
        coset_domain.ifft_in_place(&mut ab);
        Ok(ab)
    }

    fn h_query_scalars<F: PrimeField, D: EvaluationDomain<F>>(
        max_power: usize,
        t: F,
        zt: F,
        delta_inverse: F,
    ) -> Result<Vec<F>, SynthesisError> {
        LibsnarkReduction::h_query_scalars::<F, D>(max_power, t, zt, delta_inverse)
    }
}
