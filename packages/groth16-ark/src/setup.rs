//! Key generation with arkworks over circom R1CS matrices.
//!
//! `dev_setup` is a deterministic single-party setup: the toxic waste is derived from the seed, so anyone holding
//! the seed can forge proofs. Its keys are flagged `insecure_dev`; vk2sol bakes that flag into the verifier
//! (`INSECURE_DEV_SETUP = true`) and the deploy script refuses such verifiers on non-local chains. A production key
//! comes from the multi-party ceremony in `ceremony` (see CEREMONY.md).
use crate::arkkey::ProvingArtifact;
use crate::r1cs::R1cs;
use crate::{Curve, Fr};
use crate::qap::MatrixReduction;
use ark_groth16::Groth16;
use ark_relations::lc;
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, LinearCombination, OptimizationGoal, SynthesisError,
    SynthesisMode, Variable,
};
use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};

/// The circom constraint system as an arkworks circuit. Wire i maps to: 0 → One, 1..=n_public → Instance(i), the
/// rest → Witness, in order. That is exactly circom's witness order, so a `.wtns` is the arkworks full assignment.
#[derive(Clone)]
pub struct R1csCircuit<'a> {
    pub r1cs: &'a R1cs,
    pub witness: Option<&'a [Fr]>,
}

impl<'a> ConstraintSynthesizer<Fr> for R1csCircuit<'a> {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        let n_pub = self.r1cs.n_public();
        let value = |i: usize| -> Result<Fr, SynthesisError> {
            self.witness.map(|w| w[i]).ok_or(SynthesisError::AssignmentMissing)
        };
        let mut vars = Vec::with_capacity(self.r1cs.n_wires);
        vars.push(Variable::One);
        for i in 1..=n_pub {
            vars.push(cs.new_input_variable(|| value(i))?);
        }
        for i in n_pub + 1..self.r1cs.n_wires {
            vars.push(cs.new_witness_variable(|| value(i))?);
        }
        let to_lc = |terms: &Vec<(usize, Fr)>| -> LinearCombination<Fr> {
            terms.iter().fold(lc!(), |acc, (w, c)| acc + (*c, vars[*w]))
        };
        for (a, b, c) in &self.r1cs.constraints {
            cs.enforce_constraint(to_lc(a), to_lc(b), to_lc(c))?;
        }
        Ok(())
    }
}

/// Matrices in the same form the Groth16 generator uses internally (setup mode, constraint-optimised, finalised).
pub fn matrices(r1cs: &R1cs) -> Result<ark_relations::r1cs::ConstraintMatrices<Fr>, String> {
    let cs = ConstraintSystem::<Fr>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    cs.set_mode(SynthesisMode::Setup);
    R1csCircuit { r1cs, witness: None }.generate_constraints(cs.clone()).map_err(|e| e.to_string())?;
    cs.finalize();
    cs.to_matrices().ok_or_else(|| "constraint matrices unavailable".to_string())
}

/// Deterministic INSECURE development setup.
pub fn dev_setup(r1cs: &R1cs, seed: [u8; 32], suite_id: u64) -> Result<ProvingArtifact, String> {
    let mut rng = ChaCha20Rng::from_seed(seed);
    let pk = Groth16::<Curve, MatrixReduction>::generate_random_parameters_with_reduction(
        R1csCircuit { r1cs, witness: None },
        &mut rng,
    )
    .map_err(|e| e.to_string())?;
    let matrices = matrices(r1cs)?;
    Ok(ProvingArtifact { pk, matrices, n_vars: r1cs.n_wires, n_public: r1cs.n_public(), suite_id, insecure_dev: true })
}

/// Seed from a label (e.g. the circuit name): sha256("nihilium/dev-setup/v1/" ‖ label).
pub fn seed_from_label(label: &str) -> [u8; 32] {
    Sha256::digest(format!("nihilium/dev-setup/v1/{label}").as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::tests::cubic;

    #[test]
    fn deterministic() {
        let a = dev_setup(&cubic(), seed_from_label("cubic"), 1).unwrap();
        let b = dev_setup(&cubic(), seed_from_label("cubic"), 1).unwrap();
        let c = dev_setup(&cubic(), seed_from_label("other"), 1).unwrap();
        assert_eq!(a.pk, b.pk);
        assert_ne!(a.pk.vk, c.pk.vk);
        assert!(a.insecure_dev);
        assert_eq!(a.matrices.num_instance_variables, 2);
    }
}
