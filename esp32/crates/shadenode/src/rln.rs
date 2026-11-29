//! RLN proof verification and the field arithmetic around it.
//!
//! The snarkjs parsing and the tree conventions are taken from `crates/shadenet-rln`
//! (`src/verify.rs` and `src/tree.rs`), so a proof this module accepts is exactly a proof the
//! reference node accepts. The Poseidon
//! permutation is a fixed-width reimplementation: the reference crate links round constants for
//! every width, which costs a device hundreds of kilobytes of flash it does not have.

use std::fmt;
use std::time::{Duration, Instant};

use ark_bn254::{Bn254, Fq, Fq12, Fq2, Fq6, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::bn::BnConfig;
use ark_ec::pairing::{MillerLoopOutput, Pairing};
use ark_ec::short_weierstrass::SWCurveConfig;
use ark_ec::{AdditiveGroup, AffineRepr, CurveGroup};
use ark_ff::{BigInt, BigInteger, Field, MontFp, One, PrimeField, Zero};
use ark_groth16::Proof;
use num_bigint::BigUint;
use serde_json::Value;
use sha3::{Digest, Keccak256};

use crate::poseidon_t3::{ARK, FULL_ROUNDS, MDS, PARTIAL_ROUNDS};

/// circom-rln tree depth (`RLN(20,16)`).
pub const TREE_DEPTH: usize = 20;

/// The verification key compiled into the node: the PSE RLN ceremony output at
/// `circuits/rln/verification_key.json` in this repository.
pub const BUILTIN_VKEY: &[u8] = include_bytes!("../../../../circuits/rln/verification_key.json");

/// `poseidon2([a, b])` over BN254 with circomlib's parameters.
pub fn poseidon2(a: Fr, b: Fr) -> Fr {
    let mut state = [Fr::from(0u64), a, b];
    let half = FULL_ROUNDS / 2;
    for round in 0..FULL_ROUNDS + PARTIAL_ROUNDS {
        for (i, s) in state.iter_mut().enumerate() {
            *s += ARK[round * 3 + i];
        }
        let full = round < half || round >= half + PARTIAL_ROUNDS;
        let boxes = if full { 3 } else { 1 };
        for s in state.iter_mut().take(boxes) {
            let square = s.square();
            *s *= square.square();
        }
        let mut next = [Fr::from(0u64); 3];
        for (row, out) in MDS.iter().zip(next.iter_mut()) {
            *out = row[0] * state[0] + row[1] * state[1] + row[2] * state[2];
        }
        state = next;
    }
    state[0]
}

/// `poseidon1([a])` over BN254 with circomlib's parameters.
pub fn poseidon1(a: Fr) -> Fr {
    use crate::poseidon_t2 as t2;
    let mut state = [Fr::from(0u64), a];
    let half = t2::FULL_ROUNDS / 2;
    for round in 0..t2::FULL_ROUNDS + t2::PARTIAL_ROUNDS {
        for (i, s) in state.iter_mut().enumerate() {
            *s += t2::ARK[round * 2 + i];
        }
        let full = round < half || round >= half + t2::PARTIAL_ROUNDS;
        let boxes = if full { 2 } else { 1 };
        for s in state.iter_mut().take(boxes) {
            let square = s.square();
            *s *= square.square();
        }
        state = [
            t2::MDS[0][0] * state[0] + t2::MDS[0][1] * state[1],
            t2::MDS[1][0] * state[0] + t2::MDS[1][1] * state[1],
        ];
    }
    state[0]
}

/// The membership leaf for an identity secret at a tier:
/// `Poseidon2(Poseidon1(identitySecret), userMessageLimit)`.
pub fn rate_commitment(identity_secret: Fr, limit: u64) -> Fr {
    poseidon2(poseidon1(identity_secret), Fr::from(limit))
}

/// Recover the identity secret from two shares of one proof slot. Each share is a point on
/// the line `y = secret + a1 * x`, so two distinct points give its intercept.
pub fn recover_secret(first: (&str, &str), second: (&str, &str)) -> Result<Fr, String> {
    let (x1, y1) = (parse_fr(first.0)?, parse_fr(first.1)?);
    let (x2, y2) = (parse_fr(second.0)?, parse_fr(second.1)?);
    let dx = (x2 - x1)
        .inverse()
        .ok_or("the two shares have the same x")?;
    let slope = (y2 - y1) * dx;
    Ok(y1 - slope * x1)
}

/// `externalNullifier = poseidon2(epoch, rlnIdentifier)`.
pub fn external_nullifier(epoch: u64, rln_identifier: u64) -> Fr {
    poseidon2(Fr::from(epoch), Fr::from(rln_identifier))
}

/// A field element as its canonical decimal string.
pub fn fr_to_dec(f: &Fr) -> String {
    BigUint::from_bytes_be(&f.into_bigint().to_bytes_be()).to_str_radix(10)
}

/// Parse a canonical BN254 scalar from decimal or `0x` hex. Values at or above the modulus are
/// rejected, not reduced, so one element never has two spellings.
pub fn parse_fr(s: &str) -> Result<Fr, String> {
    let s = s.trim();
    let big = match s.strip_prefix("0x") {
        Some(hex) if !hex.is_empty() => BigUint::parse_bytes(hex.as_bytes(), 16),
        Some(_) => None,
        None if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            BigUint::parse_bytes(s.as_bytes(), 10)
        }
        None => None,
    }
    .ok_or_else(|| format!("{:?} is not a decimal or 0x-hex field element", truncate(s)))?;
    let modulus = BigUint::from_bytes_be(&Fr::MODULUS.to_bytes_be());
    if big >= modulus {
        return Err(format!(
            "{:?} is not below the BN254 scalar field modulus",
            truncate(s)
        ));
    }
    Ok(Fr::from(big))
}

fn truncate(s: &str) -> String {
    s.chars().take(24).collect()
}

/// The Semaphore group hash that seeds the tree's zero value:
/// `keccak256(be32(id)) >> 8`.
fn tree_zero(rln_identifier: u64) -> Fr {
    let mut buf = [0u8; 32];
    buf[24..].copy_from_slice(&rln_identifier.to_be_bytes());
    let digest = Keccak256::digest(buf);
    Fr::from(BigUint::from_bytes_be(&digest) >> 8u32)
}

/// Root of the depth-20 Poseidon tree over `leaves` in order, with the group's zero value in
/// every empty position. Works level by level in place, so memory is one copy of the leaves.
pub fn tree_root(rln_identifier: u64, leaves: &[Fr]) -> Fr {
    let mut zero = tree_zero(rln_identifier);
    let mut level: Vec<Fr> = leaves.to_vec();
    for _ in 0..TREE_DEPTH {
        let parents = level.len().div_ceil(2);
        for i in 0..parents {
            let left = level[2 * i];
            let right = level.get(2 * i + 1).copied().unwrap_or(zero);
            level[i] = poseidon2(left, right);
        }
        level.truncate(parents);
        zero = poseidon2(zero, zero);
    }
    level.first().copied().unwrap_or(zero)
}

/// Root for a members list given as decimal (or `0x`) strings.
pub fn members_root(rln_identifier: u64, members: &[String]) -> Result<String, String> {
    let leaves: Vec<Fr> = members
        .iter()
        .map(|m| parse_fr(m))
        .collect::<Result<_, _>>()?;
    Ok(fr_to_dec(&tree_root(rln_identifier, &leaves)))
}

// ---------------------------------------------------------------------------------------------
// Groth16 over snarkjs JSON (parsing from crates/shadenet-rln/src/verify.rs)

/// Constants of the built-in key: the line tables of `-gamma` and `-delta`, the `IC` points and
/// their combs, and `alpha`, `beta` and `e(alpha, beta)`. Generated from `circuits/rln/verification_key.json` by the test
/// `the_fixed_tables_match_the_key`, which fails when the two disagree.
///
/// Its arrays are `const`, not `static`: they are only read while the compiler evaluates the
/// statics below, so they never reach the binary themselves.
#[rustfmt::skip]
#[allow(clippy::large_const_arrays)]
mod fixed_key;

/// A base-field element as the four little-endian 64-bit limbs of its canonical value, which is
/// how `fixed_key.rs` spells them. Not the Montgomery form arkworks keeps in memory: `fq` does
/// that conversion in the compiler, so the file assumes nothing about arkworks' internals or
/// about the target's word size or byte order.
type Limbs = [u64; 4];

/// One Miller-loop line `(c0, c1, c2)`, the same three coefficients arkworks' `G2Prepared`
/// stores per step.
type Line = (Fq2, Fq2, Fq2);

/// Lines per G2 point: one doubling per step of the loop, one addition per non-zero digit, and
/// the two Frobenius additions at the end. 87 for BN254.
const LINES: usize = {
    let ate = <ark_bn254::Config as BnConfig>::ATE_LOOP_COUNT;
    let mut lines = 2;
    let mut i = 0;
    while i + 1 < ate.len() {
        lines += if ate[i] == 0 { 1 } else { 2 };
        i += 1;
    }
    lines
};

/// `1/2` in the base field, which the doubling step needs.
const TWO_INV: Fq =
    MontFp!("10944121435919637611123202872628637544348155578648911831344518947322613104292");

const fn fq(limbs: &Limbs) -> Fq {
    // `Fq::new` takes the canonical integer and multiplies it into Montgomery form. It is a
    // const fn, so this runs in the compiler, with arkworks' own code, for the target built.
    Fq::new(BigInt::new(*limbs))
}

const fn fq2(c0: &Limbs, c1: &Limbs) -> Fq2 {
    Fq2::new(fq(c0), fq(c1))
}

const fn g2_affine(raw: &[Limbs; 4]) -> G2Affine {
    G2Affine::new_unchecked(fq2(&raw[0], &raw[1]), fq2(&raw[2], &raw[3]))
}

/// A G2 point with the lines its Miller loop folds in, computed ahead of time. This is the table
/// arkworks' `G2Prepared` would build on the heap; as a `static` with no pointers or interior
/// mutability it is placed in `.rodata`, which ESP-IDF maps from flash, and the Miller loop
/// reads each line where it lies.
struct FixedG2 {
    q: G2Affine,
    lines: [Line; LINES],
}

impl FixedG2 {
    const fn new(q: &[Limbs; 4], raw: &[[Limbs; 6]; LINES]) -> Self {
        let mut lines = [(Fq2::ZERO, Fq2::ZERO, Fq2::ZERO); LINES];
        let mut i = 0;
        while i < LINES {
            let l = &raw[i];
            lines[i] = (fq2(&l[0], &l[1]), fq2(&l[2], &l[3]), fq2(&l[4], &l[5]));
            i += 1;
        }
        Self {
            q: g2_affine(q),
            lines,
        }
    }
}

/// `-vk_gamma_2` and `-vk_delta_2` of the built-in key, 16.8 KB each in flash.
static GAMMA_NEG: FixedG2 = FixedG2::new(&fixed_key::GAMMA_NEG, &fixed_key::GAMMA_NEG_LINES);
static DELTA_NEG: FixedG2 = FixedG2::new(&fixed_key::DELTA_NEG, &fixed_key::DELTA_NEG_LINES);

/// `vk_alpha_1`, `vk_beta_2` and `e(alpha, beta)` of the built-in key, so that preparing it at
/// boot computes no pairing.
const ALPHA: G1Affine = g1_affine(&fixed_key::ALPHA);
const BETA: G2Affine = g2_affine(&fixed_key::BETA);
const ALPHA_BETA: Fq12 = {
    let r = &fixed_key::ALPHA_BETA;
    Fq12::new(
        Fq6::new(fq2(&r[0], &r[1]), fq2(&r[2], &r[3]), fq2(&r[4], &r[5])),
        Fq6::new(fq2(&r[6], &r[7]), fq2(&r[8], &r[9]), fq2(&r[10], &r[11])),
    )
};

const fn g1_affine(raw: &[Limbs; 2]) -> G1Affine {
    G1Affine::new_unchecked(fq(&raw[0]), fq(&raw[1]))
}

/// Public inputs of the built-in key.
const INPUTS: usize = fixed_key::IC.len() - 1;

/// The built-in key's `IC` points with a fixed-base comb for each one that multiplies a public
/// input: `teeth[i][m - 1]` is the sum of `IC[i + 1] * 2^(64 j)` over the bits `j` set in `m`
/// (1 to 15). `comb_combination` then needs 64 doublings instead of 254. 5.8 KB in flash.
struct IcComb {
    ic: [G1Affine; INPUTS + 1],
    teeth: [[G1Affine; 15]; INPUTS],
}

impl IcComb {
    const fn new(ic: &[[Limbs; 2]; INPUTS + 1], teeth: &[[[Limbs; 2]; 15]; INPUTS]) -> Self {
        let mut out = Self {
            ic: [G1Affine::identity(); INPUTS + 1],
            teeth: [[G1Affine::identity(); 15]; INPUTS],
        };
        let mut i = 0;
        while i < INPUTS + 1 {
            out.ic[i] = g1_affine(&ic[i]);
            i += 1;
        }
        let mut i = 0;
        while i < INPUTS {
            let mut m = 0;
            while m < 15 {
                out.teeth[i][m] = g1_affine(&teeth[i][m]);
                m += 1;
            }
            i += 1;
        }
        out
    }
}

static IC_COMB: IcComb = IcComb::new(&fixed_key::IC, &fixed_key::IC_COMB);

/// A G2 point the key brings to every pairing check.
#[derive(Clone, Copy)]
enum KeyG2 {
    /// A point the build has a line table for (the built-in key's `-gamma` or `-delta`).
    Fixed(&'static FixedG2),
    /// Any other point: its lines are computed during each Miller loop.
    Computed(G2Affine),
}

impl KeyG2 {
    /// Use a table only for exactly its point. SOUNDNESS-CRITICAL: a table whose lines are not
    /// those of `fixed.q` makes the pairing check meaningless (a forged proof can pass for any
    /// public inputs). Only the generated `fixed_key.rs` ties the two together, and only the
    /// test `the_fixed_tables_match_the_key` checks it:
    /// `cargo test -p shadenode --lib the_fixed_tables` in `esp32/`.
    fn new(q: G2Affine) -> Self {
        [&GAMMA_NEG, &DELTA_NEG]
            .into_iter()
            .find(|fixed| fixed.q == q)
            .map_or(KeyG2::Computed(q), KeyG2::Fixed)
    }
}

/// A parsed snarkjs verification key, plus the one pairing that never changes.
///
/// The reference node keeps the key "prepared": two precomputed G2 line tables, about 34 KB
/// that stay allocated for the life of the process. A device with 190 KB of heap cannot spare
/// that. For the built-in key the same tables are compiled into flash (`FixedG2`); any other
/// key has its lines computed during each verification (about 60 ms per point on an ESP32).
/// Only `e(alpha, beta)` is kept in RAM.
pub struct VerifyingKey {
    alpha_beta: Fq12,
    gamma_neg: KeyG2,
    delta_neg: KeyG2,
    ic: Vec<G1Affine>,
    /// Set when `ic` is the built-in key's.
    ic_comb: Option<&'static IcComb>,
}

impl VerifyingKey {
    /// Parse a snarkjs `verification_key.json`, checking every point is on the curve and in the
    /// prime-order subgroup. A key other than the built-in one costs one pairing here.
    pub fn parse(json: &Value) -> Result<Self, String> {
        let ic = json["IC"]
            .as_array()
            .ok_or("verification key IC is not an array")?
            .iter()
            .enumerate()
            .map(|(index, value)| g1(value, &format!("verification key IC[{index}]")))
            .collect::<Result<Vec<_>, _>>()?;
        if ic.is_empty() {
            return Err("verification key IC is empty".into());
        }
        let alpha = g1(&json["vk_alpha_1"], "verification key vk_alpha_1")?;
        let beta = g2(&json["vk_beta_2"], "verification key vk_beta_2")?;
        let gamma = g2(&json["vk_gamma_2"], "verification key vk_gamma_2")?;
        let delta = g2(&json["vk_delta_2"], "verification key vk_delta_2")?;
        let alpha_beta = if alpha == ALPHA && beta == BETA {
            ALPHA_BETA
        } else {
            let f = miller_loop(&mut [MillerPair::new(alpha, beta)], &[]);
            Bn254::final_exponentiation(MillerLoopOutput(f))
                .ok_or("verification key: e(alpha, beta) is the identity")?
                .0
        };
        Ok(Self {
            alpha_beta,
            gamma_neg: KeyG2::new(-gamma),
            delta_neg: KeyG2::new(-delta),
            // All of IC, IC[0] included: the comb adds its own copy of IC[0]. The comb tables
            // are as soundness-critical as the line tables (see `KeyG2::new`).
            ic_comb: (ic[..] == IC_COMB.ic[..]).then_some(&IC_COMB),
            ic,
        })
    }

    /// The key compiled into the node.
    pub fn builtin() -> Result<Self, String> {
        let json: Value = serde_json::from_slice(BUILTIN_VKEY).map_err(|e| e.to_string())?;
        Self::parse(&json)
    }
}

/// How long each phase of one proof check took. The device cannot be profiled, so the node logs
/// this once per verification.
#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyTimings {
    /// The proof's coordinates from JSON strings to field elements.
    pub parse: Duration,
    /// On-curve checks of `A`, `B`, `C` and the subgroup check of `B` (BN254's G1 has cofactor
    /// 1, so arkworks' G1 subgroup check is free).
    pub checks: Duration,
    /// The five public signals to scalars.
    pub inputs: Duration,
    /// `vk_x = IC[0] + sum(input[i] * IC[i + 1])`, made affine.
    pub vk_x: Duration,
    pub miller: Duration,
    pub final_exp: Duration,
    /// The whole job, end to end.
    pub total: Duration,
}

impl fmt::Display for VerifyTimings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "parse_ms={} checks_ms={} inputs_ms={} vk_x_ms={} miller_ms={} final_exp_ms={} job_ms={}",
            Ms(self.parse),
            Ms(self.checks),
            Ms(self.inputs),
            Ms(self.vk_x),
            Ms(self.miller),
            Ms(self.final_exp),
            Ms(self.total),
        )
    }
}

/// Milliseconds with one decimal, without float formatting.
struct Ms(Duration);

impl fmt::Display for Ms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let us = self.0.as_micros();
        write!(f, "{}.{}", us / 1000, us % 1000 / 100)
    }
}

/// Parse a snarkjs proof object (`pi_a`, `pi_b`, `pi_c` in affine coordinates with the trailing
/// `1` / `["1","0"]` marker), checking every point.
pub fn parse_proof(json: &Value) -> Result<Proof<Bn254>, String> {
    parse_proof_timed(json, &mut VerifyTimings::default())
}

/// `parse_proof`, adding the time spent reading coordinates to `timings.parse` and the time
/// spent checking points to `timings.checks`. Points are read and checked in the same order as
/// before, so the first error is the same one.
pub fn parse_proof_timed(
    json: &Value,
    timings: &mut VerifyTimings,
) -> Result<Proof<Bn254>, String> {
    let mut clock = Instant::now();
    let mut lap = |into: &mut Duration| {
        let now = Instant::now();
        *into += now - clock;
        clock = now;
    };
    let a = affine_g1_coordinates(&json["pi_a"], "proof pi_a")?;
    lap(&mut timings.parse);
    let a = check_g1(a, "proof pi_a")?;
    lap(&mut timings.checks);
    let b = affine_g2_coordinates(&json["pi_b"], "proof pi_b")?;
    lap(&mut timings.parse);
    let b = check_g2(b, "proof pi_b")?;
    lap(&mut timings.checks);
    let c = affine_g1_coordinates(&json["pi_c"], "proof pi_c")?;
    lap(&mut timings.parse);
    let c = check_g1(c, "proof pi_c")?;
    lap(&mut timings.checks);
    Ok(Proof { a, b, c })
}

/// One pairing input in the Miller loop whose lines are computed as it goes: the G1 point, the
/// G2 point and its negation, and the running G2 point in homogeneous projective coordinates.
struct MillerPair {
    p: G1Affine,
    q: G2Affine,
    neg_q: G2Affine,
    x: Fq2,
    y: Fq2,
    z: Fq2,
}

impl MillerPair {
    /// Filler for the unused slots of a fixed-size array of pairs.
    const UNUSED: Self = Self {
        p: G1Affine::identity(),
        q: G2Affine::identity(),
        neg_q: G2Affine::identity(),
        x: Fq2::ZERO,
        y: Fq2::ZERO,
        z: Fq2::ZERO,
    };

    fn new(p: G1Affine, q: G2Affine) -> Self {
        Self {
            p,
            q,
            neg_q: -q,
            x: q.x,
            y: q.y,
            z: Fq2::one(),
        }
    }

    /// Double the running point and fold the tangent line, evaluated at `p`, into `f`.
    fn double(&mut self, f: &mut Fq12) {
        let mut a = self.x * self.y;
        a.mul_assign_by_fp(&TWO_INV);
        let b = self.y.square();
        let c = self.z.square();
        let e = <ark_bn254::g2::Config as SWCurveConfig>::COEFF_B * (c.double() + c);
        let f3 = e.double() + e;
        let mut g = b + f3;
        g.mul_assign_by_fp(&TWO_INV);
        let h = (self.y + self.z).square() - (b + c);
        let i = e - b;
        let j = self.x.square();
        let e_square = e.square();
        self.x = a * (b - f3);
        self.y = g.square() - (e_square.double() + e_square);
        self.z = b * h;
        fold_line(f, &self.p, -h, j.double() + j, &i);
    }

    /// Add `q` to the running point and fold the chord line, evaluated at `p`, into `f`.
    fn add(&mut self, q: &G2Affine, f: &mut Fq12) {
        let theta = self.y - (q.y * self.z);
        let lambda = self.x - (q.x * self.z);
        let c = theta.square();
        let d = lambda.square();
        let e = lambda * d;
        let f2 = self.z * c;
        let g = self.x * d;
        let h = e + f2 - g.double();
        self.x = lambda * h;
        self.y = theta * (g - h) - (e * self.y);
        self.z *= e;
        let j = theta * q.x - (lambda * q.y);
        fold_line(f, &self.p, lambda, -theta, &j);
    }
}

/// Multiply `f` by the line `(c0, c1, c2)` evaluated at `p`. BN254 has a D-type twist: the
/// line's coefficients land in slots 0, 3 and 4 of Fq12.
fn fold_line(f: &mut Fq12, p: &G1Affine, mut c0: Fq2, mut c1: Fq2, c2: &Fq2) {
    c0.mul_assign_by_fp(&p.y);
    c1.mul_assign_by_fp(&p.x);
    f.mul_by_034(&c0, &c1, c2);
}

/// Fold line `index` of every fixed pair into `f`.
fn fold_fixed(f: &mut Fq12, fixed: &[(G1Affine, &FixedG2)], index: usize) {
    for (p, table) in fixed {
        let (c0, c1, c2) = &table.lines[index];
        fold_line(f, p, *c0, *c1, c2);
    }
}

/// `q` multiplied by the field characteristic (the Frobenius endomorphism on the twist).
fn mul_by_char(q: G2Affine) -> G2Affine {
    let mut s = q;
    s.x.frobenius_map_in_place(1);
    s.x *= <ark_bn254::Config as BnConfig>::TWIST_MUL_BY_Q_X;
    s.y.frobenius_map_in_place(1);
    s.y *= <ark_bn254::Config as BnConfig>::TWIST_MUL_BY_Q_Y;
    s
}

/// The optimal-ate Miller loop over several pairs at once: `computed` pairs have each line
/// computed as it is needed, `fixed` pairs read theirs from a table.
///
/// arkworks first builds a table of 87 line coefficients per G2 point (17 KB each, in a vector
/// that grows to 24 KB) and then walks the tables. The arithmetic here is the same, taken from
/// `ark-ec`'s BN model: a device whose largest free heap block is a few tens of kilobytes cannot
/// allocate those tables, but the two that belong to the verification key can live in flash.
/// Every table is consumed in the order arkworks' `G2Prepared` builds it, one line per step.
fn miller_loop(computed: &mut [MillerPair], fixed: &[(G1Affine, &FixedG2)]) -> Fq12 {
    const ATE: &[i8] = <ark_bn254::Config as BnConfig>::ATE_LOOP_COUNT;
    // The steps below are for a positive curve parameter, which BN254 has.
    const _: () = assert!(!<ark_bn254::Config as BnConfig>::X_IS_NEGATIVE);
    let mut f = Fq12::one();
    let mut line = 0;
    for i in (1..ATE.len()).rev() {
        if i != ATE.len() - 1 {
            f.square_in_place();
        }
        for pair in computed.iter_mut() {
            pair.double(&mut f);
        }
        fold_fixed(&mut f, fixed, line);
        line += 1;
        let digit = ATE[i - 1];
        if digit != 0 {
            for pair in computed.iter_mut() {
                let q = if digit == 1 { pair.q } else { pair.neg_q };
                pair.add(&q, &mut f);
            }
            fold_fixed(&mut f, fixed, line);
            line += 1;
        }
    }
    for pair in computed.iter_mut() {
        let q1 = mul_by_char(pair.q);
        pair.add(&q1, &mut f);
    }
    fold_fixed(&mut f, fixed, line);
    for pair in computed.iter_mut() {
        let mut q2 = mul_by_char(mul_by_char(pair.q));
        q2.y = -q2.y;
        pair.add(&q2, &mut f);
    }
    fold_fixed(&mut f, fixed, line + 1);
    debug_assert_eq!(line + 2, LINES);
    f
}

/// `ic[0] + sum(inputs[i] * ic[i + 1])` by Straus' method: the inputs share one chain of
/// doublings, so it costs 254 doublings in all instead of 254 per input, plus the same additions
/// as before. Inputs go eight at a time to keep their scalars on the stack.
fn public_input_combination(ic: &[G1Affine], inputs: &[Fr]) -> G1Projective {
    let mut sum = ic[0].into_group();
    for (inputs, points) in inputs.chunks(8).zip(ic[1..].chunks(8)) {
        let mut scalars = [BigInt::<4>::zero(); 8];
        for (scalar, input) in scalars.iter_mut().zip(inputs) {
            *scalar = input.into_bigint();
        }
        let mut acc = G1Projective::zero();
        for bit in (0..Fr::MODULUS_BIT_SIZE as usize).rev() {
            acc.double_in_place();
            for (scalar, point) in scalars.iter().zip(points) {
                if scalar.get_bit(bit) {
                    acc += point;
                }
            }
        }
        sum += acc;
    }
    sum
}

/// `public_input_combination` for the built-in key, with its comb tables: the bits of each
/// 256-bit scalar are read as four 64-bit rows, so one doubling serves four bits and each step
/// adds one table point per input.
fn comb_combination(comb: &IcComb, inputs: &[Fr]) -> G1Projective {
    let mut scalars = [BigInt::<4>::zero(); INPUTS];
    for (scalar, input) in scalars.iter_mut().zip(inputs) {
        *scalar = input.into_bigint();
    }
    let mut acc = G1Projective::zero();
    for bit in (0..64).rev() {
        acc.double_in_place();
        for (scalar, teeth) in scalars.iter().zip(&comb.teeth) {
            let m = (0..4).fold(0, |m, row| {
                m | (((scalar.0[row] >> bit) & 1) as usize) << row
            });
            if m != 0 {
                acc += &teeth[m - 1];
            }
        }
    }
    acc + comb.ic[0]
}

/// `vk_x` for `inputs`, through the comb when the key is the built-in one.
fn combination(key: &VerifyingKey, inputs: &[Fr]) -> G1Affine {
    match key.ic_comb {
        Some(comb) => comb_combination(comb, inputs),
        None => public_input_combination(&key.ic, inputs),
    }
    .into_affine()
}

/// The Miller loop of the Groth16 check, with `B`'s lines computed and the key's read from
/// flash when it has tables. The two cases are separate functions, kept out of line, so that
/// the built-in key's case reserves stack for its one computed pair only, and so that the pairs
/// are gone before the final exponentiation runs.
fn miller_product(key: &VerifyingKey, proof: &Proof<Bn254>, combination: G1Affine) -> Fq12 {
    match (key.gamma_neg, key.delta_neg) {
        (KeyG2::Fixed(gamma), KeyG2::Fixed(delta)) => {
            miller_with_tables(proof, combination, gamma, delta)
        }
        _ => miller_any_key(key, proof, combination),
    }
}

#[inline(never)]
fn miller_with_tables(
    proof: &Proof<Bn254>,
    combination: G1Affine,
    gamma: &FixedG2,
    delta: &FixedG2,
) -> Fq12 {
    // A pair with the point at infinity contributes the identity.
    let mut ab = [MillerPair::new(proof.a, proof.b)];
    let computed: &mut [MillerPair] = if proof.a.is_zero() || proof.b.is_zero() {
        &mut []
    } else {
        &mut ab
    };
    let both = [(combination, gamma), (proof.c, delta)];
    let fixed: &[(G1Affine, &FixedG2)] = match (combination.is_zero(), proof.c.is_zero()) {
        (false, false) => &both,
        (true, false) => &both[1..],
        (false, true) => &both[..1],
        (true, true) => &[],
    };
    miller_loop(computed, fixed)
}

#[inline(never)]
fn miller_any_key(key: &VerifyingKey, proof: &Proof<Bn254>, combination: G1Affine) -> Fq12 {
    let mut computed = [MillerPair::UNUSED, MillerPair::UNUSED, MillerPair::UNUSED];
    let mut fixed = [(G1Affine::identity(), &GAMMA_NEG); 3];
    let (mut n_computed, mut n_fixed) = (0, 0);
    for (p, q) in [
        (proof.a, KeyG2::Computed(proof.b)),
        (combination, key.gamma_neg),
        (proof.c, key.delta_neg),
    ] {
        // A pair with the point at infinity contributes the identity.
        match q {
            _ if p.is_zero() => {}
            KeyG2::Fixed(table) => {
                fixed[n_fixed] = (p, table);
                n_fixed += 1;
            }
            KeyG2::Computed(q) if q.is_zero() => {}
            KeyG2::Computed(q) => {
                computed[n_computed] = MillerPair::new(p, q);
                n_computed += 1;
            }
        }
    }
    miller_loop(&mut computed[..n_computed], &fixed[..n_fixed])
}

/// The Groth16 check `e(A, B) * e(L, -gamma) * e(C, -delta) == e(alpha, beta)`, where `L` is
/// the public-input combination of the key's `IC` points. `public_inputs` are the circuit's
/// public signals in witness order: `y, root, nullifier, x, externalNullifier`.
pub fn verify(
    key: &VerifyingKey,
    proof: &Proof<Bn254>,
    public_inputs: &[Fr],
) -> Result<bool, String> {
    verify_timed(key, proof, public_inputs, &mut VerifyTimings::default())
}

/// `verify`, recording `vk_x`, `miller` and `final_exp` in `timings`.
pub fn verify_timed(
    key: &VerifyingKey,
    proof: &Proof<Bn254>,
    public_inputs: &[Fr],
    timings: &mut VerifyTimings,
) -> Result<bool, String> {
    if public_inputs.len() + 1 != key.ic.len() {
        return Err("pairing check failed: wrong number of public inputs".into());
    }
    let started = Instant::now();
    let combination = combination(key, public_inputs);
    let combined = Instant::now();
    let product = miller_product(key, proof, combination);
    let looped = Instant::now();
    let result = Bn254::final_exponentiation(MillerLoopOutput(product));
    let done = Instant::now();
    timings.vk_x = combined - started;
    timings.miller = looped - combined;
    timings.final_exp = done - looped;
    let result = result.ok_or("pairing check failed: unexpected identity")?;
    Ok(result.0 == key.alpha_beta)
}

/// A decimal string below the base-field modulus. `what` and `part` name it in errors; they are
/// joined only when there is an error, because this runs for every coordinate of every proof.
fn dec_to_fq(value: &Value, what: &str, part: &str) -> Result<Fq, String> {
    let text = value
        .as_str()
        .ok_or_else(|| format!("{what}{part} is not a decimal string"))?;
    let integer = BigUint::parse_bytes(text.as_bytes(), 10)
        .ok_or_else(|| format!("{what}{part} is not a decimal string"))?;
    // `from_bigint` refuses values at or above the modulus, and `try_from` values above 2^256.
    BigInt::<4>::try_from(integer)
        .ok()
        .and_then(Fq::from_bigint)
        .ok_or_else(|| format!("{what}{part} is outside the BN254 base field"))
}

fn g1_coordinates(value: &Value, what: &str) -> Result<G1Affine, String> {
    let values = value
        .as_array()
        .filter(|values| values.len() >= 2)
        .ok_or_else(|| format!("{what} is not a G1 point"))?;
    Ok(G1Affine::new_unchecked(
        dec_to_fq(&values[0], what, ".x")?,
        dec_to_fq(&values[1], what, ".y")?,
    ))
}

fn check_g1(point: G1Affine, what: &str) -> Result<G1Affine, String> {
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!("{what} is not a G1 point"));
    }
    Ok(point)
}

fn g1(value: &Value, what: &str) -> Result<G1Affine, String> {
    check_g1(g1_coordinates(value, what)?, what)
}

fn g2_coordinates(value: &Value, what: &str) -> Result<G2Affine, String> {
    let not_g2 = |what: &str| format!("{what} is not a G2 point");
    let values = value
        .as_array()
        .filter(|values| values.len() >= 2)
        .ok_or_else(|| not_g2(what))?;
    let x = values[0]
        .as_array()
        .filter(|values| values.len() >= 2)
        .ok_or_else(|| not_g2(&format!("{what}.x")))?;
    let y = values[1]
        .as_array()
        .filter(|values| values.len() >= 2)
        .ok_or_else(|| not_g2(&format!("{what}.y")))?;
    Ok(G2Affine::new_unchecked(
        Fq2::new(
            dec_to_fq(&x[0], what, ".x.c0")?,
            dec_to_fq(&x[1], what, ".x.c1")?,
        ),
        Fq2::new(
            dec_to_fq(&y[0], what, ".y.c0")?,
            dec_to_fq(&y[1], what, ".y.c1")?,
        ),
    ))
}

fn check_g2(point: G2Affine, what: &str) -> Result<G2Affine, String> {
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err(format!("{what} is not a G2 point"));
    }
    Ok(point)
}

fn g2(value: &Value, what: &str) -> Result<G2Affine, String> {
    check_g2(g2_coordinates(value, what)?, what)
}

fn affine_g1_coordinates(value: &Value, what: &str) -> Result<G1Affine, String> {
    if value.get(2).and_then(|z| z.as_str()) != Some("1") {
        return Err(format!("{what} is not an affine point"));
    }
    g1_coordinates(value, what)
}

fn affine_g2_coordinates(value: &Value, what: &str) -> Result<G2Affine, String> {
    let z = value.get(2).and_then(|z| z.as_array());
    let affine =
        z.is_some_and(|z| z.len() == 2 && z[0].as_str() == Some("1") && z[1].as_str() == Some("0"));
    if !affine {
        return Err(format!("{what} is not an affine point"));
    }
    g2_coordinates(value, what)
}

#[cfg(test)]
mod tests {
    use super::*;
    use light_poseidon::{Poseidon, PoseidonHasher};

    #[test]
    fn poseidon2_matches_the_reference() {
        let mut reference = Poseidon::<Fr>::new_circom(2).unwrap();
        for (a, b) in [(0u64, 0u64), (1, 2), (29_929_860, 1), (u64::MAX, 7)] {
            let (a, b) = (Fr::from(a), Fr::from(b));
            assert_eq!(poseidon2(a, b), reference.hash(&[a, b]).unwrap());
        }
        let big = parse_fr(
            "21888242871839275222246405745257275088548364400416034343698204186575808495616",
        )
        .unwrap();
        assert_eq!(poseidon2(big, big), reference.hash(&[big, big]).unwrap());
    }

    #[test]
    fn table_free_miller_loop_matches_arkworks() {
        use ark_bn254::{G1Projective, G2Projective};
        use ark_ec::PrimeGroup;
        let pairs: Vec<(G1Affine, G2Affine)> = [(3u64, 5u64), (7, 11), (123_456_789, 987_654_321)]
            .into_iter()
            .map(|(a, b)| {
                (
                    (G1Projective::generator() * Fr::from(a)).into_affine(),
                    (G2Projective::generator() * Fr::from(b)).into_affine(),
                )
            })
            .collect();
        let expected =
            Bn254::multi_miller_loop(pairs.iter().map(|(p, _)| *p), pairs.iter().map(|(_, q)| *q));
        let mut ours: Vec<MillerPair> =
            pairs.iter().map(|(p, q)| MillerPair::new(*p, *q)).collect();
        assert_eq!(miller_loop(&mut ours, &[]), expected.0);
        // And one pair at a time agrees with the pairing itself.
        let (p, q) = pairs[0];
        let single = miller_loop(&mut [MillerPair::new(p, q)], &[]);
        assert_eq!(
            Bn254::final_exponentiation(MillerLoopOutput(single)).unwrap(),
            Bn254::pairing(p, q)
        );
    }

    #[test]
    fn poseidon1_and_leaf_match_the_reference() {
        let mut reference = Poseidon::<Fr>::new_circom(1).unwrap();
        for a in [0u64, 1, 111, u64::MAX] {
            assert_eq!(
                poseidon1(Fr::from(a)),
                reference.hash(&[Fr::from(a)]).unwrap()
            );
        }
        // The fixture envelope's tree has one leaf: identity secret 111 at tier 8.
        let env: Value =
            serde_json::from_str(include_str!("../../../firmware/fixtures/envelope.json")).unwrap();
        let root = env["proof"]["snarkProof"]["publicSignals"]["root"]
            .as_str()
            .unwrap();
        let leaf = rate_commitment(Fr::from(111u64), 8);
        assert_eq!(fr_to_dec(&tree_root(1, &[leaf])), root);
    }

    #[test]
    fn two_shares_give_the_secret_back() {
        let secret = Fr::from(123_456_789u64);
        let a1 = Fr::from(987u64);
        let share = |x: u64| {
            let x = Fr::from(x);
            (fr_to_dec(&x), fr_to_dec(&(secret + a1 * x)))
        };
        let (p, q) = (share(5), share(77));
        assert_eq!(recover_secret((&p.0, &p.1), (&q.0, &q.1)).unwrap(), secret);
        assert!(recover_secret((&p.0, &p.1), (&p.0, &p.1)).is_err());
    }

    #[test]
    fn the_builtin_key_parses() {
        VerifyingKey::builtin().unwrap();
    }

    #[test]
    fn field_parsing_rejects_non_canonical_values() {
        assert_eq!(fr_to_dec(&parse_fr("0x10").unwrap()), "16");
        assert!(parse_fr(
            "21888242871839275222246405745257275088548364400416034343698204186575808495617"
        )
        .is_err());
        assert!(parse_fr("").is_err());
        assert!(parse_fr("12a").is_err());
    }

    #[test]
    fn empty_and_single_leaf_roots_follow_the_zero_chain() {
        let mut zero = tree_zero(1);
        let leaf = Fr::from(42u64);
        let mut node = leaf;
        for _ in 0..TREE_DEPTH {
            node = poseidon2(node, zero);
            zero = poseidon2(zero, zero);
        }
        assert_eq!(tree_root(1, &[]), zero);
        assert_eq!(tree_root(1, &[leaf]), node);
        assert_ne!(tree_root(1, &[leaf]), tree_root(2, &[leaf]));
    }

    // -----------------------------------------------------------------------------------------
    // The fixed line tables and the Groth16 check against arkworks

    use ark_bn254::G2Projective;
    use ark_ec::bn::G2Prepared;
    use ark_ec::{PrimeGroup, VariableBaseMSM};
    use serde_json::json;
    use std::fmt::Write as _;

    fn builtin_json() -> Value {
        serde_json::from_slice(BUILTIN_VKEY).unwrap()
    }

    /// The fixture proof and its public inputs in witness order.
    fn fixture() -> (Proof<Bn254>, Vec<Fr>) {
        let json: Value =
            serde_json::from_str(include_str!("../../../firmware/fixtures/proof.json")).unwrap();
        let proof = parse_proof(&json["proof"]).unwrap();
        let inputs = ["y", "root", "nullifier", "x", "externalNullifier"]
            .iter()
            .map(|name| parse_fr(json["publicSignals"][name].as_str().unwrap()).unwrap())
            .collect();
        (proof, inputs)
    }

    /// The stock arkworks verifier (prepared key, `Groth16::verify_proof`) on the same key.
    fn ark_verify(json: &Value, proof: &Proof<Bn254>, inputs: &[Fr]) -> Result<bool, ()> {
        let key = ark_groth16::VerifyingKey::<Bn254> {
            alpha_g1: g1(&json["vk_alpha_1"], "alpha").unwrap(),
            beta_g2: g2(&json["vk_beta_2"], "beta").unwrap(),
            gamma_g2: g2(&json["vk_gamma_2"], "gamma").unwrap(),
            delta_g2: g2(&json["vk_delta_2"], "delta").unwrap(),
            gamma_abc_g1: json["IC"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| g1(v, "IC").unwrap())
                .collect(),
        };
        let prepared = ark_groth16::prepare_verifying_key(&key);
        ark_groth16::Groth16::<Bn254>::verify_proof(&prepared, proof, inputs).map_err(|_| ())
    }

    fn point_of(q: KeyG2) -> G2Affine {
        match q {
            KeyG2::Fixed(table) => table.q,
            KeyG2::Computed(q) => q,
        }
    }

    /// The same key with every line computed on the fly, as before the tables existed.
    fn without_tables(key: &VerifyingKey) -> VerifyingKey {
        VerifyingKey {
            alpha_beta: key.alpha_beta,
            gamma_neg: KeyG2::Computed(point_of(key.gamma_neg)),
            delta_neg: KeyG2::Computed(point_of(key.delta_neg)),
            ic: key.ic.clone(),
            ic_comb: None,
        }
    }

    /// Our Miller loop for both kinds of key, arkworks' `multi_miller_loop`, and the three
    /// verifiers: they must all agree, and the verdict must be `expected`.
    fn assert_agrees_with_arkworks(
        json: &Value,
        key: &VerifyingKey,
        proof: &Proof<Bn254>,
        inputs: &[Fr],
        expected: bool,
        case: &str,
    ) {
        let slow = without_tables(key);
        let vk_x = public_input_combination(&key.ic, inputs).into_affine();
        // The path `verify` takes (the comb for the built-in IC) gives the same point.
        assert_eq!(combination(key, inputs), vk_x, "{case}");
        let reference = Bn254::multi_miller_loop(
            [proof.a, vk_x, proof.c],
            [proof.b, point_of(key.gamma_neg), point_of(key.delta_neg)],
        )
        .0;
        assert_eq!(miller_product(key, proof, vk_x), reference, "{case}");
        assert_eq!(miller_product(&slow, proof, vk_x), reference, "{case}");
        assert_eq!(ark_verify(json, proof, inputs), Ok(expected), "{case}");
        assert_eq!(verify(key, proof, inputs), Ok(expected), "{case}");
        assert_eq!(verify(&slow, proof, inputs), Ok(expected), "{case}");
    }

    fn limbs(f: &Fq) -> String {
        let l = f.into_bigint().0;
        format!(
            "[{:#018x}, {:#018x}, {:#018x}, {:#018x}]",
            l[0], l[1], l[2], l[3]
        )
    }

    fn fq2_limbs(f: &Fq2) -> String {
        format!("{}, {}", limbs(&f.c0), limbs(&f.c1))
    }

    fn g2_limbs(q: &G2Affine) -> String {
        format!("{}, {}", fq2_limbs(&q.x), fq2_limbs(&q.y))
    }

    /// `src/rln/fixed_key.rs` as it must be for `json`, computed with arkworks: the lines come
    /// from `G2Prepared`, the pairing from `Bn254::pairing`.
    fn render_fixed_key(json: &Value) -> String {
        let alpha = g1(&json["vk_alpha_1"], "alpha").unwrap();
        let beta = g2(&json["vk_beta_2"], "beta").unwrap();
        let gamma = g2(&json["vk_gamma_2"], "gamma").unwrap();
        let delta = g2(&json["vk_delta_2"], "delta").unwrap();
        let alpha_beta = Bn254::pairing(alpha, beta).0;
        let mut out = String::new();
        out.push_str(
            "//! Constants of the built-in verification key (`circuits/rln/verification_key.json`)\n\
             //! for `rln.rs`: its Miller-loop line tables, IC comb and e(alpha, beta).\n\
             //!\n\
             //! SOUNDNESS-CRITICAL. The node uses these tables in place of the key's points; if\n\
             //! they do not belong to those points, a forged proof can be accepted for any public\n\
             //! inputs. Generated by the test `rln::tests::the_fixed_tables_match_the_key`; do not\n\
             //! edit. Verify it, in `esp32/`, with\n\
             //! `cargo test -p shadenode --lib the_fixed_tables`\n\
             //! (CI runs it in `.github/workflows/rust-verify.yml`). After changing the key,\n\
             //! rewrite it with `SHADENODE_WRITE_FIXED_KEY=1 cargo test -p shadenode --lib the_fixed_tables`.\n\
             //!\n\
             //! A field element is its canonical value (not Montgomery form) as four little-endian\n\
             //! 64-bit limbs. An Fq2 element is `c0, c1`. A line is `(c0, c1, c2)` as arkworks'\n\
             //! `G2Prepared` stores it (ark-ec 0.5, BN254, D-type twist).\n\
             \n\
             use super::{Limbs, LINES};\n\
             \n\
             /// `vk_alpha_1`: x, y.\n",
        );
        writeln!(
            out,
            "pub(super) const ALPHA: [Limbs; 2] = [{}, {}];",
            limbs(&alpha.x),
            limbs(&alpha.y)
        )
        .unwrap();
        let ic: Vec<G1Affine> = json["IC"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| g1(v, "IC").unwrap())
            .collect();
        writeln!(out, "/// `IC`: x, y of each.").unwrap();
        writeln!(out, "pub(super) const IC: [[Limbs; 2]; {}] = [", ic.len()).unwrap();
        for p in &ic {
            writeln!(out, "    [{}, {}],", limbs(&p.x), limbs(&p.y)).unwrap();
        }
        out.push_str("];\n");
        writeln!(
            out,
            "/// Per public input i, entry m - 1 is the sum of `IC[i + 1] * 2^(64 j)` over the bits j set in m.\n\
             pub(super) const IC_COMB: [[[Limbs; 2]; 15]; {}] = [",
            ic.len() - 1
        )
        .unwrap();
        for point in &ic[1..] {
            out.push_str("    [\n");
            for m in 1..16u32 {
                let mut sum = G1Projective::zero();
                for row in 0..4 {
                    if m & (1 << row) != 0 {
                        sum += *point * Fr::from(2u64).pow([64 * row as u64]);
                    }
                }
                let sum = sum.into_affine();
                writeln!(out, "        [{}, {}],", limbs(&sum.x), limbs(&sum.y)).unwrap();
            }
            out.push_str("    ],\n");
        }
        out.push_str("];\n");
        out.push_str("/// `vk_beta_2`: x.c0, x.c1, y.c0, y.c1.\n");
        writeln!(
            out,
            "pub(super) const BETA: [Limbs; 4] = [{}];",
            g2_limbs(&beta)
        )
        .unwrap();
        out.push_str(
            "/// `e(alpha, beta)`, Fq12 = Fq6[w] and Fq6 = Fq2[v]: c0.c0, c0.c1, c0.c2, c1.c0, c1.c1, c1.c2.\n\
             pub(super) const ALPHA_BETA: [Limbs; 12] = [\n",
        );
        for half in [alpha_beta.c0, alpha_beta.c1] {
            for f in [half.c0, half.c1, half.c2] {
                writeln!(out, "    {},", fq2_limbs(&f)).unwrap();
            }
        }
        out.push_str("];\n");
        for (name, point) in [("GAMMA_NEG", -gamma), ("DELTA_NEG", -delta)] {
            let lower = name.to_lowercase().replace("_neg", "_2");
            writeln!(out, "/// `-vk_{lower}`: x.c0, x.c1, y.c0, y.c1.").unwrap();
            writeln!(
                out,
                "pub(super) const {name}: [Limbs; 4] = [{}];",
                g2_limbs(&point)
            )
            .unwrap();
            let lines = G2Prepared::<ark_bn254::Config>::from(point).ell_coeffs;
            assert_eq!(lines.len(), LINES);
            writeln!(
                out,
                "/// The Miller-loop lines of `-vk_{lower}`, in loop order."
            )
            .unwrap();
            writeln!(
                out,
                "pub(super) const {name}_LINES: [[Limbs; 6]; LINES] = ["
            )
            .unwrap();
            for (c0, c1, c2) in &lines {
                writeln!(
                    out,
                    "    [{}, {}, {}],",
                    fq2_limbs(c0),
                    fq2_limbs(c1),
                    fq2_limbs(c2)
                )
                .unwrap();
            }
            out.push_str("];\n");
        }
        out
    }

    #[test]
    fn the_fixed_tables_match_the_key() {
        let json = builtin_json();
        let expected = render_fixed_key(&json);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/rln/fixed_key.rs");
        if std::env::var_os("SHADENODE_WRITE_FIXED_KEY").is_some() {
            std::fs::write(path, &expected).unwrap();
        }
        // Not assert_eq: the file is 80 KB.
        assert!(
            include_str!("rln/fixed_key.rs") == expected,
            "src/rln/fixed_key.rs does not match circuits/rln/verification_key.json; rewrite it \
             with SHADENODE_WRITE_FIXED_KEY=1 cargo test -p shadenode --lib the_fixed_tables \
             (the run that writes it still fails; the next one passes)"
        );
        // And the values the compiler built from the file are arkworks' own.
        let alpha = g1(&json["vk_alpha_1"], "alpha").unwrap();
        let beta = g2(&json["vk_beta_2"], "beta").unwrap();
        assert_eq!(ALPHA, alpha);
        assert_eq!(BETA, beta);
        assert_eq!(ALPHA_BETA, Bn254::pairing(alpha, beta).0);
        for (table, name) in [(&GAMMA_NEG, "vk_gamma_2"), (&DELTA_NEG, "vk_delta_2")] {
            let point = -g2(&json[name], name).unwrap();
            assert_eq!(table.q, point);
            let lines = G2Prepared::<ark_bn254::Config>::from(point).ell_coeffs;
            assert_eq!(table.lines.as_slice(), lines.as_slice());
        }
        let ic: Vec<G1Affine> = json["IC"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| g1(v, "IC").unwrap())
            .collect();
        assert_eq!(IC_COMB.ic.as_slice(), ic.as_slice());
        for (point, teeth) in ic[1..].iter().zip(&IC_COMB.teeth) {
            for (m, tooth) in teeth.iter().enumerate() {
                let m = m + 1;
                let mut scalar = BigInt::<4>::zero();
                for row in 0..4 {
                    scalar.0[row] = ((m >> row) & 1) as u64;
                }
                assert_eq!(*tooth, point.mul_bigint(scalar).into_affine());
            }
        }
    }

    /// Every element the compiler built into the statics decodes to the integer written in
    /// `fixed_key.rs`. Run on a 32-bit target (see "Testing on a 32-bit target" in
    /// `firmware/README.md`) this shows the compile-time Montgomery conversion is right there
    /// too.
    #[test]
    fn the_fixed_constants_round_trip() {
        let canonical = |f: &Fq| f.into_bigint().0;
        let fq2_pair = |f: &Fq2| [canonical(&f.c0), canonical(&f.c1)];
        assert_eq!([canonical(&ALPHA.x), canonical(&ALPHA.y)], fixed_key::ALPHA);
        let g2_raw = |q: &G2Affine| [fq2_pair(&q.x), fq2_pair(&q.y)].concat();
        assert_eq!(g2_raw(&BETA), fixed_key::BETA);
        let ab: Vec<Limbs> = [ALPHA_BETA.c0, ALPHA_BETA.c1]
            .iter()
            .flat_map(|h| [h.c0, h.c1, h.c2])
            .flat_map(|f| fq2_pair(&f))
            .collect();
        assert_eq!(ab, fixed_key::ALPHA_BETA);
        for (point, raw) in IC_COMB.ic.iter().zip(&fixed_key::IC) {
            assert_eq!([canonical(&point.x), canonical(&point.y)], *raw);
        }
        for (teeth, raw) in IC_COMB.teeth.iter().zip(&fixed_key::IC_COMB) {
            for (point, raw) in teeth.iter().zip(raw) {
                assert_eq!([canonical(&point.x), canonical(&point.y)], *raw);
                assert!(point.is_on_curve() && !point.is_zero());
            }
        }
        for (table, q, raw) in [
            (
                &GAMMA_NEG,
                fixed_key::GAMMA_NEG,
                &fixed_key::GAMMA_NEG_LINES,
            ),
            (
                &DELTA_NEG,
                fixed_key::DELTA_NEG,
                &fixed_key::DELTA_NEG_LINES,
            ),
        ] {
            assert_eq!(g2_raw(&table.q), q);
            assert!(table.q.is_on_curve() && table.q.is_in_correct_subgroup_assuming_on_curve());
            for ((c0, c1, c2), raw) in table.lines.iter().zip(raw.iter()) {
                assert_eq!([fq2_pair(c0), fq2_pair(c1), fq2_pair(c2)].concat(), raw);
            }
        }
    }

    #[test]
    fn the_builtin_key_uses_the_tables() {
        let key = VerifyingKey::builtin().unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Fixed(t) if std::ptr::eq(t, &GAMMA_NEG)));
        assert!(matches!(key.delta_neg, KeyG2::Fixed(t) if std::ptr::eq(t, &DELTA_NEG)));
        assert_eq!(key.alpha_beta, ALPHA_BETA);
        assert!(key.ic_comb.is_some_and(|comb| std::ptr::eq(comb, &IC_COMB)));
        assert_eq!(LINES, 87);
        assert_eq!(TWO_INV.double(), Fq::one());
    }

    #[test]
    fn real_and_corrupted_proofs_agree_with_arkworks() {
        let json = builtin_json();
        let key = VerifyingKey::parse(&json).unwrap();
        let (proof, inputs) = fixture();
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, true, "the real proof");
        let g1_gen = G1Affine::generator();
        let g2_gen = G2Affine::generator();
        let double1 = |p: G1Affine| (p + p).into_affine();
        let double2 = |q: G2Affine| (q + q).into_affine();
        type Edit<'a> = dyn Fn(&mut Proof<Bn254>, &mut Vec<Fr>) + 'a;
        let edits: [(&str, &Edit<'_>); 13] = [
            ("A doubled", &|p, _| p.a = double1(p.a)),
            ("B doubled", &|p, _| p.b = double2(p.b)),
            ("C negated", &|p, _| p.c = -p.c),
            ("A and C swapped", &|p, _| {
                std::mem::swap(&mut p.a, &mut p.c)
            }),
            ("A is the generator", &|p, _| p.a = g1_gen),
            ("B is the generator", &|p, _| p.b = g2_gen),
            ("B is -gamma", &|p, _| p.b = GAMMA_NEG.q),
            ("y plus one", &|_, i| i[0] += Fr::one()),
            ("all inputs zero", &|_, i| {
                i.iter_mut().for_each(|x| *x = Fr::zero())
            }),
            ("inputs reversed", &|_, i| i.reverse()),
            // Not reachable through `parse_proof`, but `verify` is public.
            ("A at infinity", &|p, _| p.a = G1Affine::identity()),
            ("B at infinity", &|p, _| p.b = G2Affine::identity()),
            ("C at infinity", &|p, _| p.c = G1Affine::identity()),
        ];
        for (case, edit) in edits {
            let (mut p, mut i) = (proof.clone(), inputs.clone());
            edit(&mut p, &mut i);
            assert_agrees_with_arkworks(&json, &key, &p, &i, false, case);
        }
        // A pair whose G1 point is at infinity is skipped, as arkworks skips it.
        let none = G1Affine::identity();
        let reference = Bn254::multi_miller_loop(
            [proof.a, none, proof.c],
            [proof.b, GAMMA_NEG.q, DELTA_NEG.q],
        )
        .0;
        assert_eq!(miller_product(&key, &proof, none), reference);
        assert_eq!(
            miller_product(&without_tables(&key), &proof, none),
            reference
        );
        // The wrong number of inputs is an error on both sides, too few or too many.
        let mut six = inputs.clone();
        six.push(Fr::zero());
        for (case, wrong) in [("four inputs", &inputs[..4]), ("six inputs", &six[..])] {
            assert!(ark_verify(&json, &proof, wrong).is_err(), "{case}");
            assert!(verify(&key, &proof, wrong).is_err(), "{case}");
            assert!(
                verify(&without_tables(&key), &proof, wrong).is_err(),
                "{case}"
            );
        }
    }

    fn dec(f: Fq) -> String {
        BigUint::from_bytes_be(&f.into_bigint().to_bytes_be()).to_str_radix(10)
    }

    fn put_g1(json: &mut Value, p: G1Affine) {
        *json = json!([dec(p.x), dec(p.y), "1"]);
    }

    fn put_g2(json: &mut Value, q: G2Affine) {
        *json = json!([
            [dec(q.x.c0), dec(q.x.c1)],
            [dec(q.y.c0), dec(q.y.c1)],
            ["1", "0"]
        ]);
    }

    fn times1(p: G1Affine, s: u64) -> G1Affine {
        (p * Fr::from(s)).into_affine()
    }

    fn over1(p: G1Affine, s: u64) -> G1Affine {
        (p * Fr::from(s).inverse().unwrap()).into_affine()
    }

    /// Keys other than the built-in one still verify, with the lines of every point that is not
    /// in a table computed on the fly. Each key is the built-in one rescaled so that a rescaled
    /// fixture proof is valid for it, so the accept path is tested too.
    #[test]
    fn other_keys_take_the_computed_path() {
        let base = builtin_json();
        let (proof, inputs) = fixture();
        let vk_g2 = |name: &str| g2(&base[name], name).unwrap();
        let ic = |json: &Value, k: usize| g1(&json["IC"][k], "IC").unwrap();
        let mut corrupted = inputs.clone();
        corrupted[3] += Fr::one();

        // delta' = 2 delta, C' = C / 2.
        let mut json = base.clone();
        put_g2(
            &mut json["vk_delta_2"],
            (vk_g2("vk_delta_2") * Fr::from(2u64)).into_affine(),
        );
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Fixed(_)));
        assert!(matches!(key.delta_neg, KeyG2::Computed(_)));
        assert!(key.ic_comb.is_some());
        let mut p = proof.clone();
        p.c = over1(p.c, 2);
        assert_agrees_with_arkworks(&json, &key, &p, &inputs, true, "delta rescaled");
        assert_agrees_with_arkworks(&json, &key, &p, &corrupted, false, "delta rescaled");
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, false, "delta, old C");

        // gamma' = 3 gamma, IC' = IC / 3.
        let mut json = base.clone();
        put_g2(
            &mut json["vk_gamma_2"],
            (vk_g2("vk_gamma_2") * Fr::from(3u64)).into_affine(),
        );
        for k in 0..6 {
            let point = over1(ic(&base, k), 3);
            put_g1(&mut json["IC"][k], point);
        }
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Computed(_)));
        assert!(matches!(key.delta_neg, KeyG2::Fixed(_)));
        assert!(key.ic_comb.is_none());
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, true, "gamma rescaled");
        assert_agrees_with_arkworks(&json, &key, &proof, &corrupted, false, "gamma rescaled");

        // alpha' = 5 alpha, IC' = 5 IC with A' = 5 A, C' = 5 C: both tables, but e(alpha, beta)
        // is computed at parse time.
        let mut json = base.clone();
        let alpha = times1(g1(&base["vk_alpha_1"], "alpha").unwrap(), 5);
        put_g1(&mut json["vk_alpha_1"], alpha);
        for k in 0..6 {
            let point = times1(ic(&base, k), 5);
            put_g1(&mut json["IC"][k], point);
        }
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Fixed(_)));
        assert!(matches!(key.delta_neg, KeyG2::Fixed(_)));
        assert_ne!(key.alpha_beta, ALPHA_BETA);
        assert!(key.ic_comb.is_none());
        assert_eq!(key.alpha_beta, Bn254::pairing(alpha, vk_g2("vk_beta_2")).0);
        let mut p = proof.clone();
        p.a = times1(p.a, 5);
        p.c = times1(p.c, 5);
        assert_agrees_with_arkworks(&json, &key, &p, &inputs, true, "alpha rescaled");
        assert_agrees_with_arkworks(&json, &key, &p, &corrupted, false, "alpha rescaled");

        // gamma' = -gamma with IC' = -IC, and delta' = -delta with C' = -C: the negated points
        // share x with the tables' points but are not them, so their lines are computed.
        let mut json = base.clone();
        put_g2(&mut json["vk_gamma_2"], -vk_g2("vk_gamma_2"));
        for k in 0..6 {
            let point = -ic(&base, k);
            put_g1(&mut json["IC"][k], point);
        }
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Computed(_)));
        assert!(matches!(key.delta_neg, KeyG2::Fixed(_)));
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, true, "gamma negated");
        assert_agrees_with_arkworks(&json, &key, &proof, &corrupted, false, "gamma negated");
        let mut json = base.clone();
        put_g2(&mut json["vk_delta_2"], -vk_g2("vk_delta_2"));
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Fixed(_)));
        assert!(matches!(key.delta_neg, KeyG2::Computed(_)));
        assert!(key.ic_comb.is_some());
        let mut p = proof.clone();
        p.c = -p.c;
        assert_agrees_with_arkworks(&json, &key, &p, &inputs, true, "delta negated");
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, false, "delta negated");

        // Only IC[0] differs: IC[0]' = IC[0] - IC[1], valid for y' = y + 1. The comb (which
        // carries the built-in IC[0]) must not be used.
        let mut json = base.clone();
        let shifted = (ic(&base, 0).into_group() - ic(&base, 1)).into_affine();
        put_g1(&mut json["IC"][0], shifted);
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(key.ic_comb.is_none());
        let mut shifted_inputs = inputs.clone();
        shifted_inputs[0] += Fr::one();
        assert_agrees_with_arkworks(&json, &key, &proof, &shifted_inputs, true, "IC[0] moved");
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, false, "IC[0] moved");

        // gamma and delta swapped: each finds the other's table.
        let mut json = base.clone();
        put_g2(&mut json["vk_gamma_2"], vk_g2("vk_delta_2"));
        put_g2(&mut json["vk_delta_2"], vk_g2("vk_gamma_2"));
        let key = VerifyingKey::parse(&json).unwrap();
        assert!(matches!(key.gamma_neg, KeyG2::Fixed(t) if std::ptr::eq(t, &DELTA_NEG)));
        assert!(matches!(key.delta_neg, KeyG2::Fixed(t) if std::ptr::eq(t, &GAMMA_NEG)));
        assert_agrees_with_arkworks(&json, &key, &proof, &inputs, false, "gamma, delta swapped");
    }

    #[test]
    fn the_public_input_combination_matches_scalar_multiplication() {
        let check = |ic: &[G1Affine], inputs: &[Fr]| {
            let one_by_one = ic[0].into_group()
                + ic[1..]
                    .iter()
                    .zip(inputs)
                    .map(|(p, s)| p.mul_bigint(s.into_bigint()))
                    .sum::<G1Projective>();
            let msm = ic[0].into_group() + G1Projective::msm(&ic[1..], inputs).unwrap();
            let ours = public_input_combination(ic, inputs);
            assert_eq!(ours, one_by_one);
            assert_eq!(ours, msm);
            assert_eq!(ours.into_affine(), one_by_one.into_affine());
            if ic == IC_COMB.ic {
                let comb = comb_combination(&IC_COMB, inputs);
                assert_eq!(comb, one_by_one);
                assert_eq!(comb.into_affine(), one_by_one.into_affine());
            }
        };
        let key = VerifyingKey::builtin().unwrap();
        let (_, inputs) = fixture();
        let (zero, one, top) = (Fr::zero(), Fr::one(), -Fr::one());
        check(&key.ic, &inputs);
        check(&key.ic, &[zero; 5]);
        check(&key.ic, &[one; 5]);
        check(&key.ic, &[top; 5]);
        check(&key.ic, &[zero, one, top, Fr::from(2u64), inputs[2]]);
        // Scalars with one row of the comb full, or only the top bit of a row set.
        let rows = |limbs: [u64; 4]| Fr::from_bigint(BigInt::new(limbs)).unwrap();
        let full = u64::MAX;
        let top_bit = 1u64 << 63;
        check(
            &key.ic,
            &[
                rows([full, 0, 0, 0]),
                rows([0, full, 0, 0]),
                rows([0, 0, full, 0]),
                rows([top_bit, top_bit, top_bit, 1]),
                rows([1, 1, 1, 1]),
            ],
        );
        for k in 0..8u64 {
            let scalars: Vec<Fr> = (0..5u64)
                .map(|i| poseidon2(Fr::from(k), Fr::from(i)))
                .collect();
            check(&key.ic, &scalars);
        }
        // Equal points, so additions meet doublings, and more inputs than one chunk of eight.
        let same = vec![key.ic[1]; 12];
        let scalars: Vec<Fr> = (0..11u64).map(|k| poseidon2(Fr::from(k), one)).collect();
        check(&same, &scalars);
        let many: Vec<G1Affine> = (1..=17u64)
            .map(|k| (G1Projective::generator() * Fr::from(k * 7919)).into_affine())
            .collect();
        let scalars: Vec<Fr> = (0..16u64).map(|k| poseidon2(Fr::from(k), zero)).collect();
        check(&many, &scalars);
    }

    #[test]
    fn coordinates_parse_as_before() {
        let modulus = BigUint::from_bytes_be(&Fq::MODULUS.to_bytes_be());
        let text = |n: &BigUint| json!(n.to_str_radix(10));
        let one = BigUint::from(1u8);
        assert_eq!(
            dec_to_fq(&text(&(&modulus - &one)), "p", ".x"),
            Ok(-Fq::one())
        );
        assert_eq!(dec_to_fq(&json!("0"), "p", ".x"), Ok(Fq::zero()));
        let outside = Err("p.x is outside the BN254 base field".to_string());
        assert_eq!(dec_to_fq(&text(&modulus), "p", ".x"), outside);
        assert_eq!(
            dec_to_fq(&text(&((&one << 256u32) - &one)), "p", ".x"),
            outside
        );
        assert_eq!(dec_to_fq(&text(&(&one << 256u32)), "p", ".x"), outside);
        let not_decimal = Err("p.y.c1 is not a decimal string".to_string());
        assert_eq!(dec_to_fq(&json!("12a"), "p", ".y.c1"), not_decimal);
        assert_eq!(dec_to_fq(&json!(5), "p", ".y.c1"), not_decimal);

        // An on-curve B outside the prime-order subgroup is refused by the subgroup check.
        let fixture: Value =
            serde_json::from_str(include_str!("../../../firmware/fixtures/proof.json")).unwrap();
        let outsider = (1u64..)
            .find_map(|k| {
                let x = Fq2::new(Fq::from(k), Fq::zero());
                G2Affine::get_point_from_x_unchecked(x, true)
                    .filter(|q| !q.is_in_correct_subgroup_assuming_on_curve())
            })
            .unwrap();
        assert!(outsider.is_on_curve());
        let mut json = fixture["proof"].clone();
        put_g2(&mut json["pi_b"], outsider);
        assert_eq!(
            parse_proof(&json).err().as_deref(),
            Some("proof pi_b is not a G2 point")
        );
        // An off-curve C is refused too, like A.
        let mut json = fixture["proof"].clone();
        json["pi_c"][1] = json!("1");
        assert_eq!(
            parse_proof(&json).err().as_deref(),
            Some("proof pi_c is not a G1 point")
        );
        // Points are read and checked in order: an off-curve A is reported before a broken C.
        let mut json = fixture["proof"].clone();
        json["pi_a"][1] = json!("1");
        json["pi_c"][0] = json!("x");
        assert_eq!(
            parse_proof(&json).err().as_deref(),
            Some("proof pi_a is not a G1 point")
        );
        json["pi_a"][2] = json!("2");
        assert_eq!(
            parse_proof(&json).err().as_deref(),
            Some("proof pi_a is not an affine point")
        );
        let mut json = fixture["proof"].clone();
        json["pi_c"][0] = json!("x");
        assert_eq!(
            parse_proof(&json).err().as_deref(),
            Some("proof pi_c.x is not a decimal string")
        );
        // The timed parse gives the same proof and splits its time in two.
        let mut timings = VerifyTimings::default();
        let proof = parse_proof_timed(&fixture["proof"], &mut timings).unwrap();
        assert_eq!(proof, fixture_proof());
        assert!(timings.checks > Duration::ZERO);
    }

    fn fixture_proof() -> Proof<Bn254> {
        fixture().0
    }

    #[test]
    fn g2_generator_lines_match_arkworks_too() {
        // The table format is not specific to the key: any point's `G2Prepared` lines, put in
        // a `FixedG2`, give the same Miller loop as computing them.
        let q = (G2Projective::generator() * Fr::from(77u64)).into_affine();
        let p = (G1Projective::generator() * Fr::from(5u64)).into_affine();
        let lines = G2Prepared::<ark_bn254::Config>::from(q).ell_coeffs;
        let mut table = FixedG2 {
            q,
            lines: [(Fq2::ZERO, Fq2::ZERO, Fq2::ZERO); LINES],
        };
        table.lines.copy_from_slice(&lines);
        let expected = Bn254::multi_miller_loop([p], [q]).0;
        assert_eq!(miller_loop(&mut [], &[(p, &table)]), expected);
        assert_eq!(miller_loop(&mut [MillerPair::new(p, q)], &[]), expected);
    }
}
