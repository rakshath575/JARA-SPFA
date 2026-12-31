use anyhow::{Result, ensure};
use binius_circuits::{
    bignum::{BigUint, assert_eq, biguint_lt, select, sub},
    keccak::keccak_f1600,
    secp256k1::{Secp256k1, Secp256k1Affine},
};
use binius_examples::{check_proof_zk, create_proof_zk, setup_owned, setup_zk_verifier};
use binius_frontend::{CircuitBuilder, Wire};
use binius_hash::StdHashSuite;
use std::io::{self, Read, Write};
use std::time::Instant;

const Q: u64 = 8380417;
type B = CircuitBuilder;
static PROFILE: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
fn on(mask: u32) -> bool {
    PROFILE.get().unwrap() & mask != 0
}
static CUT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
fn cut() -> usize {
    *CUT.get().unwrap()
}
fn big(w: &[Wire]) -> BigUint {
    BigUint { limbs: w.to_vec() }
}
fn ec(b: &B, public: &[Wire], secret: &[Wire], tables: &[Wire]) {
    let curve = Secp256k1::new(b);
    let pk = Secp256k1Affine {
        x: big(&public[..4]),
        y: big(&public[4..8]),
        is_point_at_infinity: b.add_constant_64(0),
    };
    curve.assert_on_curve(b, &pk);
    let f = curve.f_scalar();
    let n = f.modulus();
    let r = big(&secret[..4]);
    let s = big(&secret[4..8]);
    let e = big(&public[8..12]);
    let half_plus_one = big(&[
        0xdfe92f46681b20a1,
        0x5d576e7357a4501d,
        0xffffffffffffffff,
        0x7fffffffffffffff,
    ]
    .map(|v| b.add_constant_64(v)));
    b.assert_true("e reduced", biguint_lt(b, &e, n));
    b.assert_true("r range", biguint_lt(b, &r, n));
    b.assert_true("low s", biguint_lt(b, &s, &half_plus_one));
    b.assert_false("r nonzero", r.is_zero(b));
    b.assert_false("s nonzero", s.is_zero(b));
    if cut() == 0 {
        return;
    }
    let valid = b.bnot(s.is_zero(b));
    let scalars = [f.div(b, &e, &s, valid), f.div(b, &r, &s, valid)];
    if cut() == 1 {
        return;
    }
    let mut selected_points = Vec::new();
    let mut point = Secp256k1Affine::point_at_infinity(b);
    for (k, scalar) in scalars.iter().enumerate() {
        b.assert_true("canonical quotient", biguint_lt(b, scalar, n));
        for j in 0..64 {
            let digit = b.band(
                b.shr(scalar.limbs[j / 16], (4 * (j % 16)) as u32),
                b.add_constant_64(15),
            );
            let pos = (64 * k + j) * 144;
            let rows: Vec<_> = tables[pos..pos + 144].chunks_exact(9).collect();
            let w = binius_circuits::multiplexer::multi_wire_multiplex(b, &rows, digit);
            let selected = Secp256k1Affine {
                x: big(&w[..4]),
                y: big(&w[4..8]),
                is_point_at_infinity: w[8],
            };
            if cut() == 2 {
                for a in w {
                    b.assert_eq("inventory only", a, a);
                }
                continue;
            }
            if on(8) || (cut() != 99 && std::env::var_os("BALANCED").is_some()) {
                selected_points.push(selected);
            } else {
                point = curve.add(b, &point, &selected);
            }
        }
    }

    if cut() == 2 {
        return;
    }
    if on(8) || (cut() != 99 && std::env::var_os("BALANCED").is_some()) {
        while selected_points.len() > 1 {
            selected_points = selected_points
                .chunks_exact(2)
                .map(|pair| curve.add(b, &pair[0], &pair[1]))
                .collect();
        }
        point = selected_points.pop().unwrap();
    }
    b.assert_false("finite R", point.is_point_at_infinity);
    let zero = big(&[b.add_constant_64(0); 4]);
    let offset = select(b, biguint_lt(b, &point.x, n), &zero, n);
    assert_eq(b, "x mod n", &sub(b, &point.x, &offset), &r);
}
fn minus(b: &B, x: Wire, y: Wire) -> Wire {
    b.isub_bin_bout(x, y, b.add_constant_64(0)).0
}
fn plus(b: &B, x: Wire, y: Wire) -> Wire {
    b.iadd(x, y).0
}
fn mul(b: &B, x: Wire, y: Wire) -> Wire {
    b.imul(x, y).1
}
// For x < 2^64, the reciprocal quotient is exact or one too small.
fn reduce(b: &B, x: Wire, m: u64) -> Wire {
    let divisor = b.add_constant_64(m);
    let approx = b
        .imul(x, b.add_constant_64(((1u128 << 64) / m as u128) as u64))
        .0;
    let rem = minus(b, x, mul(b, approx, divisor));
    b.select(b.icmp_ult(rem, divisor), rem, minus(b, rem, divisor))
}
fn ml(b: &B, p: &[Wire], s: &[Wire]) {
    let _z: Vec<_> = s[..1280]
        .iter()
        .map(|&u| {
            b.assert_true("z bound", b.icmp_ule(u, b.add_constant_64(1048182)));
            u
        })
        .collect();
    if cut() == 5 {
        return;
    }
    let mut weight = b.add_constant_64(0);
    let mut msg = p[..8].to_vec();
    let mut packed = b.add_constant_64(0);
    for row in 0..6 {
        for j in 0..256 {
            let index = row * 256 + j;
            let w = s[2816 + index];
            b.assert_true("canonical w", b.icmp_ult(w, b.add_constant_64(Q)));

            if cut() == 7 {
                continue;
            }
            let hint = s[1280 + index];
            b.assert_true("hint bit", b.icmp_ule(hint, b.add_constant_64(1)));
            weight = plus(b, weight, hint);
            // nearest multiple with ties down. Raw 16 wraps to high digit zero.
            let rounded = plus(b, w, b.add_constant_64(261887));
            let digit = if on(1) {
                let high = if on(32) {
                    let t = b.shr(rounded, 19);
                    let next = plus(b, t, b.add_constant_64(1));
                    let boundary = minus(b, b.shl(next, 19), b.shl(next, 9));
                    b.select(b.icmp_ult(rounded, boundary), t, next)
                } else {
                    b.imul(
                        plus(b, rounded, b.add_constant_64(1)),
                        b.add_constant_64(((1u128 << 64) / 523776) as u64),
                    )
                    .0
                };
                let base = minus(b, b.shl(high, 19), b.shl(high, 9));
                let pos = b.icmp_ugt(w, base);
                let adjusted = b.select(pos, plus(b, high, hint), minus(b, high, hint));
                b.band(adjusted, b.add_constant_64(15))
            } else {
                let residue = reduce(b, rounded, 523776);
                // 523776 = 1023*512. Recover quotient by exact division via
                // high reciprocal of rounded+1 (error < 1/523776).
                let divisor = 523776u128;
                let high = b
                    .imul(
                        plus(b, rounded, b.add_constant_64(1)),
                        b.add_constant_64(((1u128 << 64) / divisor) as u64),
                    )
                    .0;
                // Exact quotient assertion, including the upper end of each interval.
                b.assert_eq(
                    "decompose",
                    rounded,
                    plus(b, mul(b, high, b.add_constant_64(523776)), residue),
                );
                let positive = b.band(
                    b.icmp_ult(high, b.add_constant_64(16)),
                    b.icmp_ugt(residue, b.add_constant_64(261887)),
                );
                let shift = b.select(positive, hint, mul(b, hint, b.add_constant_64(15)));
                let digit = b.band(plus(b, high, shift), b.add_constant_64(15));
                digit
            };
            let nib = b.shl(digit, 4 * (j % 16) as u32);
            packed = if on(16) {
                b.bxor(packed, nib)
            } else {
                b.bor(packed, nib)
            };
            if j % 16 == 15 {
                msg.push(packed);
                packed = b.add_constant_64(0);
            }
        }
    }
    if cut() <= 7 {
        return;
    }
    b.assert_true("hint budget", b.icmp_ule(weight, b.add_constant_64(55)));
    if cut() == 8 {
        return;
    }
    eprintln!(
        "T {} SHAKE",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    msg.push(b.add_constant_64(31));
    msg.resize(118, b.add_constant_64(0));
    msg.push(b.add_constant_64(1 << 63));
    let mut state = [b.add_constant_64(0); 25];
    for block in msg.chunks_exact(17) {
        for j in 0..17 {
            state[j] = b.bxor(state[j], block[j]);
        }
        keccak_f1600(b, &mut state);
    }
    for j in 0..6 {
        b.assert_eq("SHAKE256", state[j], p[8 + j]);
    }
}
mod storage {
    use std::alloc::{GlobalAlloc, Layout, System};
    unsafe extern "C" {
        fn jsp_map(n: usize) -> *mut u8;
        fn jsp_unmap(p: *mut u8, n: usize);
    }
    struct Storage;
    fn mapped(l: Layout) -> bool {
        l.size() >= (1 << 20) && l.align() <= 4096
    }
    // Fresh file and anonymous mappings are zero-filled. Use the default copying
    // realloc so transitions between System and mapped storage preserve all bytes.
    unsafe impl GlobalAlloc for Storage {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            unsafe {
                if mapped(l) {
                    jsp_map(l.size())
                } else {
                    System.alloc(l)
                }
            }
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            unsafe {
                if mapped(l) {
                    jsp_map(l.size())
                } else {
                    System.alloc_zeroed(l)
                }
            }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe {
                if mapped(l) {
                    jsp_unmap(p, l.size())
                } else {
                    System.dealloc(p, l)
                }
            }
        }
    }
    #[global_allocator]
    static STORAGE: Storage = Storage;
}

fn bind_words(b: &B, mut data: Vec<Wire>, expected: &[Wire]) {
    data.push(b.add_constant_64(31));
    while data.len() % 17 != 0 {
        data.push(b.add_constant_64(0));
    }
    let last = data.len() - 1;
    data[last] = b.bxor(data[last], b.add_constant_64(1 << 63));
    let mut state = [b.add_constant_64(0); 25];
    for block in data.chunks_exact(17) {
        for j in 0..17 {
            state[j] = b.bxor(state[j], block[j]);
        }
        keccak_f1600(b, &mut state);
    }
    for j in 0..8 {
        b.assert_eq("precommit", state[j], expected[j]);
    }
}
fn authenticate(b: &B, p: &[Wire], s: &[Wire], rs: &[Wire]) {
    let zero = b.add_constant_64(0);
    let mut data = vec![b.add_constant_64(u64::from_le_bytes(*b"JSPF-X01"))];
    data.extend_from_slice(rs);
    // Disjoint bits follow from ML response, hint and representative bounds.
    for (a, bits) in [
        (&s[..1280], 20usize),
        (&s[1280..2816], 1),
        (&s[2816..4352], 23),
    ] {
        for chunk in a.chunks(64 / bits) {
            let mut word = zero;
            for (j, &v) in chunk.iter().enumerate() {
                word = b.bxor(word, b.shl(v, (j * bits) as u32));
            }
            data.push(word);
        }
    }
    bind_words(b, data, &p[..8]);
    let mut quot = vec![b.add_constant_64(u64::from_le_bytes(*b"JSPF-K01"))];
    quot.extend_from_slice(&p[..8]);
    for &k in &s[4352..] {
        b.assert_true(
            "integer quotient",
            b.icmp_ule(k, b.add_constant_64(14213990240)),
        );
        quot.push(k);
    }
    bind_words(b, quot, &p[8..16]);
    let mut total = [zero; 5];
    let mut vals = s[..1280].to_vec();
    vals.extend_from_slice(&s[2816..4352]);
    vals.push(b.add_constant_64(1));
    vals.extend_from_slice(&s[4352..]);
    assert_eq!(vals.len() * 4, p.len() - 16);
    for (&v, w) in vals.iter().zip(p[16..].chunks_exact(4)) {
        let mut high = [zero; 4];
        let mut c = zero;
        for j in 0..4 {
            let (h, l) = b.imul(v, w[j]);
            high[j] = h;
            (total[j], c) = b.iadd_cin_cout(total[j], l, c);
        }
        total[4] = b.iadd_cin_cout(total[4], zero, c).0;
        c = zero;
        for j in 0..4 {
            (total[j + 1], c) = b.iadd_cin_cout(total[j + 1], high[j], c);
        }
    }
    let top = b.bxor(b.shl(total[4], 1), b.shr(total[3], 63));
    total[3] = b.band(total[3], b.add_constant_64(u64::MAX >> 1));
    let correction = plus(b, plus(b, b.shl(top, 4), b.shl(top, 1)), top);
    let mut carry = zero;
    for j in 0..4 {
        (total[j], carry) =
            b.iadd_cin_cout(total[j], if j == 0 { correction } else { zero }, carry);
    }
    let iszero = b.icmp_eq(total[0], zero);
    for (j, m) in [u64::MAX - 18, u64::MAX, u64::MAX, u64::MAX >> 1]
        .into_iter()
        .enumerate()
    {
        b.assert_eq(
            "fused residual",
            total[j],
            b.select(iszero, zero, b.add_constant_64(m)),
        );
    }
}

fn hybrid(b: &B, p: &[Wire], s: &[Wire]) {
    ec(b, p, &s[..8], &p[26..18458]);
    ml(b, &p[12..26], &s[8..4360]);
    authenticate(b, &p[18458..], &s[8..], &s[..8]);
}
use binius_core::{
    constraint_system::{ConstraintSystem, ValueIndex, ValueSegment},
    word::Word,
};
use binius_utils::rayon::prelude::*;

fn stamp(label: &str) {
    eprintln!(
        "T {} {}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        label
    );
}

fn tile(mut cs: ConstraintSystem, n: usize) -> ConstraintSystem {
    let (pub_len, priv_len) = (cs.n_inout, cs.n_private);
    assert!(pub_len * n < (1 << 26) && priv_len * n < (1 << 26));
    macro_rules! expand {
        ($field:ident) => {{
            let count = cs.$field.len();
            cs.$field.reserve_exact((n - 1) * count);
            for _ in 1..n {
                cs.$field.extend_from_within(0..count);
            }
            cs.$field
                .par_chunks_mut(count)
                .enumerate()
                .skip(1)
                .for_each(|(i, row)| {
                    for gate in row {
                        for op in &mut gate.0 {
                            for term in op {
                                let a = term.value_index;
                                let stride = match a.segment() {
                                    ValueSegment::Constant => 0,
                                    ValueSegment::InOut => pub_len,
                                    ValueSegment::Private => priv_len,
                                    ValueSegment::Scratch => panic!("invalid scratch"),
                                };
                                term.value_index =
                                    ValueIndex::new(a.segment(), a.index() + (i * stride) as u32);
                            }
                        }
                    }
                });
        }};
    }
    expand!(zero_constraints);
    expand!(and_constraints);
    stamp("MulTile");
    expand!(imul_constraints);
    stamp("MulTiled");
    expand!(bmul_constraints);
    cs.n_inout *= n;
    cs.n_private *= n;
    cs
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(args.len() == 5 && args[3] == "jsp", "invocation");
    let mode = &args[1];
    ensure!(
        matches!(mode.as_str(), "prove" | "verify" | "check"),
        "mode"
    );
    let n: usize = args[2].parse()?;
    ensure!((1..=67).contains(&n), "size");
    let profile: u32 = args[4].parse()?;
    ensure!(profile == 119, "profile");
    PROFILE.set(profile).unwrap();
    if mode == "check" && std::env::var_os("COUNT_ONLY").is_some() {
        CUT.set(std::env::var("COUNT_ONLY")?.parse().unwrap())
            .unwrap();
    } else {
        CUT.set(99).unwrap();
    }
    let warm = std::env::var_os("WARM").is_some();
    if let Ok(rows) = std::env::var("ROWS_V3") {
        ensure!(profile == 119 && rows == n.to_string(), "layout");
    }
    let start = Instant::now();
    stamp("frontend");
    let b = B::new();

    let plen = 29814;
    let slen = 4378;
    let public: Vec<_> = (0..plen).map(|_| b.add_inout()).collect();
    let private: Vec<_> = (0..slen).map(|_| b.add_witness()).collect();
    hybrid(&b, &public, &private);
    stamp("lower");
    let circuit = b.build();
    if cut() != 99 || (mode == "check" && std::env::var_os("COUNT_ONLY").is_some()) {
        let cs = circuit.constraint_system();
        println!(
            "{},{},{},{}",
            cut(),
            cs.imul_constraints.len(),
            cs.and_constraints.len(),
            cs.n_private
        );
        return Ok(());
    }
    stamp("input");
    let mut input = io::stdin().lock();
    let mut context = [0u8; 64];
    input.read_exact(&mut context)?;
    let mut pub_bytes = vec![0; plen * n * 8];
    input.read_exact(&mut pub_bytes)?;
    let mut pri_bytes = vec![0; if mode == "verify" { 0 } else { slen * n * 8 }];
    input.read_exact(&mut pri_bytes)?;
    if mode != "verify" {
        ensure!(input.read(&mut [0; 1])? == 0, "trailing input");
    }
    let width = circuit.constraint_system().n_private;
    stamp("populate");
    let mut inputs = vec![Word::from_u64(0); plen * n];
    let mut secrets = vec![Word::from_u64(0); if mode == "verify" { 0 } else { width * n }];
    if mode == "verify" {
        // Use the frontend's canonical inout mapping even when no private input exists.
        let packrow = |(i, row): (usize, &mut [Word])| {
            let mut w = circuit.new_witness_filler();
            w.pack_bytes_le(&public, &pub_bytes[i * plen * 8..(i + 1) * plen * 8]);
            row.copy_from_slice(w.value_vec().inout());
        };
        if std::env::var_os("PACK_PAR").is_some() {
            inputs.par_chunks_mut(plen).enumerate().for_each(packrow);
        } else {
            inputs.chunks_mut(plen).enumerate().for_each(packrow);
        }
    } else {
        let fill = |(i, (row, privs)): (usize, (&mut [Word], &mut [Word]))| -> Result<()> {
            let mut w = circuit.new_witness_filler();
            w.pack_bytes_le(&public, &pub_bytes[i * plen * 8..(i + 1) * plen * 8]);
            w.pack_bytes_le(&private, &pri_bytes[i * slen * 8..(i + 1) * slen * 8]);
            circuit.populate_wire_witness(&mut w)?;
            row.copy_from_slice(w.value_vec().inout());
            privs.copy_from_slice(w.value_vec().non_public());
            Ok(())
        };
        if std::env::var_os("SERIAL_FILL").is_some() {
            inputs
                .chunks_mut(plen)
                .zip(secrets.chunks_mut(width))
                .enumerate()
                .try_for_each(fill)?;
        } else {
            inputs
                .par_chunks_mut(plen)
                .zip(secrets.par_chunks_mut(width))
                .enumerate()
                .try_for_each(fill)?;
        }
    }
    drop(pub_bytes);
    drop(pri_bytes);
    stamp("tile");
    let cs = tile(circuit.take_cs(), n);
    stamp("assignment");
    let values = cs.value_vec_from_data(&inputs, &secrets);
    drop(inputs);
    drop(secrets);
    eprintln!(
        "inout={} private={} zero={} and={} imul={} bmul={}",
        cs.n_inout,
        cs.n_private,
        cs.zero_constraints.len(),
        cs.and_constraints.len(),
        cs.imul_constraints.len(),
        cs.bmul_constraints.len()
    );
    if mode != "verify" {
        cs.verify(&values)?;
    }
    if mode == "check" {
        return Ok(());
    }
    let owned = cs;
    stamp("setup");

    eprintln!("circuit_ms {}", start.elapsed().as_millis());
    let setup = Instant::now();
    if mode == "prove" {
        let p = setup_owned::<StdHashSuite>(owned, 1)?;
        eprintln!("setup_ms {}", setup.elapsed().as_millis());
        let now = Instant::now();
        eprintln!(
            "T {} proof",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let proof = create_proof_zk(&p, &values, Some(&context))?;
        eprintln!(
            "T {} Proved",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        eprintln!(
            "prove_ms {} bytes {}",
            now.elapsed().as_millis(),
            proof.len()
        );
        eprintln!(
            "T {} output",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        io::stdout().lock().write_all(&proof)?;
        if warm {
            let at = Instant::now();
            let second = create_proof_zk(&p, &values, Some(&context))?;
            eprintln!(
                "warm_ms {} bytes {}",
                at.elapsed().as_millis(),
                second.len()
            );
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(std::env::var("SECOND")?)?
                .write_all(&second)?;
        }
    } else {
        ensure!(mode == "verify", "mode");
        let v = setup_zk_verifier::<StdHashSuite>(owned, 1)?;
        eprintln!("setup_ms {}", setup.elapsed().as_millis());
        let mut proof = Vec::new();
        input.read_to_end(&mut proof)?;
        let now = Instant::now();
        eprintln!(
            "T {} Verify",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let again = warm.then(|| proof.clone());
        check_proof_zk(&v, &values, proof, Some(&context))?;
        eprintln!(
            "T {} Verified",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        eprintln!("verify_ms {}", now.elapsed().as_millis());
        // Single-shot public verifier only. Kernel reclaims the process heap.
        if !warm && mode == "verify" && std::env::var_os("JSP_SCRATCH").is_none() {
            io::stderr().lock().flush()?;
            std::process::exit(0);
        }
        if let Some(data) = again {
            let at = Instant::now();
            check_proof_zk(&v, &values, data, Some(&context))?;
            eprintln!("warm_ms {}", at.elapsed().as_millis());
        }
    }
    Ok(())
}
