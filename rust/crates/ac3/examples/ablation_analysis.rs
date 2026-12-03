use ac3::ablation::{classic_seal_for_benchmark, ClassicAblation};
use ac3::{decode_classic, Ac3Cipher};

const KEY: [u8; 32] = [0x42; 32];
const FLIPPED_KEY: [u8; 32] = {
    let mut key = KEY;
    key[0] ^= 1;
    key
};
const NONCE: [u8; 16] = [0x24; 16];
const SAMPLE_BYTES: usize = 1 << 20;

fn body_entropy(data: &[u8]) -> (f64, f64) {
    let mut counts = [0usize; 256];
    for byte in data {
        counts[*byte as usize] += 1;
    }
    let length = data.len() as f64;
    let entropy = counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum();
    let expected = length / 256.0;
    let chi_square = counts
        .iter()
        .map(|&count| {
            let difference = count as f64 - expected;
            difference * difference / expected
        })
        .sum();
    (entropy, chi_square)
}

fn key_sensitivity(first: &[u8], second: &[u8]) -> f64 {
    let differing = first
        .iter()
        .zip(second)
        .filter(|(left, right)| left != right)
        .count();
    100.0 * differing as f64 / first.len().min(second.len()) as f64
}

fn main() {
    let plaintext = vec![b'x'; SAMPLE_BYTES];
    let full = Ac3Cipher::from_master(KEY);
    let full_token = full.seal_deterministic(&plaintext, &NONCE).unwrap();
    let (_, full_body, _, _) = decode_classic(&full_token).unwrap();
    let (full_flipped_body, _) =
        classic_seal_for_benchmark(&FLIPPED_KEY, &plaintext, &NONCE).unwrap();

    let ablation = ClassicAblation::from_master(KEY);
    let ablated = ablation.encrypt_with_nonce(&plaintext, &NONCE).unwrap();
    let ablated_flipped = ClassicAblation::from_master(FLIPPED_KEY)
        .encrypt_with_nonce(&plaintext, &NONCE)
        .unwrap();

    println!("bytes={SAMPLE_BYTES}");
    for (name, body, changed_body) in [
        (
            "classic",
            full_body.as_slice(),
            full_flipped_body.as_slice(),
        ),
        (
            "ablation",
            ablated.body.as_slice(),
            ablated_flipped.body.as_slice(),
        ),
    ] {
        let (entropy, chi_square) = body_entropy(body);
        println!(
            "{name}: entropy_bits_per_byte={entropy:.6}, chi_square={chi_square:.3}, key_sensitivity_pct={:.4}",
            key_sensitivity(body, changed_body)
        );
    }
}
