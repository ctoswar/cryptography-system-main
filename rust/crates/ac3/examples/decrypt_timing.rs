use std::hint::black_box;
use std::time::Instant;

use ac3::FipsCipher;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

const KEY: [u8; 32] = [0x42; 32];
const COMMIT_BYTES: usize = 16;
const GCM_TAG_BYTES: usize = 16;

fn damaged_token(token: &str, region: usize) -> String {
    let mut fields: Vec<String> = token.split('.').map(str::to_owned).collect();
    match region {
        0 => {
            let mut nonce = URL_SAFE_NO_PAD.decode(&fields[1]).unwrap();
            nonce[0] ^= 1;
            fields[1] = URL_SAFE_NO_PAD.encode(nonce);
        }
        1 | 2 => {
            let mut output = URL_SAFE_NO_PAD.decode(&fields[2]).unwrap();
            let byte = if region == 1 {
                0
            } else {
                output.len() - COMMIT_BYTES - GCM_TAG_BYTES
            };
            output[byte] ^= 1;
            fields[2] = URL_SAFE_NO_PAD.encode(output);
        }
        _ => unreachable!("three damage regions"),
    }
    fields.join(".")
}

fn mean_and_variance(values: &[f64]) -> (f64, f64) {
    let mean = values.iter().sum::<f64>() / values.len() as f64;
    let variance = values
        .iter()
        .map(|value| (value - mean).powi(2))
        .sum::<f64>()
        / (values.len() - 1) as f64;
    (mean, variance)
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let (mean_a, var_a) = mean_and_variance(a);
    let (mean_b, var_b) = mean_and_variance(b);
    (mean_a - mean_b) / (var_a / a.len() as f64 + var_b / b.len() as f64).sqrt()
}

fn main() {
    let samples = std::env::args()
        .nth(1)
        .map(|value| {
            value
                .parse::<usize>()
                .expect("sample count must be an integer")
        })
        .unwrap_or(10_000);
    assert!(samples >= 2, "sample count must be at least 2");

    let cipher = FipsCipher::from_master(KEY);
    let token = cipher
        .encrypt(&"x".repeat(256))
        .expect("encrypt timing fixture");
    let damaged = [
        damaged_token(&token, 0),
        damaged_token(&token, 1),
        damaged_token(&token, 2),
    ];
    let mut timings = [
        Vec::with_capacity(samples),
        Vec::with_capacity(samples),
        Vec::with_capacity(samples),
    ];
    let mut order: Vec<usize> = (0..samples).flat_map(|_| [0usize, 1, 2]).collect();
    let mut state = 0x9e37_79b9_u64;
    for index in (1..order.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        order.swap(index, (state as usize) % (index + 1));
    }

    for region in order {
        let start = Instant::now();
        let result = cipher.decrypt(black_box(&damaged[region]));
        let _ = black_box(result);
        timings[region].push(start.elapsed().as_nanos() as f64);
    }

    println!("AES-256-GCM FIPS text decrypt failures; {samples} samples/class");
    println!("class       mean ns     sample variance");
    for (name, values) in ["nonce", "body", "GCM tag"].into_iter().zip(&timings) {
        let (mean, variance) = mean_and_variance(values);
        println!("{name:8} {mean:12.2} {variance:18.2}");
    }
    println!(
        "Welch t (nonce/body): {:.3}",
        welch_t(&timings[0], &timings[1])
    );
    println!(
        "Welch t (nonce/tag):  {:.3}",
        welch_t(&timings[0], &timings[2])
    );
    println!(
        "Welch t (body/tag):   {:.3}",
        welch_t(&timings[1], &timings[2])
    );
}
