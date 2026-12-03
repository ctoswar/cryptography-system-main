use std::sync::Arc;
use std::time::Duration;

use ac3::{Ac3Cipher, FipsCipher, KeyManager, SessionCipher, SivCipher};
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

const TEXT_SIZES: [usize; 4] = [1 << 10, 64 << 10, 1 << 20, 10 << 20];
const STREAM_SIZES: [usize; 5] = [1 << 10, 64 << 10, 1 << 20, 10 << 20, 100 << 20];
const CHUNK_SIZE: usize = 1 << 20;

fn configured_group<'a>(
    criterion: &'a mut Criterion,
    name: &str,
) -> criterion::BenchmarkGroup<'a, criterion::measurement::WallTime> {
    let mut group = criterion.benchmark_group(name);
    group.sample_size(10);
    group.warm_up_time(Duration::from_millis(100));
    group.measurement_time(Duration::from_secs(1));
    group
}

fn bench_stream_modes(criterion: &mut Criterion) {
    let master = [0x42; 32];
    let classic = Ac3Cipher::from_master(master);
    let fips = FipsCipher::from_master(master);

    for size in STREAM_SIZES {
        let plaintext = vec![b'x'; size];
        let classic_blob = classic.encrypt_bytes(&plaintext, CHUNK_SIZE).unwrap();
        let fips_blob = fips.encrypt_bytes(&plaintext, CHUNK_SIZE).unwrap();

        for operation in ["encrypt", "decrypt"] {
            let mut group = configured_group(criterion, &format!("stream/{operation}"));
            group.throughput(Throughput::Bytes(size as u64));

            match operation {
                "encrypt" => {
                    group.bench_with_input(BenchmarkId::new("classic", size), &size, |b, _| {
                        b.iter(|| {
                            black_box(
                                classic
                                    .encrypt_bytes(black_box(&plaintext), CHUNK_SIZE)
                                    .unwrap(),
                            )
                        })
                    });
                    group.bench_with_input(BenchmarkId::new("fips", size), &size, |b, _| {
                        b.iter(|| {
                            black_box(
                                fips.encrypt_bytes(black_box(&plaintext), CHUNK_SIZE)
                                    .unwrap(),
                            )
                        })
                    });
                }
                _ => {
                    group.bench_with_input(BenchmarkId::new("classic", size), &size, |b, _| {
                        b.iter(|| {
                            black_box(classic.decrypt_bytes(black_box(&classic_blob)).unwrap())
                        })
                    });
                    group.bench_with_input(BenchmarkId::new("fips", size), &size, |b, _| {
                        b.iter(|| black_box(fips.decrypt_bytes(black_box(&fips_blob)).unwrap()))
                    });
                }
            }
            group.finish();
        }
    }
}

fn bench_text_modes(criterion: &mut Criterion) {
    let master = [0x42; 32];
    let classic = Ac3Cipher::from_master(master);
    let siv = SivCipher::from_master(master);
    let fips = FipsCipher::from_master(master);
    let directory = tempfile::tempdir().unwrap();
    let keys = Arc::new(KeyManager::new(directory.path().join(".env")).unwrap());
    let session = SessionCipher::from_key_manager(keys.clone()).unwrap();
    let recipient = keys.x25519_public_key().unwrap();

    for size in TEXT_SIZES {
        let plaintext = "x".repeat(size);
        let classic_token = classic.encrypt(&plaintext).unwrap();
        let siv_token = siv.encrypt(&plaintext).unwrap();
        let fips_token = fips.encrypt(&plaintext).unwrap();
        let session_token = session.encrypt(&plaintext, &recipient).unwrap();

        for operation in ["encrypt", "decrypt"] {
            let mut group = configured_group(criterion, &format!("text/{operation}"));
            group.throughput(Throughput::Bytes(size as u64));

            if operation == "encrypt" {
                group.bench_with_input(BenchmarkId::new("classic", size), &size, |b, _| {
                    b.iter(|| black_box(classic.encrypt(black_box(&plaintext)).unwrap()))
                });
                group.bench_with_input(BenchmarkId::new("siv", size), &size, |b, _| {
                    b.iter(|| black_box(siv.encrypt(black_box(&plaintext)).unwrap()))
                });
                group.bench_with_input(BenchmarkId::new("fips", size), &size, |b, _| {
                    b.iter(|| black_box(fips.encrypt(black_box(&plaintext)).unwrap()))
                });
                group.bench_with_input(BenchmarkId::new("session", size), &size, |b, _| {
                    b.iter(|| {
                        black_box(session.encrypt(black_box(&plaintext), &recipient).unwrap())
                    })
                });
            } else {
                group.bench_with_input(BenchmarkId::new("classic", size), &size, |b, _| {
                    b.iter(|| black_box(classic.decrypt(black_box(&classic_token)).unwrap()))
                });
                group.bench_with_input(BenchmarkId::new("siv", size), &size, |b, _| {
                    b.iter(|| black_box(siv.decrypt(black_box(&siv_token)).unwrap()))
                });
                group.bench_with_input(BenchmarkId::new("fips", size), &size, |b, _| {
                    b.iter(|| black_box(fips.decrypt(black_box(&fips_token)).unwrap()))
                });
                group.bench_with_input(BenchmarkId::new("session", size), &size, |b, _| {
                    b.iter(|| black_box(session.decrypt(black_box(&session_token)).unwrap()))
                });
            }
            group.finish();
        }
    }
}

#[cfg(feature = "experimental-classic-ablation")]
fn bench_classic_ablation(criterion: &mut Criterion) {
    use ac3::ablation::{classic_open_for_benchmark, classic_seal_for_benchmark, ClassicAblation};

    let master = [0x42; 32];
    let nonce = [0x24; 16];
    let ablation = ClassicAblation::from_master(master);

    for size in TEXT_SIZES {
        let plaintext = vec![b'x'; size];
        let (classic_body, classic_tag) =
            classic_seal_for_benchmark(&master, &plaintext, &nonce).unwrap();
        let ablated = ablation.encrypt_with_nonce(&plaintext, &nonce).unwrap();

        for operation in ["encrypt", "decrypt"] {
            let mut group = configured_group(criterion, &format!("ablation/{operation}"));
            group.throughput(Throughput::Bytes(size as u64));
            if operation == "encrypt" {
                group.bench_with_input(BenchmarkId::new("classic", size), &size, |b, _| {
                    b.iter(|| {
                        black_box(
                            classic_seal_for_benchmark(&master, black_box(&plaintext), &nonce)
                                .unwrap(),
                        )
                    })
                });
                group.bench_with_input(BenchmarkId::new("AES-CTR+HMAC", size), &size, |b, _| {
                    b.iter(|| {
                        black_box(
                            ablation
                                .encrypt_with_nonce(black_box(&plaintext), &nonce)
                                .unwrap(),
                        )
                    })
                });
            } else {
                group.bench_with_input(BenchmarkId::new("classic", size), &size, |b, _| {
                    b.iter(|| {
                        black_box(
                            classic_open_for_benchmark(
                                &master,
                                &nonce,
                                black_box(&classic_body),
                                &classic_tag,
                            )
                            .unwrap(),
                        )
                    })
                });
                group.bench_with_input(BenchmarkId::new("AES-CTR+HMAC", size), &size, |b, _| {
                    b.iter(|| black_box(ablation.decrypt(black_box(&ablated)).unwrap()))
                });
            }
            group.finish();
        }
    }
}

#[cfg(feature = "experimental-classic-ablation")]
criterion_group!(
    benches,
    bench_stream_modes,
    bench_text_modes,
    bench_classic_ablation
);
#[cfg(not(feature = "experimental-classic-ablation"))]
criterion_group!(benches, bench_stream_modes, bench_text_modes);
criterion_main!(benches);
