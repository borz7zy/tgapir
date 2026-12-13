use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use mt_crypto::aes::{AesCtr, ige_decrypt, ige_encrypt};
use mt_crypto::mtproto::{self, AuthKey, Side};

fn bench(c: &mut Criterion) {
    let key = [7u8; 32];
    let iv = [9u8; 32];
    let mut g = c.benchmark_group("aes");
    for size in [1024usize, 128 * 1024] {
        let mut data = vec![1u8; size];
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_function(format!("ige_encrypt/{size}"), |b| b.iter(|| ige_encrypt(&mut data, &key, &iv)));
        g.bench_function(format!("ige_decrypt/{size}"), |b| b.iter(|| ige_decrypt(&mut data, &key, &iv)));
        let mut ctr = AesCtr::new(&key, &[0; 16]);
        g.bench_function(format!("ctr/{size}"), |b| b.iter(|| ctr.apply(&mut data)));
    }
    g.finish();

    let ak = AuthKey::from_bytes([3u8; 256]);
    let mut g = c.benchmark_group("mtproto2");
    for size in [256usize, 128 * 1024] {
        let mut pkt = vec![0u8; mtproto::HEADER_LEN + size];
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_function(format!("encrypt/{size}"), |b| b.iter(|| mtproto::encrypt(&ak, Side::Client, &mut pkt)));
        mtproto::encrypt(&ak, Side::Server, &mut pkt);
        let enc = pkt.clone();
        g.bench_function(format!("decrypt/{size}"), |b| {
            b.iter(|| {
                pkt.copy_from_slice(&enc);
                mtproto::decrypt(&ak, Side::Server, &mut pkt).unwrap().len()
            })
        });
    }
    g.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
