//! Datagrams from the network, up to the cryptography.
#![no_main]

use amneziawg::config::Config;
use amneziawg::noise::MESSAGE_TRANSPORT_SIZE;
use amneziawg::packet::unwrap;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static CONFIGS: LazyLock<[Config; 4]> = LazyLock::new(|| {
    let sizes = [("s1", "77"), ("s2", "33"), ("s3", "45"), ("s4", "12")];
    let wide = [("h1", "5-9"), ("h2", "10-19"), ("h3", "20-29"), ("h4", "30-4294967295")];
    let trailers = [("random_trailers", "1")];
    let key = "5c".repeat(32);
    let protected = [("header_protection_key", &key[..])];
    [
        vec![],
        [&sizes[..], &trailers].concat(),
        [&sizes[..], &wide, &trailers].concat(),
        [&sizes[..], &trailers, &protected].concat(),
    ]
    .map(|fields| {
        let mut config = Config::default();
        fields.iter().for_each(|(key, value)| config.set(key, value).unwrap());
        config
    })
});

fuzz_target!(|data: &[u8]| {
    let Some((first, packet)) = data.split_first() else { return };
    let config = &CONFIGS[usize::from(first % 4)];
    let mut packet = packet.to_vec();
    if let Some((_, range)) = unwrap(config, &mut packet) {
        assert!(range.end <= packet.len() && range.len() >= MESSAGE_TRANSPORT_SIZE);
    }
});
