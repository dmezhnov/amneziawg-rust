//! What the kernel hands over from the interface.
#![no_main]

use amneziawg::offload::split;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = data.to_vec();
    let mut packets = Vec::new();
    if split(&mut input, 41, &mut packets).is_ok() {
        assert!(packets.iter().all(|packet| packet.len() >= 41));
    }
});
