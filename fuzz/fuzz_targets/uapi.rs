//! Requests on the control socket.
#![no_main]

use amneziawg::config::Config;
use amneziawg::uapi::SetRequest;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    // Such sizes are allowed and only cost time here. As in the original, a line
    // loses one `\r` at its end.
    if text.len() > 4096 || text.contains('\r') {
        return;
    }
    let Ok(request) = SetRequest::parse(text, &Config::default()) else { return };
    // As in the original, a header of zero is not reported.
    if request.config.headers.iter().any(|header| header.is_zero()) {
        return;
    }
    // What we report about ourselves can be set again.
    let mut status = String::new();
    request.config.write(&mut status);
    let again = SetRequest::parse(&status, &Config::default()).expect("our own words");
    let mut second = String::new();
    again.config.write(&mut second);
    assert_eq!(status, second);
});
