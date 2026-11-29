#[test]
fn short_and_truncated_inputs_do_not_panic() {
    for magic in [&b"\x7fELF"[..], &b"MZ"[..], &b"\xcf\xfa\xed\xfe"[..], &b"\xca\xfe\xba\xbe"[..]] {
        for n in 0..128 {
            let mut data = magic.to_vec();
            data.resize(magic.len()+n,0);
            let _ = thinsection::analyze(&data);
        }
    }
}
#[test]
fn deterministic_noise_does_not_panic() {
    let mut state = 123456789u32;
    for n in 0..256 {
        let data: Vec<u8> = (0..n).map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        }).collect();
        let _ = thinsection::analyze(&data);
    }
}
