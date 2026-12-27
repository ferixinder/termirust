use aes::Aes128;
use ocb3::aead::{Aead, KeyInit, Payload};
use ocb3::{Nonce, Ocb3};

use super::{Random, key, screen_diff};
use crate::wire::*;

fn hex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&digits[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The examples for AES-128 with a tag of 128 bits in appendix A of RFC 7253: length of
/// the associated data, length of the text, result. Both contain the bytes 0, 1, 2 and so
/// on, and the nonce ends with the index of the example.
const EXAMPLES: [(usize, usize, &str); 16] = [
    (0, 0, "785407BFFFC8AD9EDCC5520AC9111EE6"),
    (8, 8, "6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009"),
    (8, 0, "81017F8203F081277152FADE694A0A00"),
    (0, 8, "45DD69F8F5AAE72414054CD1F35D82760B2CD00D2F99BFA9"),
    (
        16,
        16,
        "571D535B60B277188BE5147170A9A22C3AD7A4FF3835B8C5701C1CCEC8FC3358",
    ),
    (16, 0, "8CF761B6902EF764462AD86498CA6B97"),
    (
        0,
        16,
        "5CE88EC2E0692706A915C00AEB8B2396F40E1C743F52436BDF06D8FA1ECA343D",
    ),
    (
        24,
        24,
        "1CA2207308C87C010756104D8840CE1952F09673A448A122
         C92C62241051F57356D7F3C90BB0E07F",
    ),
    (24, 0, "6DC225A071FC1B9F7C69F93B0F1E10DE"),
    (
        0,
        24,
        "221BD0DE7FA6FE993ECCD769460A0AF2D6CDED0C395B1C3C
         E725F32494B9F914D85C0B1EB38357FF",
    ),
    (
        32,
        32,
        "BD6F6C496201C69296C11EFD138A467ABD3C707924B964DE
         AFFC40319AF5A48540FBBA186C5553C68AD9F592A79A4240",
    ),
    (32, 0, "FE80690BEE8A485D11F32965BC9D2A32"),
    (
        0,
        32,
        "2942BFC773BDA23CABC6ACFD9BFD5835BD300F0973792EF4
         6040C53F1432BCDFB5E1DDE3BC18A5F840B52E653444D5DF",
    ),
    (
        40,
        40,
        "D5CA91748410C1751FF8A2F618255B68A0A12E093FF45460
         6E59F9C1D0DDC54B65E8628E568BAD7AED07BA06A4A69483
         A7035490C5769E60",
    ),
    (40, 0, "C5CD9D1850C141E358649994EE701B68"),
    (
        0,
        40,
        "4412923493C57D5DE0D700F753CCE0D1D2D95060122E9F15
         A5DDBFC5787E50B5CC55EE507BCB084E479AD363AC366B95
         A98CA5F3000B1479",
    ),
];

#[test]
fn encryption_matches_rfc_7253() {
    let bytes: [u8; 40] = std::array::from_fn(|i| i as u8);
    let cipher = Ocb3::<Aes128>::new_from_slice(&bytes[..16]).expect("key");
    let mut nonce = Nonce::try_from(&hex("BBAA99887766554433221100")[..]).expect("nonce");
    for (i, (aad, plain, sealed)) in EXAMPLES.into_iter().enumerate() {
        nonce[11] = i as u8;
        let (aad, msg, sealed) = (&bytes[..aad], &bytes[..plain], hex(sealed));
        let result = cipher.encrypt(&nonce, Payload { msg, aad });
        assert_eq!(result.as_ref(), Ok(&sealed), "{i}");
        let result = cipher.decrypt(&nonce, Payload { msg: &sealed, aad });
        assert_eq!(result.as_deref(), Ok(msg), "{i}");
    }
}

/// The long test at the end of appendix A.
#[test]
fn encryption_matches_the_rfc_7253_summary() {
    let mut key = [0; 16];
    key[15] = 128;
    let cipher = Ocb3::<Aes128>::new(&key.into());
    let seal = |n: u32, msg: &[u8], aad: &[u8]| {
        let mut nonce = Nonce::default();
        nonce[8..].copy_from_slice(&n.to_be_bytes());
        let sealed = cipher.encrypt(&nonce, Payload { msg, aad });
        sealed.expect("encrypt")
    };
    let mut all = Vec::new();
    for i in 0..128 {
        let zeros = vec![0; i];
        let n = 3 * i as u32;
        all.extend(seal(n + 1, &zeros, &zeros));
        all.extend(seal(n + 2, &zeros, &[]));
        all.extend(seal(n + 3, &[], &zeros));
    }
    assert_eq!(
        seal(385, &[], &all),
        hex("67E944D23256C5E0B6C61FA22FDF1EA2")
    );
}

#[test]
fn datagrams_have_the_known_envelope() {
    let mut client = Crypt::new(&key(), Side::Client);
    let mut server = Crypt::new(&key(), Side::Server);
    assert_eq!(client.seal(b"text").expect("key").len(), 8 + 4 + 16);
    let second = client.seal(b"text").expect("key");
    assert_eq!(second[..8], [0, 0, 0, 0, 0, 0, 0, 1]);
    let first = server.seal(b"text").expect("key");
    assert_eq!(first[..8], [0x80, 0, 0, 0, 0, 0, 0, 0]);
    let packet = Packet {
        timestamp: 0x0102,
        reply: 0x0304,
        id: 5,
        index: 6,
        last: true,
        body: b"x",
    };
    let bytes = packet.encode();
    let expected = [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 5, 0x80, 6, b'x'];
    assert_eq!(bytes, expected);
    assert_eq!(Packet::decode(&bytes), Some(packet));
    assert_eq!(Packet::decode(&bytes[..13]), None);
}

#[test]
fn forged_and_repeated_datagrams_are_dropped() {
    let mut server = Crypt::new(&key(), Side::Server);
    let mut client = Crypt::new(&key(), Side::Client);
    let sent: Vec<_> = (0..300)
        .map(|i: u32| server.seal(&i.to_be_bytes()).expect("key"))
        .collect();
    let mut open = |datagram: &[u8]| {
        let opened = client.open(datagram).expect("key");
        opened.map(|opened| opened.newest)
    };
    for i in 0..sent[5].len() {
        let mut forged = sent[5].clone();
        forged[i] ^= 1;
        assert_eq!(open(&forged), None, "{i}");
        assert_eq!(open(&sent[5][..i]), None, "{i}");
    }
    // Forged ones did not move the window.
    assert_eq!(open(&sent[5]), Some(true));
    assert_eq!(open(&sent[5]), None);
    assert_eq!(open(&sent[3]), Some(false));
    assert_eq!(open(&sent[3]), None);
    assert_eq!(open(&sent[132]), Some(true));
    assert_eq!(open(&sent[4]), None, "too old to know");
    assert_eq!(open(&sent[5]), None);
    assert_eq!(open(&sent[6]), Some(false));
    assert_eq!(open(&sent[299]), Some(true));
    assert_eq!(open(&sent[132]), None);
    assert_eq!(open(&sent[298]), Some(false));
    // Our own packets, sent back to us.
    let own = client.seal(b"text").expect("key");
    assert!(client.open(&own).expect("key").is_none());
}

#[test]
fn keys_wear_out() {
    let mut crypt = Crypt::new(&key(), Side::Client);
    crypt.next = (1 << 63) - 1;
    let last = crypt.seal(b"").expect("the last number");
    assert_eq!(last[..8], ((1u64 << 63) - 1).to_be_bytes());
    assert_eq!(crypt.seal(b""), Err(KeyExhausted));
    let mut crypt = Crypt::new(&key(), Side::Client);
    crypt.blocks = 1 << 47;
    assert_eq!(crypt.seal(b""), Err(KeyExhausted));
    assert_eq!(crypt.next, 0);
}

fn packet(id: u64, index: u16, last: bool, body: &[u8]) -> Packet<'_> {
    Packet {
        timestamp: 0,
        reply: 0,
        id,
        index,
        last,
        body,
    }
}

#[test]
fn fragments_arrive_in_any_order() {
    let mut random = Random(3);
    let bytes: Vec<_> = (0..10_000).map(|_| random.next() as u8).collect();
    let mut assembler = Assembler::default();
    for id in 0..50 {
        let mut parts: Vec<_> = split(&bytes).collect();
        assert_eq!(parts.len(), bytes.len().div_ceil(FRAGMENT_BODY));
        parts.extend(parts.clone());
        for i in (1..parts.len()).rev() {
            parts.swap(i, random.below(i as u64 + 1) as usize);
        }
        let complete: Vec<_> = parts
            .into_iter()
            .filter_map(|(index, last, body)| assembler.add(&packet(id, index, last, body)))
            .collect();
        assert_eq!(complete, [&bytes[..]]);
    }
}

#[test]
fn contradictory_fragments_are_harmless() {
    let mut assembler = Assembler::default();
    assert_eq!(assembler.add(&packet(4, 2, false, b"c")), None);
    assert_eq!(assembler.add(&packet(4, 1, true, b"x")), None);
    assert_eq!(assembler.add(&packet(4, 3, true, b"d")), None);
    assert_eq!(assembler.add(&packet(4, 9, false, b"x")), None);
    assert_eq!(assembler.add(&packet(3, 0, true, b"old")), None);
    assert_eq!(assembler.add(&packet(4, 1, false, b"b")), None);
    assert_eq!(assembler.add(&packet(4, 1, false, b"x")), None);
    let complete = assembler.add(&packet(4, 0, false, b"a"));
    assert_eq!(complete.as_deref(), Some(&b"abcd"[..]));
    // A new one replaces an incomplete one.
    assert_eq!(assembler.add(&packet(5, 0, false, b"a")), None);
    let complete = assembler.add(&packet(6, 0, true, b"z"));
    assert_eq!(complete.as_deref(), Some(&b"z"[..]));
    // The highest possible index.
    assert_eq!(assembler.add(&packet(7, 0x7fff, true, b"")), None);
    // Too large.
    let body = vec![0; 60_000];
    for index in 0..100 {
        let complete = assembler.add(&packet(8, index, index == 99, &body));
        assert_eq!(complete, None);
    }
}

#[test]
fn instructions_have_the_known_fields() {
    let resize = Event::Resize {
        columns: 80,
        lines: 24,
    };
    let keys = Event::Keys(b"hi".to_vec());
    let instruction = Instruction {
        old: 1,
        new: 300,
        ack: 3,
        throwaway: u64::MAX,
        diff: encode_events([resize, keys].iter()),
    };
    let resize = [10, 6, 26, 4, 40, 80, 48, 24];
    let keys = [10, 6, 18, 4, 34, 2, b'h', b'i'];
    assert_eq!(instruction.diff, [resize, keys].concat());
    let bytes = instruction.encode(b"chaff");
    assert_eq!(bytes[0], 0x78, "zlib");
    assert_eq!(Instruction::decode(&bytes), Ok(instruction));
}

#[test]
fn bad_instructions_are_rejected() {
    let decode = |plain: &[u8]| Instruction::decode(&compress(plain));
    assert_eq!(Instruction::decode(b""), Err(Malformed));
    assert_eq!(Instruction::decode(b"not zlib"), Err(Malformed));
    let whole = Instruction::default().encode(b"");
    assert_eq!(Instruction::decode(&whole[..5]), Err(Malformed));
    assert_eq!(decode(b""), Err(Malformed), "no version");
    assert_eq!(decode(&[8, 3]), Err(Malformed), "other version");
    assert_eq!(decode(&[8, 2]), Ok(Instruction::default()));
    // Unknown fields of all types.
    let unknown = [
        8, 2, 0x50, 1, 0x51, 1, 2, 3, 4, 5, 6, 7, 8, 0x55, 1, 2, 3, 4, 0x52, 1, 9,
    ];
    assert_eq!(decode(&unknown), Ok(Instruction::default()));
    for bad in [
        &[8][..],
        &[8, 0x80],
        &[8, 2, 0x32, 5, 1],
        &[8, 2, 0x33],
        &[8, 2, 0x51, 1],
        &[8, 2, 16, 255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        &[8, 2, 0x32, 255, 255, 255, 255, 255, 255, 255, 255, 255, 1],
    ] {
        assert_eq!(decode(bad), Err(Malformed), "{bad:?}");
    }
    // Little data that becomes huge.
    let bomb = compress(&vec![0; MAX_INSTRUCTION * 4]);
    assert!(bomb.len() < 64 * 1024);
    assert_eq!(Instruction::decode(&bomb), Err(Malformed));
}

#[test]
fn screens_are_decoded() {
    let mut diff = screen_diff(b"one");
    let mut message = Vec::new();
    // An echo acknowledgement.
    put_bytes(&mut message, 7, &[64, 5]);
    put_bytes(&mut diff, 1, &message);
    diff.extend(screen_diff(b"two"));
    let screen = decode_screen(&diff).expect("valid");
    assert_eq!(screen.output, b"onetwo");
    assert!(!screen.resized);
    let resize = [10, 6, 26, 4, 40, 80, 48, 24];
    assert!(decode_screen(&resize).expect("valid").resized);
    assert_eq!(decode_screen(&diff[..4]), Err(Malformed));
}
