use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use super::{context, device, id, start};
use crate::records::*;
use crate::{Action, Encoder, Error, Hash, Id, MAX_COUNTER, Result, hash};

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";

fn reference(n: u8) -> Reference {
    Reference(id(n))
}

fn settings() -> Settings {
    Settings {
        port: None,
        identity: None,
        proxy: None,
        jump_hosts: None,
        agent_forwarding: None,
        legacy_algorithms: None,
        keepalive_seconds: None,
        startup_snippet: None,
        log_sessions: None,
        environment: Vec::new(),
    }
}

fn group(n: u8, parent: Option<u8>) -> Value {
    Value::Group(Group {
        id: reference(n),
        label: "Group".into(),
        parent: parent.map(reference),
        settings: settings(),
    })
}

fn host(n: u8, settings: Settings) -> Value {
    Value::Host(Host {
        id: reference(n),
        label: "Web".into(),
        address: "web.example.org".into(),
        protocol: Protocol::Ssh,
        group: None,
        tags: vec!["a".into()],
        notes: String::new(),
        settings,
    })
}

fn identity(n: u8, password: Option<&str>, key: Option<u8>) -> Value {
    Value::Identity(Identity {
        id: reference(n),
        label: String::new(),
        username: "root".into(),
        password: password.map(|text| Zeroizing::new(text.into())),
        key: key.map(reference),
    })
}

fn key(n: u8) -> Value {
    Value::SshKey(SshKey {
        id: reference(n),
        label: "Key".into(),
        private: Some(Zeroizing::new("private".into())),
        passphrase: None,
        public: KEY.into(),
        certificate: None,
    })
}

fn known(address: &str, port: u16, key: &str) -> Value {
    Value::KnownHost(KnownHost {
        id: reference(9),
        address: address.into(),
        port,
        key: key.into(),
    })
}

/// Goes through the wire format, as a batch from another device would.
fn put(state: &State, values: impl IntoIterator<Item = Value>) -> Result<State> {
    let mut edits = Vec::new();
    for value in values {
        edits.push(state.edit(value.id(), Some(value))?);
    }
    state.apply(decode_changes(&encode_changes(&edits)?)?)
}

fn fails<T>(result: Result<T>, error: Error) {
    assert_eq!(result.err(), Some(error));
}

fn row(n: u8, kind: u8, revision: u64, op: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Encoder::new(1 << 24);
    out.put(&[n; 16]).expect("id");
    out.put(&[kind]).expect("kind");
    out.counter(revision).expect("revision");
    out.put(&[op]).expect("op");
    out.bytes(value).expect("value");
    out.finish()
}

fn snapshot(rows: &[Vec<u8>]) -> Vec<u8> {
    let count = u32::try_from(rows.len()).expect("few rows");
    [vec![1], count.to_be_bytes().to_vec(), rows.concat()].concat()
}

const SNIPPET: &str = r#"{"id":"07070707-0707-0707-0707-070707070707","label":"Say \"hi\"","package":"","script":"echo hi\n"}"#;

#[test]
fn the_format_is_frozen() -> Result<()> {
    let laptop = Value::Device(Device {
        id: reference(9),
        name: "laptop".into(),
    });
    let snippet = Value::Snippet(Snippet {
        id: reference(7),
        label: "Say \"hi\"".into(),
        package: String::new(),
        script: "echo hi\n".into(),
    });
    let old = State::empty(true);
    let changes = encode_changes(&[old.edit(id(7), Some(snippet))?])?;
    let written = row(7, 8, 1, 1, SNIPPET.as_bytes());
    let expected = [&[0, 0, 0, 1], [0; 40].as_slice(), &written].concat();
    assert_eq!(changes.as_slice(), expected);
    let state = old.apply(decode_changes(&changes)?)?;
    assert_eq!(
        state.encode()?.as_slice(),
        snapshot(std::slice::from_ref(&written))
    );

    let deleted = encode_changes(&[state.edit(id(7), None)?])?;
    let base = [1u64.to_be_bytes().as_slice(), &hash(&written)].concat();
    let expected = [[0, 0, 0, 1].as_slice(), &base, &row(7, 8, 2, 2, b"")].concat();
    assert_eq!(deleted.as_slice(), expected);

    let full = Value::Host(Host {
        id: reference(1),
        label: "Web".into(),
        address: "web.example.org".into(),
        protocol: Protocol::Mosh,
        group: Some(reference(2)),
        tags: vec!["a".into()],
        notes: String::new(),
        settings: Settings {
            port: Some(22),
            jump_hosts: Some(vec![reference(1)]),
            environment: vec![("A".into(), "b".into())],
            ..settings()
        },
    });
    let state = put(&state, [full, group(2, None)])?;
    let text = concat!(
        r#"{"id":"01010101-0101-0101-0101-010101010101","label":"Web","#,
        r#""address":"web.example.org","protocol":"mosh","#,
        r#""group":"02020202-0202-0202-0202-020202020202","tags":["a"],"notes":"","#,
        r#""settings":{"port":22,"identity":null,"proxy":null,"#,
        r#""jump_hosts":["01010101-0101-0101-0101-010101010101"],"agent_forwarding":null,"#,
        r#""legacy_algorithms":null,"keepalive_seconds":null,"startup_snippet":null,"#,
        r#""log_sessions":null,"environment":[["A","b"]]}}"#,
    );
    let expected = hash(&row(1, 1, 1, 1, text.as_bytes()));
    assert_eq!(state.row(id(1)).map(Row::hash), Some(expected));

    let state = put(&state, [laptop])?;
    let text = r#"{"id":"09090909-0909-0909-0909-090909090909","name":"laptop"}"#;
    let expected = hash(&row(9, 9, 1, 1, text.as_bytes()));
    assert_eq!(state.row(id(9)).map(Row::hash), Some(expected));
    Ok(())
}

#[test]
fn snapshots_and_batches_carry_records() -> Result<()> {
    let empty = State::empty(true);
    let state = put(&empty, [identity(3, Some("secret"), Some(4)), key(4)])?;
    let read = State::decode(&state.encode()?)?;
    assert!(read == state);
    let password = |state: &State| match state.row(id(3)).and_then(Row::value) {
        Some(Value::Identity(identity)) => identity.password.as_ref().map(|p| p.to_string()),
        _ => None,
    };
    assert_eq!(password(&read).as_deref(), Some("secret"));

    let (mut chain, epoch) = start();
    let changes = encode_changes(&[empty.edit(id(4), Some(key(4)))?])?;
    let sent = chain.propose_batch(&device(4), &epoch, &changes)?;
    let batch = chain.verify_batch(&sent.header)?;
    let opened = batch.open(&epoch, &sent.blob)?;
    assert!(empty.apply(decode_changes(opened.as_ref())?)? == put(&empty, [key(4)])?);
    assert_eq!(chain.context(), context());
    Ok(())
}

#[test]
fn edits_need_the_exact_revision_below_them() -> Result<()> {
    let first = put(&State::empty(true), [group(2, None)])?;
    let again = || first.edit(id(2), Some(group(2, None)));
    let second = first.apply(vec![again()?])?;
    assert_eq!(second.row(id(2)).map(Row::revision), Some(2));
    fails(second.apply(vec![again()?]), Error::Unusable);
    fails(State::empty(true).apply(vec![again()?]), Error::Unusable);

    // A new record over an existing one, and another kind in its place.
    let new = State::empty(true).edit(id(2), Some(group(2, None)))?;
    fails(first.apply(vec![new]), Error::Unusable);
    fails(first.edit(id(2), Some(key(2))), Error::Forbidden);
    fails(first.edit(id(2), Some(group(3, None))), Error::Forbidden);

    let gone = first.apply(vec![first.edit(id(2), None)?])?;
    let tombstone = gone.row(id(2)).expect("tombstone");
    assert!(tombstone.value().is_none() && tombstone.revision() == 2);
    fails(gone.edit(id(2), Some(group(2, None))), Error::Forbidden);
    fails(gone.edit(id(2), None), Error::Forbidden);
    fails(gone.edit(id(3), None), Error::Forbidden);
    assert!(State::decode(&gone.encode()?)? == gone);

    // The same, forged by a client that does not follow the rules.
    let base = |state: &State| -> Hash { state.row(id(2)).expect("row").hash() };
    let forge = |revision: u64, base: Hash, row: Vec<u8>| {
        decode_changes(
            &[
                [0, 0, 0, 1].as_slice(),
                &revision.to_be_bytes(),
                &base,
                &row,
            ]
            .concat(),
        )
    };
    let value = first.row(id(2)).expect("row").value().expect("value");
    let value = value.encode()?;
    let next = forge(1, base(&first), row(2, 2, 2, 1, &value))?;
    assert!(first.apply(next).is_ok());
    let resurrected = forge(2, base(&gone), row(2, 2, 3, 1, &value))?;
    fails(gone.apply(resurrected), Error::Unusable);
    let revived = forge(2, base(&gone), row(2, 2, 3, 2, b""))?;
    fails(gone.apply(revived), Error::Unusable);
    let skipped = forge(1, base(&first), row(2, 2, 3, 2, b""))?;
    fails(first.apply(skipped), Error::Unusable);
    let other_base = forge(1, [7; 32], row(2, 2, 2, 2, b""))?;
    fails(first.apply(other_base), Error::Unusable);
    let other_kind = forge(1, base(&first), row(2, 8, 2, 2, b""))?;
    fails(first.apply(other_kind), Error::Unusable);
    fails(forge(0, [7; 32], row(2, 2, 2, 2, b"")), Error::Unusable);
    Ok(())
}

#[test]
fn a_batch_fits_as_a_whole_or_not_at_all() -> Result<()> {
    let empty = State::empty(true);
    // Records may refer to each other within one batch, in any order.
    let state = put(&empty, [group(2, Some(3)), group(3, None)])?;
    fails(state.apply(vec![state.edit(id(3), None)?]), Error::Unusable);
    let both = vec![state.edit(id(2), None)?, state.edit(id(3), None)?];
    assert!(state.apply(both).is_ok());

    let using = |settings| put(&state, [host(1, settings)]);
    let missing = Some(reference(8));
    for bad in [
        Settings {
            identity: missing,
            ..settings()
        },
        Settings {
            proxy: missing,
            ..settings()
        },
        Settings {
            startup_snippet: missing,
            ..settings()
        },
        Settings {
            jump_hosts: Some(vec![reference(8)]),
            ..settings()
        },
        // Something else has this id.
        Settings {
            identity: Some(reference(2)),
            ..settings()
        },
        Settings {
            log_sessions: Some(true),
            ..settings()
        },
    ] {
        assert!(using(bad).is_err());
    }
    // A bastion can inherit a list with itself in it. Each host is only passed once.
    let own = Settings {
        jump_hosts: Some(vec![reference(1)]),
        ..settings()
    };
    assert!(using(own).is_ok());
    fails(put(&state, [identity(4, None, Some(5))]), Error::Unusable);

    fails(put(&state, [group(3, Some(2))]), Error::Unusable);
    fails(put(&state, [group(4, Some(4))]), Error::Unusable);
    Ok(())
}

#[test]
fn secrets_stay_out_while_they_are_off() -> Result<()> {
    let empty = State::empty(true);
    let on = put(
        &empty,
        [identity(3, Some("secret"), Some(4)), key(4), group(5, None)],
    )?;
    let off = on.with_secrets(false)?;
    assert!(!off.secrets());
    let bytes = off.encode()?;
    for text in ["secret", r#""private":"private""#] {
        assert!(
            !bytes
                .windows(text.len())
                .any(|part| part == text.as_bytes())
        );
    }
    let revisions = |state: &State| state.rows().map(|(_, r)| r.revision()).collect::<Vec<_>>();
    assert_eq!(revisions(&off), [2, 2, 1]);
    assert!(State::decode(&bytes)? == off);
    let with_password = Some(identity(3, Some("x"), None));
    fails(off.edit(id(3), with_password), Error::Forbidden);
    let mut lying = on.encode()?;
    lying[0] = 0;
    fails(State::decode(&lying), Error::Unusable);
    let back = off.with_secrets(true)?;
    let sneaked = || back.edit(id(3), Some(identity(3, Some("y"), None)));
    assert!(back.apply(vec![sneaked()?]).is_ok());
    fails(off.apply(vec![sneaked()?]), Error::Unusable);
    assert_eq!(revisions(&back), revisions(&off));
    fails(on.with_secrets(true), Error::Forbidden);

    use Action::*;
    assert!(on.becomes(&off, ChangePreference) && off.becomes(&back, ChangePreference));
    assert!(!on.becomes(&off, Compact) && on.becomes(&on, Compact));
    assert!(!on.becomes(&on, ChangePreference) && !on.becomes(&back, ChangePreference));
    let more = put(&off, [group(6, None)])?;
    assert!(!on.becomes(&more, ChangePreference) && !off.becomes(&more, Add));
    let renamed = put(&back, [group(5, Some(5))]);
    fails(renamed, Error::Unusable);
    assert!(!empty.becomes(&empty, Create));

    // Whoever turns secrets off may space the rows that changed as they like, but no others.
    let spaced = |n: u8| {
        let rows = off.rows().map(|(row_id, r)| {
            let text = r.value().expect("value").encode().expect("text");
            let mut text = text.to_vec();
            text.extend(vec![b' '; usize::from(row_id == id(n))]);
            row(row_id.bytes()[0], r.kind() as u8, r.revision(), 1, &text)
        });
        let mut bytes = snapshot(&rows.collect::<Vec<_>>());
        bytes[0] = 0;
        State::decode(&bytes)
    };
    assert!(on.becomes(&spaced(3)?, ChangePreference));
    assert!(!on.becomes(&spaced(5)?, ChangePreference));

    let other = State::empty(false);
    assert!(empty.becomes(&other, Recover) && !empty.becomes(&other, Compact));
    assert!(on.becomes(&on, Recover) && !on.becomes(&other, Recover));
    assert!(!empty.becomes(&on, Recover));
    Ok(())
}

fn read_snippet(text: &str) -> Result<State> {
    State::decode(&snapshot(&[row(7, 8, 1, 1, text.as_bytes())]))
}

#[test]
fn values_are_read_strictly() {
    assert!(read_snippet(SNIPPET).is_ok());
    assert!(read_snippet(&SNIPPET.replace(':', " : ")).is_ok());
    for (from, to) in [
        (r#","package":"""#, ""),
        (r#""package":"""#, r#""package":null"#),
        (r#""package":"""#, r#""package":"","package":"""#),
        // The same name, written differently.
        (r#""package":"""#, r#""package":"","pack\u0061ge":"""#),
        ("07070707-0707", "070707070707"),
        ("070707070707\"", "070707070708\""),
        ("}", "} "),
        ("}", "}}"),
        ("{", "\u{feff}{"),
        ("{", "[{"),
        ("echo", "\n"),
        ("echo", r"\x"),
        ("echo", r"\u00e"),
        ("echo", r"\u+123"),
        ("echo", r"\ud800"),
        ("echo", r"\ud800\ud800"),
        ("echo", r"\udc00"),
        (r#"\n"}"#, r#"\"}"#),
        (r#""package":"""#, r#""package":"",,"#),
    ] {
        let text = SNIPPET.replacen(from, to, 1);
        assert_ne!(text, SNIPPET);
        // Space after the value is valid JSON.
        let allowed = to == "} ";
        assert_eq!(read_snippet(&text).is_ok(), allowed, "{text}");
    }
    // Serde takes lists for records, which would allow a second form.
    let list = r#"["07070707-0707-0707-0707-070707070707","","",""]"#;
    fails(read_snippet(list), Error::Unusable);

    // An update can help here, wherever the new field is.
    for (from, to) in [
        ("{", r#"{"color":"red","#),
        ("}", r#","color":"red"}"#),
        (r#""echo hi\n"}"#, r#"{},"color":-5}"#),
    ] {
        fails(read_snippet(&SNIPPET.replacen(from, to, 1)), Error::Newer);
    }
    let forward = concat!(
        r#"{"id":"07070707-0707-0707-0707-070707070707","label":"","#,
        r#""host":"06060606-0606-0606-0606-060606060606","kind":"quic","bind_address":"","#,
        r#""bind_port":1,"target_address":"","target_port":1}"#,
    );
    let host = host(6, settings()).encode().expect("host");
    let decode = |value: &str| {
        let rows = [row(6, 1, 1, 1, &host), row(7, 7, 1, 1, value.as_bytes())];
        State::decode(&snapshot(&rows))
    };
    fails(decode(forward), Error::Newer);
    let local = forward.replace("quic", "local");
    assert!(decode(&local).is_ok());
    let object = forward.replace(r#""quic""#, r#"{"local":null}"#);
    fails(decode(&object), Error::Unusable);
    for port in ["1.0", "1e0", "-0", "01", "+1", "65536", "-1", "\"1\""] {
        let text = local.replace(r#""bind_port":1"#, &format!(r#""bind_port":{port}"#));
        fails(decode(&text), Error::Unusable);
    }
}

#[test]
fn escapes_stand_for_their_characters() -> Result<()> {
    let text = r#"\"\\\/\b\f\n\r\t\u00e9\ud83d\ude00é\u0000"#;
    let state = read_snippet(&SNIPPET.replace("echo hi\\n", text))?;
    let Some(Value::Snippet(snippet)) = state.row(id(7)).and_then(Row::value) else {
        panic!("a snippet");
    };
    let expected = "\"\\/\u{8}\u{c}\n\r\t\u{e9}\u{1f600}\u{e9}\0";
    assert_eq!(snippet.script, expected);
    // Written again, others read the same.
    let again = put(&State::empty(true), [Value::Snippet(snippet.clone())])?;
    assert!(again.row(id(7)).and_then(Row::value) == state.row(id(7)).and_then(Row::value));

    let last = read_snippet(&SNIPPET.replace("echo", r"\udbff\udfff"))?;
    assert!(last.row(id(7)).is_some());
    for bad in [
        r"\ud83d",
        r"\ude00",
        r"\ud83dx",
        r"\ud83d\n",
        r"\ud83d\u0041",
        r"\ud83d\ud83d",
        r"\u+123",
    ] {
        fails(read_snippet(&SNIPPET.replace("echo", bad)), Error::Unusable);
    }
    Ok(())
}

#[test]
fn nesting_and_size_have_limits() {
    let nested = |depth: usize| {
        let deep = "[".repeat(depth - 1) + &"]".repeat(depth - 1);
        SNIPPET.replacen('{', &format!(r#"{{"new":{deep},"#), 1)
    };
    fails(read_snippet(&nested(16)), Error::Newer);
    fails(read_snippet(&nested(17)), Error::Unusable);
    // The object, its four fields and the list are parts too.
    let long = |parts: usize| {
        let list = vec!["0"; parts - 6].join(",");
        SNIPPET.replacen('{', &format!(r#"{{"new":[{list}],"#), 1)
    };
    fails(read_snippet(&long(65_536)), Error::Newer);
    fails(read_snippet(&long(65_537)), Error::Unusable);

    let sized = |size: usize| {
        let text = "x".repeat(size - SNIPPET.len());
        SNIPPET.replace("echo", &format!("echo{text}"))
    };
    assert!(read_snippet(&sized(MAX_VALUE)).is_ok());
    fails(read_snippet(&sized(MAX_VALUE + 1)), Error::Unusable);

    // Nothing is written that others could not read.
    let tagged = |count: usize| {
        let Value::Host(mut host) = host(1, settings()) else {
            panic!("a host");
        };
        host.tags = vec![String::new(); count];
        State::empty(true).edit(id(1), Some(Value::Host(host)))
    };
    // The host, its other seven fields and the ten settings.
    let most = 65_536 - 19;
    let edit = tagged(most).expect("fits");
    assert!(decode_changes(&encode_changes(&[edit]).expect("batch")).is_ok());
    fails(tagged(most + 1), Error::Framing);
}

#[test]
fn malformed_lists_are_refused() -> Result<()> {
    let good = row(7, 8, 1, 1, SNIPPET.as_bytes());
    let gone = |n| row(n, 8, 2, 2, b"");
    assert!(State::decode(&snapshot(&[gone(6), good.clone(), gone(8)])).is_ok());
    for rows in [
        vec![gone(8), gone(6)],
        vec![gone(6), gone(6)],
        vec![gone(0)],
        vec![row(6, 8, 1, 2, b"")],
        vec![row(6, 8, 2, 2, b"x")],
        vec![row(7, 8, 0, 1, SNIPPET.as_bytes())],
        vec![row(6, 8, 1, 1, SNIPPET.as_bytes())],
    ] {
        fails(State::decode(&snapshot(&rows)), Error::Unusable);
    }
    for rows in [
        row(6, 10, 2, 2, b""),
        row(6, 0, 2, 2, b""),
        row(6, 8, 2, 3, b""),
    ] {
        fails(State::decode(&snapshot(&[rows])), Error::Newer);
    }
    let whole = snapshot(&[good]);
    for end in 0..whole.len() {
        fails(State::decode(&whole[..end]), Error::Unusable);
    }
    fails(State::decode(&[whole, vec![0]].concat()), Error::Unusable);
    fails(State::decode(&[2, 0, 0, 0, 0]), Error::Newer);
    fails(decode_changes(&[0; 4]), Error::Unusable);
    fails(encode_changes(&[]), Error::Framing);

    let empty = State::empty(true);
    let edit = |n| empty.edit(id(n), Some(group(n, None)));
    fails(encode_changes(&[edit(2)?, edit(1)?]), Error::Framing);
    fails(encode_changes(&[edit(2)?, edit(2)?]), Error::Framing);
    let edits = (1..=129).map(edit).collect::<Result<Vec<_>>>()?;
    assert!(encode_changes(&edits[1..]).is_ok());
    fails(encode_changes(&edits), Error::Framing);

    // The same limits hold for edits that did not come from a batch.
    fails(empty.apply(edits), Error::Unusable);
    fails(empty.apply(Vec::new()), Error::Unusable);
    fails(empty.apply(vec![edit(2)?, edit(1)?]), Error::Unusable);
    let deleted = put(&empty, [group(1, None)])?.edit(id(1), None)?;
    fails(empty.apply(vec![edit(1)?, deleted]), Error::Unusable);
    Ok(())
}

#[test]
fn a_state_must_fit_into_a_snapshot() -> Result<()> {
    let snippet = |n: u16| {
        let mut bytes = [1; 16];
        bytes[..2].copy_from_slice(&n.to_be_bytes());
        let id = Id::new(bytes)?;
        let value = Value::Snippet(Snippet {
            id: Reference(id),
            label: String::new(),
            package: String::new(),
            script: "x".repeat(MAX_VALUE - 200),
        });
        Ok::<_, Error>((id, value))
    };
    let mut state = State::empty(true);
    for n in 0..15 {
        let (id, value) = snippet(n)?;
        state = state.apply(vec![state.edit(id, Some(value))?])?;
    }
    assert!(state.encode().is_ok());
    let (id, value) = snippet(15)?;
    let edit = state.edit(id, Some(value))?;
    fails(state.apply(vec![edit]), Error::Unusable);
    Ok(())
}

#[test]
fn revisions_end() -> Result<()> {
    let text = SNIPPET.as_bytes();
    let state = State::decode(&snapshot(&[row(7, 8, MAX_COUNTER, 1, text)]))?;
    fails(state.edit(id(7), None), Error::Framing);
    Ok(())
}

#[test]
fn trusted_host_keys_have_one_form() {
    let add = |address: &str, port, key: &str| {
        let result = State::empty(true).edit(id(9), Some(known(address, port, key)));
        result.is_ok()
    };
    for good in ["example.org", "10.0.0.1", "::1", "xn--bcher-kva.de"] {
        assert!(add(good, 22, KEY), "{good}");
    }
    for bad in [
        "",
        "Example.org",
        "*.example.org",
        "!example.org",
        "|1|abc|def",
        "example.org:22",
        "[::1]",
        "[::1]:22",
        "0:0::1",
        "a,b",
        "a b",
        "a/b",
        "u@a",
        "bücher.de",
    ] {
        assert!(!add(bad, 22, KEY), "{bad}");
    }
    assert!(!add("a", 0, KEY));
    for bad in [
        format!("{KEY} comment"),
        format!("{KEY} "),
        KEY.replace("ssh-ed25519 ", "ssh-rsa "),
        KEY.replace(' ', "  "),
        KEY.replacen("AAAA", "AAA", 1),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5".into(),
        "ssh-ed25519".into(),
        String::new(),
    ] {
        assert!(!add("a", 22, &bad), "{bad}");
    }

    let encoded = |parts: &[&[u8]]| {
        let mut blob = Vec::new();
        for part in parts {
            blob.extend(u32::try_from(part.len()).expect("short").to_be_bytes());
            blob.extend(*part);
        }
        format!(
            "{} {}",
            String::from_utf8_lossy(parts[0]),
            STANDARD.encode(blob)
        )
    };
    let point = |size: usize| [vec![4], vec![1; 2 * size]].concat();
    for (good, parts) in [
        (true, vec![b"ssh-ed25519".as_slice(), &[1; 32]]),
        (false, vec![b"ssh-ed25519", &[1; 31]]),
        (false, vec![b"ssh-ed25519", b""]),
        (
            false,
            vec![b"ssh-ed25519", &[1; 32], b"ssh-ed25519", &[1; 32]],
        ),
        (true, vec![b"ssh-rsa", &[1, 0, 1], &[0, 0x80, 1]]),
        (false, vec![b"ssh-rsa", &[1, 0, 1], &[0x80, 1]]),
        (false, vec![b"ssh-rsa", &[1, 0, 1], &[0, 0x7f, 1]]),
        (false, vec![b"ssh-rsa", &[1, 0, 1]]),
        (true, vec![b"ecdsa-sha2-nistp256", b"nistp256", &point(32)]),
        (true, vec![b"ecdsa-sha2-nistp384", b"nistp384", &point(48)]),
        (true, vec![b"ecdsa-sha2-nistp521", b"nistp521", &point(66)]),
        (false, vec![b"ecdsa-sha2-nistp256", b"nistp384", &point(48)]),
        (false, vec![b"ecdsa-sha2-nistp256", b"nistp256", &point(31)]),
    ] {
        assert_eq!(add("a", 22, &encoded(&parts)), good, "{parts:?}");
    }

    // No version can know a name like this one.
    let value = known("a", 22, &encoded(&[b"ssh-\nmldsa-65", &[1; 32]]));
    let value = value.encode().expect("text");
    fails(
        State::decode(&snapshot(&[row(9, 5, 1, 1, &value)])),
        Error::Unusable,
    );
    // A newer version can know this one.
    let value = known("a", 22, &encoded(&[b"ssh-mldsa-65", &[1; 32]]));
    let value = value.encode().expect("text");
    fails(
        State::decode(&snapshot(&[row(9, 5, 1, 1, &value)])),
        Error::Newer,
    );
}
