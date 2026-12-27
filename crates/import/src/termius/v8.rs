//! Decodes values stored by JavaScript in V8's structured clone format.

use std::collections::HashMap;

use super::leveldb::Reader;

/// Objects can nest; anything deeper than this is not real data.
const MAX_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Value {
    /// `undefined`, `null`, and everything an import has no use for.
    Nothing,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Value>),
    Object(HashMap<String, Value>),
}

/// Decodes one IndexedDB value. Returns `None` for unknown or damaged data.
pub(super) fn decode(bytes: &[u8], left: &mut Option<usize>) -> Option<Value> {
    // Chromium wraps large values once.
    let inner;
    let bytes = if let [0xff, 0x11, 2, compressed @ ..] = bytes {
        let size = snap::raw::decompress_len(compressed).ok()?;
        if size > 64 * 1024 * 1024 {
            return None;
        }
        charge(left, size)?;
        inner = snap::raw::Decoder::new().decompress_vec(compressed).ok()?;
        &inner
    } else {
        charge(left, bytes.len())?;
        bytes
    };
    let mut r = Reader(bytes);
    // Two headers can follow each other: Blink's, then V8's.
    while r.0.first() == Some(&0xff) {
        r.byte();
        r.varint()?;
        if r.0.first() == Some(&0xfe) {
            r.take(1 + 8 + 4)?;
        }
    }
    value(&mut r, 0, left)
}

fn charge(left: &mut Option<usize>, size: usize) -> Option<()> {
    *left = (*left)?.checked_sub(size);
    left.map(|_| ())
}

fn value(r: &mut Reader<'_>, depth: usize, left: &mut Option<usize>) -> Option<Value> {
    // A one-byte tag can allocate a whole array element.
    charge(left, size_of::<Value>())?;
    if depth > MAX_DEPTH {
        return None;
    }
    let mut tag = r.byte()?;
    // Padding that aligns two-byte strings.
    while tag == 0 {
        tag = r.byte()?;
    }
    Some(match tag {
        b'_' | b'0' | b'-' => Value::Nothing,
        b'T' | b'y' => Value::Bool(true),
        b'F' | b'x' => Value::Bool(false),
        b'I' => {
            let n = r.varint()?;
            Value::Number(((n >> 1) as i64 ^ -((n & 1) as i64)) as f64)
        }
        b'U' => Value::Number(r.varint()? as f64),
        b'N' | b'n' => Value::Number(f64::from_le_bytes(r.array()?)),
        b'D' => {
            r.take(8)?;
            Value::Nothing
        }
        b'Z' | b'z' => {
            let bits = r.length()?;
            r.take(bits >> 1)?;
            Value::Nothing
        }
        b's' => value(r, depth + 1, left)?,
        b'"' => {
            let len = r.length()?;
            Value::Text(r.take(len)?.iter().map(|b| char::from(*b)).collect())
        }
        b'c' => {
            let len = r.length()?;
            let (units, _) = r.take(len)?.as_chunks();
            let units = units.iter().map(|u| u16::from_le_bytes(*u));
            Value::Text(
                char::decode_utf16(units)
                    .map(|c| c.unwrap_or('\u{fffd}'))
                    .collect(),
            )
        }
        b'S' => {
            let len = r.length()?;
            Value::Text(String::from_utf8_lossy(r.take(len)?).into_owned())
        }
        // A second mention of an object that was already decoded.
        b'^' => {
            r.varint()?;
            Value::Nothing
        }
        b'o' => {
            let object = properties(r, b'{', depth, left)?;
            r.varint()?;
            Value::Object(object)
        }
        b'A' => {
            let len = r.length()?;
            // Every element takes at least a byte, so this also limits the allocation.
            if len > r.0.len() {
                return None;
            }
            let list = (0..len)
                .map(|_| value(r, depth + 1, left))
                .collect::<Option<_>>()?;
            properties(r, b'$', depth, left)?;
            r.varint()?;
            r.varint()?;
            Value::List(list)
        }
        b'a' => {
            r.varint()?;
            let object = properties(r, b'@', depth, left)?;
            r.varint()?;
            r.varint()?;
            Value::List(object.into_values().collect())
        }
        b';' => {
            while r.0.first()? != &b':' {
                value(r, depth + 1, left)?;
            }
            r.take(1)?;
            r.varint()?;
            Value::Nothing
        }
        b'\'' => {
            while r.0.first()? != &b',' {
                value(r, depth + 1, left)?;
            }
            r.take(1)?;
            r.varint()?;
            Value::Nothing
        }
        b'B' => {
            let len = r.length()?;
            r.take(len)?;
            // A view describing how the buffer is used can follow.
            if r.0.first() == Some(&b'V') {
                r.take(2)?;
                for _ in 0..3 {
                    r.varint()?;
                }
            }
            Value::Nothing
        }
        _ => return None,
    })
}

fn properties(
    r: &mut Reader<'_>,
    end: u8,
    depth: usize,
    left: &mut Option<usize>,
) -> Option<HashMap<String, Value>> {
    let mut object = HashMap::new();
    while r.0.first()? != &end {
        let name = match value(r, depth + 1, left)? {
            Value::Text(name) => name,
            Value::Number(index) => index.to_string(),
            _ => return None,
        };
        object.insert(name, value(r, depth + 1, left)?);
    }
    r.take(1)?;
    Some(object)
}

/// Encodes values for tests.
#[cfg(test)]
pub(super) mod testing {
    use super::super::leveldb::testing::varint;
    use super::*;

    pub fn encode(value: &Value) -> Vec<u8> {
        let mut out = vec![0xff, 0x15, 0xfe];
        out.extend([0; 12]);
        out.extend([0xff, 0x0f]);
        write(value, &mut out);
        out
    }

    fn write(value: &Value, out: &mut Vec<u8>) {
        match value {
            Value::Nothing => out.push(b'_'),
            Value::Bool(b) => out.push(if *b { b'T' } else { b'F' }),
            Value::Number(n) if n.fract() == 0. && *n >= 0. && *n < 1e9 => {
                out.push(b'I');
                out.extend(varint(*n as u64 * 2));
            }
            Value::Number(n) => {
                out.push(b'N');
                out.extend(n.to_le_bytes());
            }
            Value::Text(text) if text.is_ascii() => {
                out.push(b'"');
                out.extend(varint(text.len() as u64));
                out.extend(text.bytes());
            }
            Value::Text(text) => {
                let units: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
                out.extend([0, b'c']);
                out.extend(varint(units.len() as u64));
                out.extend(units);
            }
            Value::List(list) => {
                out.push(b'A');
                out.extend(varint(list.len() as u64));
                list.iter().for_each(|v| write(v, out));
                out.extend([b'$', 0]);
                out.extend(varint(list.len() as u64));
            }
            Value::Object(object) => {
                out.push(b'o');
                for (name, value) in object {
                    write(&Value::Text(name.clone()), out);
                    write(value, out);
                }
                out.push(b'{');
                out.extend(varint(object.len() as u64));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_values_are_unwrapped_once_and_share_a_budget() {
        let wrap = |bytes: &[u8]| {
            let mut out = vec![0xff, 0x11, 2];
            out.extend(
                snap::raw::Encoder::new()
                    .compress_vec(bytes)
                    .expect("compress"),
            );
            out
        };
        let data = wrap(b"T");
        assert_eq!(decode(&wrap(&data)), None);
        let mut left = Some(size_of::<Value>() + 1);
        assert_eq!(super::decode(&data, &mut left), Some(Value::Bool(true)));
        assert_eq!(super::decode(&data, &mut left), None);
        assert!(left.is_none());
    }

    fn decode(bytes: &[u8]) -> Option<Value> {
        super::decode(bytes, &mut Some(usize::MAX))
    }

    #[test]
    fn values_round_trip() {
        let object = Value::Object(HashMap::from([
            ("text".into(), Value::Text("sunucu".into())),
            ("wide".into(), Value::Text("ğüşİ 世界".into())),
            ("number".into(), Value::Number(22.)),
            ("negative".into(), Value::Number(-1.5)),
            ("flag".into(), Value::Bool(true)),
            ("missing".into(), Value::Nothing),
            (
                "list".into(),
                Value::List(vec![Value::Number(1.), Value::Object(HashMap::new())]),
            ),
        ]));
        let bytes = testing::encode(&object);
        assert_eq!(decode(&bytes), Some(object));

        let mut wrapped = vec![0xff, 0x11, 2];
        wrapped.extend(
            snap::raw::Encoder::new()
                .compress_vec(&bytes)
                .expect("compressed"),
        );
        assert_eq!(decode(&wrapped), decode(&bytes));
    }

    #[test]
    fn damaged_data_is_refused_without_panicking() {
        let bytes = testing::encode(&Value::List(vec![Value::Text("abc".into()); 3]));
        for len in 0..bytes.len() {
            assert_eq!(decode(&bytes[..len]), None);
        }
        assert_eq!(decode(b"\xff\x0fA\xff\xff\xff\xff\x7f"), None);
        assert_eq!(
            decode(&[b"\xff\x0f".as_slice(), &b"A\x01".repeat(5000)].concat()),
            None
        );
    }
}
