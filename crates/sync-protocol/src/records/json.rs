//! A strict reader for values. A general one would let through duplicate names, floats and
//! lists in place of objects, and would leave copies of escaped passwords in freed memory.
use std::collections::BTreeSet;
use std::fmt;

use serde::de::value::{MapDeserializer, SeqDeserializer, StrDeserializer};
use serde::de::{Deserialize, Deserializer, Error as _, IntoDeserializer, Visitor};
use serde::forward_to_deserialize_any;
use zeroize::Zeroizing;

use crate::{Error, Result};

const MAX_DEPTH: usize = 16;
const MAX_NODES: usize = 65_536;

type Text = Zeroizing<String>;

pub(super) enum Json {
    Null,
    Bool(bool),
    /// `None` for negative ones, which no field allows.
    Integer(Option<u64>),
    Text(Text),
    List(Vec<Json>),
    Object(Vec<(Text, Json)>),
}

pub(super) fn parse(bytes: &[u8]) -> Result<Json> {
    let mut input = Input {
        rest: std::str::from_utf8(bytes).map_err(|_| Error::Unusable)?,
        nodes: 0,
    };
    let json = input.value(1)?;
    input.skip_space();
    if input.rest.is_empty() {
        Ok(json)
    } else {
        Err(Error::Unusable)
    }
}

struct Input<'a> {
    rest: &'a str,
    nodes: usize,
}

impl<'a> Input<'a> {
    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    /// Skips space and then this text, if it is there.
    fn eat(&mut self, text: &str) -> bool {
        self.skip_space();
        let rest = self.rest.strip_prefix(text);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn expect(&mut self, text: &str) -> Result<()> {
        self.eat(text).then_some(()).ok_or(Error::Unusable)
    }

    fn take(&mut self, len: usize) -> Result<&'a str> {
        let (taken, rest) = self.rest.split_at_checked(len).ok_or(Error::Unusable)?;
        self.rest = rest;
        Ok(taken)
    }

    fn value(&mut self, depth: usize) -> Result<Json> {
        self.nodes += 1;
        if self.nodes > MAX_NODES {
            return Err(Error::Unusable);
        }
        self.skip_space();
        Ok(match self.rest.as_bytes().first() {
            Some(b'{' | b'[') if depth > MAX_DEPTH => return Err(Error::Unusable),
            Some(b'{') => self.object(depth)?,
            Some(b'[') => self.list(depth)?,
            Some(b'"') => Json::Text(self.text()?),
            Some(b'-' | b'0'..=b'9') => self.integer()?,
            _ if self.eat("null") => Json::Null,
            _ if self.eat("true") => Json::Bool(true),
            _ => {
                self.expect("false")?;
                Json::Bool(false)
            }
        })
    }

    fn object(&mut self, depth: usize) -> Result<Json> {
        self.expect("{")?;
        let mut fields = Vec::new();
        if !self.eat("}") {
            loop {
                self.skip_space();
                let name = self.text()?;
                self.expect(":")?;
                fields.push((name, self.value(depth + 1)?));
                if !self.eat(",") {
                    break;
                }
            }
            self.expect("}")?;
        }
        let mut names = BTreeSet::new();
        if !fields.iter().all(|(name, _)| names.insert(name.as_str())) {
            return Err(Error::Unusable);
        }
        Ok(Json::Object(fields))
    }

    fn list(&mut self, depth: usize) -> Result<Json> {
        self.expect("[")?;
        let mut items = Vec::new();
        if !self.eat("]") {
            loop {
                items.push(self.value(depth + 1)?);
                if !self.eat(",") {
                    break;
                }
            }
            self.expect("]")?;
        }
        Ok(Json::List(items))
    }

    /// No fraction or exponent: what follows would not fit into the text around it.
    fn integer(&mut self) -> Result<Json> {
        let negative = self.eat("-");
        let end = self.rest.find(|c: char| !c.is_ascii_digit());
        let digits = self.take(end.unwrap_or(self.rest.len()))?;
        if digits.is_empty() || (digits.starts_with('0') && (negative || digits != "0")) {
            return Err(Error::Unusable);
        }
        let number = digits.parse().map_err(|_| Error::Unusable)?;
        Ok(Json::Integer((!negative).then_some(number)))
    }

    fn text(&mut self) -> Result<Text> {
        self.rest = self.rest.strip_prefix('"').ok_or(Error::Unusable)?;
        let mut escaped = false;
        let end = self.rest.bytes().position(|byte| {
            let ends = byte == b'"' && !escaped;
            escaped = byte == b'\\' && !escaped;
            ends
        });
        let mut inner = Input {
            rest: self.take(end.ok_or(Error::Unusable)?)?,
            nodes: 0,
        };
        self.take(1)?;
        // An escape is never shorter than what it stands for, so this does not grow.
        let mut text = Zeroizing::new(String::with_capacity(inner.rest.len()));
        while !inner.rest.is_empty() {
            let end = inner.rest.find(|c| c == '\\' || c < ' ');
            text.push_str(inner.take(end.unwrap_or(inner.rest.len()))?);
            if !inner.rest.is_empty() {
                text.push(inner.escape()?);
            }
        }
        Ok(text)
    }

    fn escape(&mut self) -> Result<char> {
        Ok(match self.take(2)? {
            "\\\"" => '"',
            "\\\\" => '\\',
            "\\/" => '/',
            "\\b" => '\u{8}',
            "\\f" => '\u{c}',
            "\\n" => '\n',
            "\\r" => '\r',
            "\\t" => '\t',
            "\\u" => {
                // Without a list, which would leave parts of a password in freed memory.
                let mut code = self.unit()?;
                if (0xd800..0xdc00).contains(&code) {
                    if self.take(2)? != "\\u" {
                        return Err(Error::Unusable);
                    }
                    let low = self.unit()?;
                    if !(0xdc00..0xe000).contains(&low) {
                        return Err(Error::Unusable);
                    }
                    code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                }
                char::from_u32(code).ok_or(Error::Unusable)?
            }
            _ => return Err(Error::Unusable),
        })
    }

    fn unit(&mut self) -> Result<u32> {
        let digits = self.take(4)?;
        if !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Error::Unusable);
        }
        u32::from_str_radix(digits, 16).map_err(|_| Error::Unusable)
    }
}

/// Why serde refused a value. Its text is dropped, because it can quote the content.
#[derive(Debug)]
pub(super) struct Refused(pub Error);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for Refused {}

impl serde::de::Error for Refused {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self(Error::Unusable)
    }

    fn unknown_field(_: &str, _: &'static [&'static str]) -> Self {
        Self(Error::Newer)
    }

    fn unknown_variant(_: &str, _: &'static [&'static str]) -> Self {
        Self(Error::Newer)
    }
}

pub(super) fn read<'de, T: Deserialize<'de>>(json: &'de Json) -> Result<T> {
    T::deserialize(json).map_err(|refused| refused.0)
}

impl<'de> IntoDeserializer<'de, Refused> for &'de Json {
    type Deserializer = Self;

    fn into_deserializer(self) -> Self {
        self
    }
}

impl<'de> Deserializer<'de> for &'de Json {
    type Error = Refused;

    fn deserialize_any<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Refused> {
        match self {
            Json::Null => visitor.visit_unit(),
            Json::Bool(value) => visitor.visit_bool(*value),
            Json::Integer(Some(value)) => visitor.visit_u64(*value),
            Json::Integer(None) => Err(Refused(Error::Unusable)),
            Json::Text(text) => visitor.visit_str(text),
            Json::List(items) => {
                let mut items = SeqDeserializer::new(items.iter());
                let value = visitor.visit_seq(&mut items)?;
                items.end()?;
                Ok(value)
            }
            Json::Object(fields) => {
                let fields = fields.iter().map(|(name, value)| (name.as_str(), value));
                let mut fields = MapDeserializer::new(fields);
                let value = visitor.visit_map(&mut fields)?;
                fields.end()?;
                Ok(value)
            }
        }
    }

    fn deserialize_option<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, Refused> {
        match self {
            Json::Null => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        known: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Refused> {
        let Json::Object(fields) = self else {
            return Err(Refused(Error::Unusable));
        };
        // Before the values, so that a new field here is always seen as one.
        let unknown = |(name, _): &&(Text, Json)| !known.contains(&name.as_str());
        if let Some((name, _)) = fields.iter().find(unknown) {
            return Err(Refused::unknown_field(name, known));
        }
        self.deserialize_any(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, Refused> {
        match self {
            Json::Text(text) => visitor.visit_enum(StrDeserializer::new(text)),
            _ => Err(Refused(Error::Unusable)),
        }
    }

    forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf
        unit unit_struct newtype_struct seq tuple tuple_struct map identifier ignored_any
    }
}
