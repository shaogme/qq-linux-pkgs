use std::{
    collections::BTreeSet,
    fmt::{Formatter, Result as FmtResult},
};

use serde::{
    Deserializer,
    de::{DeserializeSeed, Error as _, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Deserializer as JsonDeserializer, Error as JsonError};

struct DuplicateVisitor;

struct DuplicateSeed;

pub(super) struct DuplicateKeyGuard;

impl DuplicateKeyGuard {
    pub(super) fn validate(bytes: &[u8]) -> Result<(), JsonError> {
        let mut deserializer = JsonDeserializer::from_slice(bytes);
        Deserializer::deserialize_any(&mut deserializer, DuplicateVisitor)?;
        deserializer.end()
    }
}

impl<'de> Visitor<'de> for DuplicateVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut keys = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(A::Error::custom("duplicate JSON object key"));
            }
            map.next_value_seed(DuplicateSeed)?;
        }
        Ok(())
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence.next_element_seed(DuplicateSeed)?.is_some() {}
        Ok(())
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }
}

impl<'de> DeserializeSeed<'de> for DuplicateSeed {
    type Value = ();

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(DuplicateVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::DuplicateKeyGuard;

    #[test]
    fn rejects_duplicate_keys_at_every_object_depth() {
        assert!(
            DuplicateKeyGuard::validate(br#"{"Linux":{"version":"3.2.1","version":"3.2.2"}}"#)
                .is_err()
        );
        assert!(DuplicateKeyGuard::validate(br#"{"Linux":{"version":"3.2.1"}}"#).is_ok());
        assert!(DuplicateKeyGuard::validate(br#"[1,{"x":true,"y":[null]}]"#).is_ok());
    }
}
