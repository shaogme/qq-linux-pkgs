use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::from_utf8,
};

use hex::encode;
use qq_release_core::ProbeRecordType;
use sha2::{Digest, Sha256};

#[cfg(test)]
use std::collections::BTreeMap;

pub(super) const DNS_HEADER_BYTES: usize = 12;
const MAX_DNS_RECORDS: usize = 1024;
const MAX_NAME_BYTES: usize = 255;
const MAX_POINTER_DEPTH: usize = 16;
const DNS_CLASS_IN: u16 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WireError {
    Malformed,
    UnexpectedResponse,
    Truncated,
    ServerFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WireRecord {
    pub(super) id: String,
    pub(super) owner: String,
    pub(super) section: String,
    pub(super) record_type: u16,
    pub(super) class: u16,
    pub(super) data: String,
    pub(super) ttl: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WireMessage {
    pub(super) id: u16,
    pub(super) flags: u16,
    pub(super) rcode: u8,
    pub(super) records: Vec<WireRecord>,
}

pub(super) struct DnsWire;

impl DnsWire {
    pub(super) fn query(
        hostname: &str,
        record_type: ProbeRecordType,
    ) -> Result<Vec<u8>, WireError> {
        let name = Self::canonical_name(hostname).ok_or(WireError::Malformed)?;
        let mut message = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            let label = label.as_bytes();
            if label.is_empty() || label.len() > 63 {
                return Err(WireError::Malformed);
            }
            message.push(label.len() as u8);
            message.extend_from_slice(label);
        }
        message.push(0);
        message.extend_from_slice(&record_type.number().to_be_bytes());
        message.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
        Ok(message)
    }

    pub(super) fn response(
        packet: &[u8],
        expected_name: &str,
        expected_type: ProbeRecordType,
    ) -> Result<WireMessage, WireError> {
        if packet.len() < DNS_HEADER_BYTES || packet.len() > u16::MAX as usize {
            return Err(WireError::Malformed);
        }
        let id = Self::read_u16(packet, 0)?;
        let flags = Self::read_u16(packet, 2)?;
        let question_count = usize::from(Self::read_u16(packet, 4)?);
        let answer_count = usize::from(Self::read_u16(packet, 6)?);
        let authority_count = usize::from(Self::read_u16(packet, 8)?);
        let additional_count = usize::from(Self::read_u16(packet, 10)?);
        let record_count = answer_count + authority_count + additional_count;
        if id != 0
            || flags & 0x8000 == 0
            || flags & 0x7800 != 0
            || flags & 0x0200 != 0
            || flags & 0x0100 == 0
            || flags & 0x0080 == 0
            || flags & 0x0040 != 0
            || question_count != 1
            || record_count > MAX_DNS_RECORDS
        {
            return Err(if flags & 0x0200 != 0 {
                WireError::Truncated
            } else {
                WireError::UnexpectedResponse
            });
        }
        let mut cursor = DNS_HEADER_BYTES;
        let question_name = Self::decode_name(packet, &mut cursor)?;
        let question_type = Self::read_u16(packet, cursor)?;
        cursor += 2;
        let question_class = Self::read_u16(packet, cursor)?;
        cursor += 2;
        let expected_name = Self::canonical_name(expected_name).ok_or(WireError::Malformed)?;
        if question_name != expected_name
            || question_type != expected_type.number()
            || question_class != DNS_CLASS_IN
        {
            return Err(WireError::UnexpectedResponse);
        }
        let rcode = (flags & 0x000f) as u8;
        if rcode == 2 {
            return Err(WireError::ServerFailure);
        }
        if rcode != 0 && rcode != 3 {
            return Err(WireError::UnexpectedResponse);
        }
        let mut records = Vec::with_capacity(record_count);
        Self::read_section(packet, &mut cursor, answer_count, "answer", &mut records)?;
        Self::read_section(
            packet,
            &mut cursor,
            authority_count,
            "authority",
            &mut records,
        )?;
        Self::read_section(
            packet,
            &mut cursor,
            additional_count,
            "additional",
            &mut records,
        )?;
        if cursor != packet.len() {
            return Err(WireError::Malformed);
        }
        Ok(WireMessage {
            id,
            flags,
            rcode,
            records,
        })
    }

    #[cfg(test)]
    pub(super) fn test_reply_for_hosts(
        query: &[u8],
        ipv4_by_host: &BTreeMap<String, Ipv4Addr>,
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        empty_answer_names: &[&str],
    ) -> Option<Vec<u8>> {
        if query.len() < DNS_HEADER_BYTES || Self::read_u16(query, 4).ok()? != 1 {
            return None;
        }
        let mut cursor = DNS_HEADER_BYTES;
        let query_name = Self::decode_name(query, &mut cursor).ok()?;
        let omit_address = empty_answer_names.contains(&query_name.as_str());
        let ipv4 = ipv4_by_host.get(&query_name).copied().or(ipv4);
        let record_type = Self::read_u16(query, cursor).ok()?;
        cursor += 4;
        if cursor != query.len() {
            return None;
        }
        let mut response = query.to_vec();
        response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        response[6..8].copy_from_slice(&0_u16.to_be_bytes());
        let mut answer = Vec::new();
        match record_type {
            1 if !omit_address && ipv4.is_some() => {
                answer.extend_from_slice(&[0xc0, 0x0c]);
                answer.extend_from_slice(&1_u16.to_be_bytes());
                answer.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                answer.extend_from_slice(&60_u32.to_be_bytes());
                answer.extend_from_slice(&4_u16.to_be_bytes());
                answer.extend_from_slice(&ipv4?.octets());
            }
            28 if !omit_address && ipv6.is_some() => {
                answer.extend_from_slice(&[0xc0, 0x0c]);
                answer.extend_from_slice(&28_u16.to_be_bytes());
                answer.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                answer.extend_from_slice(&60_u32.to_be_bytes());
                answer.extend_from_slice(&16_u16.to_be_bytes());
                answer.extend_from_slice(&ipv6?.octets());
            }
            _ => {}
        }
        let answer_count: u16 = if answer.is_empty() { 0 } else { 1 };
        response[6..8].copy_from_slice(&answer_count.to_be_bytes());
        response.extend_from_slice(&answer);
        Some(response)
    }

    fn read_section(
        packet: &[u8],
        cursor: &mut usize,
        count: usize,
        section: &str,
        records: &mut Vec<WireRecord>,
    ) -> Result<(), WireError> {
        for index in 0..count {
            let owner = Self::decode_name(packet, cursor)?;
            let record_type = Self::read_u16(packet, *cursor)?;
            *cursor += 2;
            let class = Self::read_u16(packet, *cursor)?;
            *cursor += 2;
            let ttl = Self::read_u32(packet, *cursor)?;
            *cursor += 4;
            let data_length = usize::from(Self::read_u16(packet, *cursor)?);
            *cursor += 2;
            let end = cursor
                .checked_add(data_length)
                .ok_or(WireError::Malformed)?;
            if end > packet.len() {
                return Err(WireError::Malformed);
            }
            let data = Self::record_data(packet, *cursor, end, record_type)?;
            *cursor = end;
            let identity =
                format!("{section}\n{index}\n{owner}\n{record_type}\n{class}\n{ttl}\n{data}");
            let id = encode(Sha256::digest(identity.as_bytes()));
            records.push(WireRecord {
                id,
                owner,
                section: section.to_owned(),
                record_type,
                class,
                data,
                ttl,
            });
        }
        Ok(())
    }

    fn record_data(
        packet: &[u8],
        start: usize,
        end: usize,
        record_type: u16,
    ) -> Result<String, WireError> {
        match record_type {
            1 if end - start == 4 => {
                let octets: [u8; 4] = packet[start..end]
                    .try_into()
                    .map_err(|_| WireError::Malformed)?;
                Ok(IpAddr::V4(Ipv4Addr::from(octets)).to_string())
            }
            28 if end - start == 16 => {
                let octets: [u8; 16] = packet[start..end]
                    .try_into()
                    .map_err(|_| WireError::Malformed)?;
                Ok(IpAddr::V6(Ipv6Addr::from(octets)).to_string())
            }
            1 | 28 => Err(WireError::Malformed),
            5 => {
                let mut cursor = start;
                let target = Self::decode_name(packet, &mut cursor)?;
                if cursor != end {
                    return Err(WireError::Malformed);
                }
                Ok(target)
            }
            _ => Ok(encode(&packet[start..end])),
        }
    }

    fn decode_name(packet: &[u8], cursor: &mut usize) -> Result<String, WireError> {
        let mut position = *cursor;
        let mut jumped = false;
        let mut pointer_targets = BTreeSet::new();
        let mut pointer_depth = 0;
        let mut encoded_length: usize = 1;
        let mut labels = Vec::new();
        loop {
            let length = *packet.get(position).ok_or(WireError::Malformed)?;
            if length & 0xc0 == 0xc0 {
                let low = *packet.get(position + 1).ok_or(WireError::Malformed)?;
                let target = (usize::from(length & 0x3f) << 8) | usize::from(low);
                if target >= position
                    || target >= packet.len()
                    || !pointer_targets.insert(target)
                    || pointer_depth >= MAX_POINTER_DEPTH
                {
                    return Err(WireError::Malformed);
                }
                if !jumped {
                    *cursor = position + 2;
                    jumped = true;
                }
                pointer_depth += 1;
                position = target;
                continue;
            }
            if length & 0xc0 != 0 {
                return Err(WireError::Malformed);
            }
            position += 1;
            if length == 0 {
                if !jumped {
                    *cursor = position;
                }
                break;
            }
            let label_length = usize::from(length);
            let end = position
                .checked_add(label_length)
                .ok_or(WireError::Malformed)?;
            let label = packet.get(position..end).ok_or(WireError::Malformed)?;
            let text = from_utf8(label).map_err(|_| WireError::Malformed)?;
            if !text.is_ascii()
                || text.is_empty()
                || text
                    .bytes()
                    .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-'))
            {
                return Err(WireError::Malformed);
            }
            encoded_length = encoded_length
                .checked_add(label_length + 1)
                .ok_or(WireError::Malformed)?;
            if encoded_length > MAX_NAME_BYTES {
                return Err(WireError::Malformed);
            }
            labels.push(text.to_ascii_lowercase());
            position = end;
        }
        let name = labels.join(".");
        if name.is_empty() || name.len() > MAX_NAME_BYTES - 2 {
            return Err(WireError::Malformed);
        }
        Ok(name)
    }

    fn canonical_name(value: &str) -> Option<String> {
        let name = value.strip_suffix('.').unwrap_or(value);
        if name.is_empty() || name.len() > MAX_NAME_BYTES - 2 || !name.is_ascii() {
            return None;
        }
        let valid = name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
        valid.then(|| name.to_ascii_lowercase())
    }

    fn read_u16(packet: &[u8], offset: usize) -> Result<u16, WireError> {
        let bytes = packet.get(offset..offset + 2).ok_or(WireError::Malformed)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(packet: &[u8], offset: usize) -> Result<u32, WireError> {
        let bytes = packet.get(offset..offset + 4).ok_or(WireError::Malformed)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use qq_release_core::ProbeRecordType;

    use super::{DNS_HEADER_BYTES, DnsWire, WireError};

    #[derive(Default)]
    struct Sections {
        answers: Vec<Vec<u8>>,
        authority: Vec<Vec<u8>>,
        additional: Vec<Vec<u8>>,
    }

    fn query(record_type: ProbeRecordType) -> Vec<u8> {
        DnsWire::query("EXAMPLE.TEST.", record_type).expect("valid query")
    }

    fn response_for(query: &[u8], flags: u16, sections: Sections) -> Vec<u8> {
        let mut question_end = DNS_HEADER_BYTES;
        DnsWire::decode_name(query, &mut question_end).expect("encoded question");
        question_end += 4;
        let mut packet = query[..question_end].to_vec();
        packet[2..4].copy_from_slice(&flags.to_be_bytes());
        packet[6..8].copy_from_slice(&(sections.answers.len() as u16).to_be_bytes());
        packet[8..10].copy_from_slice(&(sections.authority.len() as u16).to_be_bytes());
        packet[10..12].copy_from_slice(&(sections.additional.len() as u16).to_be_bytes());
        for section in [sections.answers, sections.authority, sections.additional] {
            for record in section {
                packet.extend_from_slice(&record);
            }
        }
        packet
    }

    fn resource_record(
        owner: &[u8],
        record_type: u16,
        class: u16,
        ttl: u32,
        data: &[u8],
    ) -> Vec<u8> {
        let mut record = owner.to_vec();
        record.extend_from_slice(&record_type.to_be_bytes());
        record.extend_from_slice(&class.to_be_bytes());
        record.extend_from_slice(&ttl.to_be_bytes());
        record.extend_from_slice(&(data.len() as u16).to_be_bytes());
        record.extend_from_slice(data);
        record
    }

    fn encoded_name(name: &str) -> Vec<u8> {
        let mut encoded = Vec::new();
        for label in name.split('.') {
            encoded.push(label.len() as u8);
            encoded.extend_from_slice(label.as_bytes());
        }
        encoded.push(0);
        encoded
    }

    #[test]
    fn query_uses_one_recursive_in_question_without_extra_records() {
        let packet = query(ProbeRecordType::A);

        assert_eq!(&packet[..4], &[0, 0, 1, 0]);
        assert_eq!(&packet[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
        let mut cursor = DNS_HEADER_BYTES;
        assert_eq!(
            DnsWire::decode_name(&packet, &mut cursor).expect("question name"),
            "example.test"
        );
        assert_eq!(&packet[cursor..cursor + 4], &[0, 1, 0, 1]);
    }

    #[test]
    fn parses_a_aaaa_cname_and_safe_unknown_records_across_sections() {
        let a_query = query(ProbeRecordType::A);
        let a_packet = response_for(
            &a_query,
            0x81b0,
            Sections {
                answers: vec![resource_record(&[0xc0, 0x0c], 1, 1, 60, &[8, 8, 8, 8])],
                authority: vec![resource_record(&[0xc0, 0x0c], 65000, 3, 30, &[1, 2])],
                additional: vec![resource_record(&[0xc0, 0x0c], 65001, 1, 30, &[3])],
            },
        );
        let a_message = DnsWire::response(&a_packet, "example.test", ProbeRecordType::A)
            .expect("valid A response");
        assert_eq!(a_message.records.len(), 3);
        assert_eq!(a_message.records[0].data, "8.8.8.8");
        assert_eq!(a_message.records[0].section, "answer");
        assert_eq!(a_message.records[1].data, "0102");
        assert_eq!(a_message.records[1].section, "authority");
        assert_eq!(a_message.records[2].data, "03");
        assert_eq!(a_message.records[2].section, "additional");

        let aaaa_query = query(ProbeRecordType::Aaaa);
        let ipv6 = "2606:4700:4700::1111"
            .parse::<Ipv6Addr>()
            .expect("valid IPv6");
        let aaaa_packet = response_for(
            &aaaa_query,
            0x8180,
            Sections {
                answers: vec![resource_record(&[0xc0, 0x0c], 28, 1, 90, &ipv6.octets())],
                ..Sections::default()
            },
        );
        let aaaa_message = DnsWire::response(&aaaa_packet, "example.test", ProbeRecordType::Aaaa)
            .expect("valid AAAA response");
        assert_eq!(aaaa_message.records[0].data, ipv6.to_string());

        let cname_packet = response_for(
            &a_query,
            0x8180,
            Sections {
                answers: vec![resource_record(
                    &[0xc0, 0x0c],
                    5,
                    1,
                    120,
                    &encoded_name("edge.test"),
                )],
                ..Sections::default()
            },
        );
        let cname_message = DnsWire::response(&cname_packet, "example.test", ProbeRecordType::A)
            .expect("valid CNAME answer in an A response");
        assert_eq!(cname_message.records[0].data, "edge.test");
    }

    #[test]
    fn accepts_nodata_and_nxdomain_but_classifies_server_failures() {
        let query = query(ProbeRecordType::A);
        let nodata = response_for(&query, 0x8180, Sections::default());
        assert_eq!(
            DnsWire::response(&nodata, "example.test", ProbeRecordType::A)
                .expect("valid NODATA")
                .rcode,
            0
        );
        let nxdomain = response_for(&query, 0x8183, Sections::default());
        assert_eq!(
            DnsWire::response(&nxdomain, "example.test", ProbeRecordType::A)
                .expect("valid NXDOMAIN")
                .rcode,
            3
        );
        let servfail = response_for(&query, 0x8182, Sections::default());
        assert_eq!(
            DnsWire::response(&servfail, "example.test", ProbeRecordType::A),
            Err(WireError::ServerFailure)
        );
        let refused = response_for(&query, 0x8185, Sections::default());
        assert_eq!(
            DnsWire::response(&refused, "example.test", ProbeRecordType::A),
            Err(WireError::UnexpectedResponse)
        );
    }

    #[test]
    fn rejects_invalid_flags_and_question_identity() {
        let query = query(ProbeRecordType::A);
        for flags in [
            0x0180,
            0x8980,
            0x8100,
            0x8180 & !0x0080,
            0x81c0,
            0x8380,
            0x8180 | 0x0040,
        ] {
            let packet = response_for(&query, flags, Sections::default());
            assert!(DnsWire::response(&packet, "example.test", ProbeRecordType::A).is_err());
        }

        let mut wrong_id = response_for(&query, 0x8180, Sections::default());
        wrong_id[1] = 1;
        assert!(DnsWire::response(&wrong_id, "example.test", ProbeRecordType::A).is_err());

        let mut wrong_name = response_for(&query, 0x8180, Sections::default());
        wrong_name[13] = b'x';
        assert!(DnsWire::response(&wrong_name, "example.test", ProbeRecordType::A).is_err());

        let mut wrong_type = response_for(&query, 0x8180, Sections::default());
        let question_end = wrong_type.len();
        wrong_type[question_end - 4] = 0;
        wrong_type[question_end - 3] = 28;
        assert!(DnsWire::response(&wrong_type, "example.test", ProbeRecordType::A).is_err());

        let mut wrong_class = response_for(&query, 0x8180, Sections::default());
        let question_end = wrong_class.len();
        wrong_class[question_end - 2] = 0;
        wrong_class[question_end - 1] = 3;
        assert!(DnsWire::response(&wrong_class, "example.test", ProbeRecordType::A).is_err());
    }

    #[test]
    fn rejects_truncation_bad_lengths_trailing_bytes_and_excessive_records() {
        let query = query(ProbeRecordType::A);
        let valid_record = resource_record(&[0xc0, 0x0c], 1, 1, 60, &[8, 8, 8, 8]);
        let packet = response_for(
            &query,
            0x8380,
            Sections {
                answers: vec![valid_record],
                ..Sections::default()
            },
        );
        assert_eq!(
            DnsWire::response(&packet, "example.test", ProbeRecordType::A),
            Err(WireError::Truncated)
        );

        let mut truncated = response_for(&query, 0x8180, Sections::default());
        truncated.pop();
        assert!(DnsWire::response(&truncated, "example.test", ProbeRecordType::A).is_err());

        let mut trailing = response_for(&query, 0x8180, Sections::default());
        trailing.push(0);
        assert_eq!(
            DnsWire::response(&trailing, "example.test", ProbeRecordType::A),
            Err(WireError::Malformed)
        );

        let bad_address_length = response_for(
            &query,
            0x8180,
            Sections {
                answers: vec![resource_record(&[0xc0, 0x0c], 1, 1, 60, &[8, 8, 8])],
                ..Sections::default()
            },
        );
        assert_eq!(
            DnsWire::response(&bad_address_length, "example.test", ProbeRecordType::A),
            Err(WireError::Malformed)
        );

        let mut too_many = response_for(&query, 0x8180, Sections::default());
        too_many[6..8].copy_from_slice(&1025_u16.to_be_bytes());
        assert_eq!(
            DnsWire::response(&too_many, "example.test", ProbeRecordType::A),
            Err(WireError::UnexpectedResponse)
        );
    }

    #[test]
    fn rejects_invalid_and_over_deep_name_compression() {
        let mut self_pointer = vec![0; 16];
        self_pointer[12..14].copy_from_slice(&[0xc0, 0x0c]);
        let mut self_pointer_cursor = 12;
        assert_eq!(
            DnsWire::decode_name(&self_pointer, &mut self_pointer_cursor),
            Err(WireError::Malformed)
        );

        let mut pointers = vec![0; 48];
        pointers[12] = 0;
        for offset in (14..48).step_by(2) {
            let target = (offset - 2) as u16;
            pointers[offset..offset + 2].copy_from_slice(&(0xc000 | target).to_be_bytes());
        }
        let mut deep_pointer_cursor = 46;
        assert_eq!(
            DnsWire::decode_name(&pointers, &mut deep_pointer_cursor),
            Err(WireError::Malformed)
        );

        let long_hostname = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        );
        assert_eq!(
            DnsWire::query(&long_hostname, ProbeRecordType::A),
            Err(WireError::Malformed)
        );
    }
}
