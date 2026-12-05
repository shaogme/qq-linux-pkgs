use std::net::IpAddr;

use crate::{ProbeAddressFamily, ProbeProvider, ProbeRecordType};
use serde_json::to_value;

fn address(value: &str) -> IpAddr {
    value.parse().expect("valid test IP address")
}

#[test]
fn address_scope_rejects_special_use_ranges_and_normalizes_mapped_ipv4() {
    for value in [
        "0.0.0.1",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.1",
        "192.0.2.1",
        "192.31.196.1",
        "192.52.193.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "fc00::1",
        "fe80::1",
        "ff02::1",
        "2001:db8::1",
        "2002::1",
        "3fff::1",
    ] {
        assert!(
            !ProbeAddressFamily::is_global_unicast_address(address(value)),
            "{value} must not be routed"
        );
    }
    assert!(ProbeAddressFamily::is_global_unicast_address(address(
        "8.8.8.8"
    )));
    assert!(ProbeAddressFamily::is_global_unicast_address(address(
        "2606:4700:4700::1111"
    )));
    for value in [
        "192.0.1.1",
        "192.31.195.255",
        "192.31.197.0",
        "192.52.192.255",
        "192.52.194.0",
        "192.175.47.255",
        "192.175.49.0",
        "198.51.99.255",
        "198.51.101.1",
    ] {
        assert!(
            ProbeAddressFamily::is_global_unicast_address(address(value)),
            "{value} must remain routable"
        );
    }
}

#[test]
fn address_family_names_are_stable_and_explicit() {
    for (family, expected) in [
        (ProbeAddressFamily::Ipv4, "ipv4"),
        (ProbeAddressFamily::Ipv6, "ipv6"),
        (ProbeAddressFamily::Dual, "dual"),
    ] {
        assert_eq!(to_value(family).expect("family serializes"), expected);
    }
}

#[test]
fn provider_and_record_type_names_match_the_report_schema() {
    assert_eq!(
        [
            ProbeProvider::Cloudflare.as_str(),
            ProbeProvider::Google.as_str(),
            ProbeProvider::AdGuard.as_str(),
            ProbeProvider::DnsPod.as_str(),
        ],
        ["cloudflare", "google", "adguard", "dnspod"]
    );
    assert_eq!(ProbeRecordType::A.number(), 1);
    assert_eq!(ProbeRecordType::Cname.number(), 5);
    assert_eq!(ProbeRecordType::Aaaa.number(), 28);
    assert_eq!(ProbeRecordType::A.as_str(), "a");
    assert_eq!(ProbeRecordType::Aaaa.as_str(), "aaaa");
    assert_eq!(ProbeRecordType::Cname.as_str(), "cname");
}
