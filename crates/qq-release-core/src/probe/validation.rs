use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use idna::domain_to_ascii_strict;
use sha2::{Digest, Sha256};

use crate::{
    PROBE_BUDGET_VERSION, PROBE_PROFILE_ID, PROBE_PROFILE_MAX_ALTERNATE_HOSTS,
    PROBE_PROFILE_MAX_CANDIDATE_HOSTS, PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION,
};

use super::{
    ProbeAddressFamily, ProbeDiagnostic, ProbeDiagnosticSeverity, ProbeDnsQueryKey, ProbeDnsRecord,
    ProbeDnsResult, ProbeDnsView, ProbeProvider, ProbeRecordType, ProbeRoute, ProbeRouteInput,
    ProbeRouteSource, ProbeScope,
};

pub(super) struct ProbeEvidenceValidator;

impl ProbeEvidenceValidator {
    pub(super) fn validate(
        scope: &ProbeScope,
        inputs: &[ProbeRouteInput],
        views: &[ProbeDnsView],
        routes: &[ProbeRoute],
        diagnostics: &[ProbeDiagnostic],
    ) -> bool {
        if scope.provider_profile.id != PROBE_PROFILE_ID
            || scope.provider_profile.version != PROBE_PROFILE_VERSION
            || scope.budget_version != PROBE_BUDGET_VERSION
            || scope.candidate_hosts.is_empty()
            || scope.candidate_hosts.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS
            || !Self::is_canonical_hostname(&scope.official_host)
            || !scope.candidate_hosts.contains(&scope.official_host)
            || scope.route_host_input_count != inputs.len()
            || !scope
                .candidate_hosts
                .windows(2)
                .all(|pair| pair[0] < pair[1])
            || !scope
                .candidate_hosts
                .iter()
                .all(|host| Self::is_canonical_hostname(host))
            || !Self::inputs_are_consistent(inputs, scope)
        {
            return false;
        }
        let expected = Self::expected_queries(scope);
        let declared = scope
            .expected_queries
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        if declared != expected
            || declared.len() != scope.expected_queries.len()
            || declared.len() > 256
            || [
                ProbeProvider::Cloudflare,
                ProbeProvider::Google,
                ProbeProvider::AdGuard,
                ProbeProvider::DnsPod,
            ]
            .iter()
            .any(|provider| {
                declared
                    .iter()
                    .filter(|query| query.provider == *provider)
                    .count()
                    > 64
            })
            || views
                .iter()
                .flat_map(|view| &view.attempts)
                .try_fold(0_u64, |total, attempt| {
                    total.checked_add(attempt.received_bytes)
                })
                .is_none_or(|total| total > 16 * 1024 * 1024)
        {
            return false;
        }
        let Some(views_by_key) = Self::validated_views(views, &expected, diagnostics, scope) else {
            return false;
        };
        let Some(candidate_closure) = Self::candidate_closure(scope, inputs, &views_by_key) else {
            return false;
        };
        if candidate_closure.into_iter().collect::<Vec<_>>() != scope.candidate_hosts {
            return false;
        }
        routes.len() <= PROBE_PROFILE_MAX_CANDIDATE_HOSTS
            && routes
                .windows(2)
                .all(|pair| pair[0].route_host() < pair[1].route_host())
            && routes.iter().all(|route| {
                Self::is_canonical_hostname(route.route_host())
                    && scope
                        .candidate_hosts
                        .contains(&route.route_host().to_owned())
                    && !route.addresses().is_empty()
                    && route.addresses().windows(2).all(|pair| pair[0] < pair[1])
                    && !route.sources().is_empty()
                    && route.sources().iter().all(|source| {
                        route.addresses().contains(&source.address)
                            && source.route_host == route.route_host()
                            && Self::source_is_valid(
                                source,
                                scope.address_family,
                                views,
                                &views_by_key,
                            )
                    })
                    && route.addresses().iter().all(|address| {
                        Self::is_global_unicast(*address)
                            && route
                                .sources()
                                .iter()
                                .any(|source| source.address == *address)
                    })
            })
    }

    fn expected_queries(scope: &ProbeScope) -> BTreeSet<ProbeDnsQueryKey> {
        let providers = [
            ProbeProvider::Cloudflare,
            ProbeProvider::Google,
            ProbeProvider::AdGuard,
            ProbeProvider::DnsPod,
        ];
        let record_types = [
            ProbeRecordType::A,
            ProbeRecordType::Aaaa,
            ProbeRecordType::Cname,
        ];
        providers
            .into_iter()
            .flat_map(|provider| {
                scope.candidate_hosts.iter().flat_map(move |query_name| {
                    record_types
                        .into_iter()
                        .map(move |record_type| ProbeDnsQueryKey {
                            provider,
                            query_name: query_name.clone(),
                            record_type,
                        })
                })
            })
            .collect()
    }

    fn validated_views<'a>(
        views: &'a [ProbeDnsView],
        expected: &BTreeSet<ProbeDnsQueryKey>,
        diagnostics: &[ProbeDiagnostic],
        scope: &ProbeScope,
    ) -> Option<BTreeMap<ProbeDnsQueryKey, &'a ProbeDnsView>> {
        let mut indexed = BTreeMap::new();
        for view in views {
            let key = ProbeDnsQueryKey {
                provider: view.provider,
                query_name: view.query_name.clone(),
                record_type: view.record_type,
            };
            if !expected.contains(&key)
                || indexed.insert(key.clone(), view).is_some()
                || !Self::is_canonical_hostname(&view.query_name)
                || (view.result == ProbeDnsResult::Failed && !Self::failed_view_is_valid(view))
                || (view.result != ProbeDnsResult::Failed && !Self::valid_view(view))
                || (view.result == ProbeDnsResult::Failed
                    && Self::required_query(&key, scope.address_family))
                || (view.result == ProbeDnsResult::Failed
                    && !Self::has_non_blocking_diagnostic(diagnostics, &key))
            {
                return None;
            }
        }
        if expected.iter().any(|query| !indexed.contains_key(query)) {
            return None;
        }
        Some(indexed)
    }

    fn required_query(query: &ProbeDnsQueryKey, family: ProbeAddressFamily) -> bool {
        query.provider != ProbeProvider::DnsPod
            && match family {
                ProbeAddressFamily::Ipv4 => {
                    matches!(
                        query.record_type,
                        ProbeRecordType::A | ProbeRecordType::Cname
                    )
                }
                ProbeAddressFamily::Ipv6 => {
                    matches!(
                        query.record_type,
                        ProbeRecordType::Aaaa | ProbeRecordType::Cname
                    )
                }
                ProbeAddressFamily::Dual => true,
            }
    }

    fn valid_view(view: &ProbeDnsView) -> bool {
        let expected_endpoint = match view.provider {
            ProbeProvider::Cloudflare => "https://cloudflare-dns.com/dns-query",
            ProbeProvider::Google => "https://dns.google/dns-query",
            ProbeProvider::AdGuard => "https://dns.adguard-dns.com/dns-query",
            ProbeProvider::DnsPod => "https://doh.pub/dns-query",
        };
        let flags = view.flags.unwrap_or_default();
        let flags_are_valid = flags & 0x8000 != 0
            && flags & 0x7800 == 0
            && flags & 0x0100 != 0
            && flags & 0x0080 != 0
            && flags & 0x0040 == 0
            && flags & 0x0200 == 0;
        let matching_answer = view.records.iter().any(|record| {
            record.section == "answer"
                && record.class == 1
                && (record.record_type == view.record_type.number()
                    || (matches!(view.record_type, ProbeRecordType::A | ProbeRecordType::Aaaa)
                        && record.record_type == ProbeRecordType::Cname.number()))
        });
        let response_is_valid = match (view.result, view.rcode) {
            (ProbeDnsResult::Positive, Some(0)) => matching_answer,
            (ProbeDnsResult::NoData, Some(0)) => !matching_answer,
            (ProbeDnsResult::NameError, Some(3)) => true,
            _ => false,
        };
        view.id == Self::view_id(view.provider, &view.query_name, view.record_type)
            && view.endpoint == expected_endpoint
            && view.dns_id == Some(0)
            && flags_are_valid
            && response_is_valid
            && view
                .response_sha256
                .as_ref()
                .is_some_and(|digest| Self::is_sha256(digest))
            && !view.attempts.is_empty()
            && view.attempts.iter().enumerate().all(|(index, attempt)| {
                attempt.attempt == u8::try_from(index + 1).unwrap_or_default()
                    && attempt.attempt <= 3
                    && attempt.received_bytes <= 65_535
                    && attempt
                        .response_sha256
                        .as_ref()
                        .is_none_or(|digest| Self::is_sha256(digest))
                    && Self::attempt_error_is_safe(attempt.error_kind.as_deref())
            })
            && view.attempts.last().is_some_and(|attempt| {
                attempt.http_status == Some(200)
                    && attempt.error_kind.is_none()
                    && attempt
                        .response_sha256
                        .as_ref()
                        .is_some_and(|digest| Self::is_sha256(digest))
            })
            && view.error_kind.is_none()
            && view.records.iter().all(Self::record_is_valid)
    }

    fn failed_view_is_valid(view: &ProbeDnsView) -> bool {
        let expected_endpoint = match view.provider {
            ProbeProvider::Cloudflare => "https://cloudflare-dns.com/dns-query",
            ProbeProvider::Google => "https://dns.google/dns-query",
            ProbeProvider::AdGuard => "https://dns.adguard-dns.com/dns-query",
            ProbeProvider::DnsPod => "https://doh.pub/dns-query",
        };
        view.id == Self::view_id(view.provider, &view.query_name, view.record_type)
            && view.endpoint == expected_endpoint
            && view.error_kind.as_ref().is_some_and(|error| {
                !error.is_empty()
                    && error.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'
                    })
            })
            && !view.attempts.is_empty()
            && view.attempts.iter().enumerate().all(|(index, attempt)| {
                attempt.attempt == u8::try_from(index + 1).unwrap_or_default()
                    && attempt.attempt <= 3
                    && attempt.received_bytes <= 65_535
                    && attempt
                        .response_sha256
                        .as_ref()
                        .is_none_or(|digest| Self::is_sha256(digest))
                    && Self::attempt_error_is_safe(attempt.error_kind.as_deref())
            })
    }

    fn candidate_closure(
        scope: &ProbeScope,
        inputs: &[ProbeRouteInput],
        views: &BTreeMap<ProbeDnsQueryKey, &ProbeDnsView>,
    ) -> Option<BTreeSet<String>> {
        let mut hosts = BTreeSet::from([scope.official_host.clone()]);
        hosts.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
        hosts.extend(inputs.iter().map(|input| input.canonical_name.clone()));
        if hosts.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS {
            return None;
        }
        loop {
            let current_hosts = hosts.iter().cloned().collect::<Vec<_>>();
            let mut changed = false;
            for hostname in current_hosts {
                for provider in [
                    ProbeProvider::Cloudflare,
                    ProbeProvider::Google,
                    ProbeProvider::AdGuard,
                    ProbeProvider::DnsPod,
                ] {
                    for record_type in Self::candidate_expansion_types(scope.address_family) {
                        let key = ProbeDnsQueryKey {
                            provider,
                            query_name: hostname.clone(),
                            record_type,
                        };
                        let view = views.get(&key)?;
                        if view.result == ProbeDnsResult::Failed {
                            continue;
                        }
                        let Some(targets) = Self::cname_chain_targets(&hostname, view) else {
                            if Self::required_query(&key, scope.address_family) {
                                return None;
                            }
                            continue;
                        };
                        for target in targets {
                            changed |= hosts.insert(target);
                            if hosts.len() > PROBE_PROFILE_MAX_CANDIDATE_HOSTS {
                                return None;
                            }
                        }
                    }
                }
            }
            if !changed {
                return Some(hosts);
            }
        }
    }

    fn candidate_expansion_types(family: ProbeAddressFamily) -> Vec<ProbeRecordType> {
        match family {
            ProbeAddressFamily::Ipv4 => vec![ProbeRecordType::Cname, ProbeRecordType::A],
            ProbeAddressFamily::Ipv6 => vec![ProbeRecordType::Cname, ProbeRecordType::Aaaa],
            ProbeAddressFamily::Dual => vec![
                ProbeRecordType::Cname,
                ProbeRecordType::A,
                ProbeRecordType::Aaaa,
            ],
        }
    }

    fn cname_chain_targets(root: &str, view: &ProbeDnsView) -> Option<Vec<String>> {
        let mut aliases = BTreeMap::new();
        let mut edges = BTreeSet::new();
        for record in view.records.iter().filter(|record| {
            record.section == "answer" && record.class == 1 && record.record_type == 5
        }) {
            let target = Self::canonical_input(&record.data)?;
            if !edges.insert((record.owner.clone(), target.clone())) {
                return None;
            }
            match aliases.get(&record.owner) {
                Some(existing) if existing != &target => return None,
                Some(_) => {}
                None => {
                    aliases.insert(record.owner.clone(), target);
                }
            }
        }
        let mut current = root.to_owned();
        let mut seen = BTreeSet::from([current.clone()]);
        let mut targets = Vec::new();
        while let Some(target) = aliases.get(&current) {
            if targets.len() >= 16 || !seen.insert(target.clone()) {
                return None;
            }
            current = target.clone();
            targets.push(current.clone());
        }
        if aliases.keys().any(|owner| !seen.contains(owner)) {
            return None;
        }
        Some(targets)
    }

    fn attempt_error_is_safe(error: Option<&str>) -> bool {
        error.is_none_or(|error| {
            !error.is_empty()
                && error
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        })
    }

    fn has_non_blocking_diagnostic(
        diagnostics: &[ProbeDiagnostic],
        query: &ProbeDnsQueryKey,
    ) -> bool {
        diagnostics.iter().any(|diagnostic| {
            diagnostic.severity == ProbeDiagnosticSeverity::NonBlocking
                && diagnostic.provider == Some(query.provider)
                && diagnostic.query_name.as_deref() == Some(&query.query_name)
                && diagnostic.record_type == Some(query.record_type)
        })
    }

    fn source_is_valid(
        source: &ProbeRouteSource,
        family: ProbeAddressFamily,
        views: &[ProbeDnsView],
        indexed: &BTreeMap<ProbeDnsQueryKey, &ProbeDnsView>,
    ) -> bool {
        let record_type_matches = match family {
            ProbeAddressFamily::Ipv4 => source.record_type == ProbeRecordType::A,
            ProbeAddressFamily::Ipv6 => source.record_type == ProbeRecordType::Aaaa,
            ProbeAddressFamily::Dual => {
                matches!(
                    source.record_type,
                    ProbeRecordType::A | ProbeRecordType::Aaaa
                )
            }
        };
        let key = ProbeDnsQueryKey {
            provider: source.provider,
            query_name: source.route_host.clone(),
            record_type: source.record_type,
        };
        let Some(view) = views.iter().find(|view| view.id == source.address_view_id) else {
            return false;
        };
        if !record_type_matches
            || !Self::is_canonical_hostname(&source.route_host)
            || !Self::is_global_unicast(source.address)
            || view.provider != source.provider
            || view.query_name != source.route_host
            || view.record_type != source.record_type
            || view.result != ProbeDnsResult::Positive
            || indexed
                .get(&key)
                .is_none_or(|indexed_view| indexed_view.id != view.id)
        {
            return false;
        }
        let Some(address_record) = view
            .records
            .iter()
            .find(|record| record.id == source.address_record_id)
        else {
            return false;
        };
        if address_record.record_type != source.record_type.number()
            || address_record.class != 1
            || !Self::record_address_matches_type(source.address, source.record_type)
            || address_record
                .data
                .parse::<IpAddr>()
                .ok()
                .map(Self::normalize_address)
                != Some(source.address)
        {
            return false;
        }
        let mut current = source.route_host.as_str();
        let mut seen = BTreeSet::from([current.to_owned()]);
        if source.cname_links.len() > 16 {
            return false;
        }
        for link in &source.cname_links {
            if link.view_id != view.id {
                return false;
            }
            let Some(record) = view
                .records
                .iter()
                .find(|record| record.id == link.record_id)
            else {
                return false;
            };
            if record.record_type != ProbeRecordType::Cname.number()
                || record.owner != current
                || record.class != 1
                || !Self::is_canonical_hostname(&record.data)
                || !seen.insert(record.data.clone())
            {
                return false;
            }
            current = &record.data;
        }
        address_record.owner == current
    }

    fn record_is_valid(record: &ProbeDnsRecord) -> bool {
        let data_is_valid = match record.record_type {
            1 => record
                .data
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_ipv4()),
            28 => record
                .data
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_ipv6()),
            5 => Self::is_canonical_hostname(&record.data),
            _ => {
                record.data.len().is_multiple_of(2)
                    && record
                        .data
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            }
        };
        Self::is_sha256(&record.id)
            && Self::is_canonical_hostname(&record.owner)
            && matches!(
                record.section.as_str(),
                "answer" | "authority" | "additional"
            )
            && data_is_valid
    }

    fn inputs_are_consistent(inputs: &[ProbeRouteInput], scope: &ProbeScope) -> bool {
        let mut first_index = BTreeMap::new();
        let are_consistent = inputs.iter().enumerate().all(|(index, input)| {
            if input.raw_value.is_empty()
                || !Self::is_canonical_hostname(&input.canonical_name)
                || Self::canonical_input(&input.raw_value).as_deref()
                    != Some(input.canonical_name.as_str())
                || !scope.candidate_hosts.contains(&input.canonical_name)
            {
                return false;
            }
            let duplicate_of = first_index.get(&input.canonical_name).copied();
            first_index
                .entry(input.canonical_name.clone())
                .or_insert(index);
            input.duplicate_of == duplicate_of
        });
        are_consistent
            && first_index
                .keys()
                .filter(|hostname| hostname.as_str() != scope.official_host)
                .count()
                <= PROBE_PROFILE_MAX_ALTERNATE_HOSTS
    }

    fn canonical_input(value: &str) -> Option<String> {
        let value = value.strip_suffix('.').unwrap_or(value);
        if value.is_empty()
            || value.ends_with('.')
            || value.trim() != value
            || value.contains(['/', '\\', ':', '@', '?', '#'])
        {
            return None;
        }
        let ascii = domain_to_ascii_strict(value).ok()?.to_ascii_lowercase();
        if ascii.len() > 253
            || ascii.parse::<IpAddr>().is_ok()
            || domain_to_ascii_strict(&ascii).ok()?.to_ascii_lowercase() != ascii
        {
            return None;
        }
        Some(ascii)
    }

    fn view_id(provider: ProbeProvider, query_name: &str, record_type: ProbeRecordType) -> String {
        let identity = format!(
            "{}\n{query_name}\n{}",
            provider.as_str(),
            record_type.as_str()
        );
        format!("{:x}", Sha256::digest(identity.as_bytes()))
    }

    fn is_sha256(value: &str) -> bool {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    }

    pub(super) fn is_canonical_hostname(host: &str) -> bool {
        !host.is_empty()
            && host.len() <= 253
            && host.is_ascii()
            && host == host.to_ascii_lowercase()
            && !host.ends_with('.')
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
    }

    fn record_address_matches_type(address: IpAddr, record_type: ProbeRecordType) -> bool {
        matches!(
            (address, record_type),
            (IpAddr::V4(_), ProbeRecordType::A) | (IpAddr::V6(_), ProbeRecordType::Aaaa)
        )
    }

    pub(super) fn normalize_address(address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V4(address) => IpAddr::V4(address),
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(address)),
        }
    }

    pub(super) fn is_global_unicast(address: IpAddr) -> bool {
        match Self::normalize_address(address) {
            IpAddr::V4(address) => {
                let octets = address.octets();
                let first = octets[0];
                let second = octets[1];
                let third = octets[2];
                !(first == 0
                    || first == 10
                    || first == 127
                    || (first == 100 && (64..=127).contains(&second))
                    || (first == 169 && second == 254)
                    || (first == 172 && (16..=31).contains(&second))
                    // Exclude protocol-service allocations even when they are globally advertised.
                    || (first == 192
                        && ((second == 0 && (third == 0 || third == 2))
                            || (second == 31 && third == 196)
                            || (second == 52 && third == 193)
                            || (second == 88 && third == 99)
                            || second == 168
                            || (second == 175 && third == 48)))
                    || (first == 198
                        && ((second == 18 || second == 19) || (second == 51 && third == 100)))
                    || (first == 203 && second == 0 && third == 113)
                    || first >= 224)
            }
            IpAddr::V6(address) => {
                let segments = address.segments();
                let global = segments[0] & 0xe000 == 0x2000;
                let special_2001 = segments[0] == 0x2001 && segments[1] <= 0x01ff;
                let documentation = segments[0] == 0x2001 && segments[1] == 0x0db8;
                let six_to_four = segments[0] == 0x2002;
                let documentation_3fff = segments[0] == 0x3fff && segments[1] <= 0x0fff;
                global && !special_2001 && !documentation && !six_to_four && !documentation_3fff
            }
        }
    }
}
