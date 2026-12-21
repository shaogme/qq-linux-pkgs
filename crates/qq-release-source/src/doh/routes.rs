use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use idna::domain_to_ascii_strict;
use qq_release_core::{
    PROBE_BUDGET_VERSION, PROBE_PROFILE_ID, PROBE_PROFILE_MAX_ALTERNATE_HOSTS,
    PROBE_PROFILE_ROUTE_HOST_SEEDS, PROBE_PROFILE_VERSION, ProbeAddressFamily, ProbeDnsQueryKey,
    ProbeDnsSourceLink, ProbeDnsView, ProbeProviderProfile, ProbeRouteInput, ProbeRouteSource,
    ProbeScope, ProbeStopReason,
};

use super::{DohError, DohResolution, provider::DohProvider};

const MAX_CNAME_HOPS: usize = 16;

pub(super) struct CnameChain {
    pub(super) targets: Vec<String>,
    pub(super) links: Vec<ProbeDnsSourceLink>,
    pub(super) terminal: String,
}

pub(super) struct DohRoutes;

pub(super) struct DohFailedDiscovery {
    pub(super) address_family: ProbeAddressFamily,
    pub(super) official_host: String,
    pub(super) inputs: Vec<ProbeRouteInput>,
    pub(super) candidates: Vec<String>,
    pub(super) stop_reason: Option<ProbeStopReason>,
}

impl DohRoutes {
    pub(super) fn validate_inputs(
        raw_values: &[String],
        official_host: &str,
    ) -> Result<Vec<ProbeRouteInput>, DohError> {
        let mut first_index = BTreeMap::new();
        let inputs = raw_values
            .iter()
            .enumerate()
            .map(|(index, raw_value)| {
                let canonical_name = Self::canonical_hostname(raw_value).ok_or(DohError)?;
                let duplicate_of = first_index.get(&canonical_name).copied();
                first_index.entry(canonical_name.clone()).or_insert(index);
                Ok(ProbeRouteInput {
                    raw_value: raw_value.clone(),
                    canonical_name,
                    duplicate_of,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut alternate_hosts = first_index
            .keys()
            .filter(|hostname| hostname.as_str() != official_host)
            .cloned()
            .collect::<BTreeSet<_>>();
        alternate_hosts.extend(PROBE_PROFILE_ROUTE_HOST_SEEDS.map(str::to_owned));
        if alternate_hosts.len() > PROBE_PROFILE_MAX_ALTERNATE_HOSTS {
            return Err(DohError);
        }
        Ok(inputs)
    }

    pub(super) fn scope(
        address_family: ProbeAddressFamily,
        official_host: &str,
        route_host_input_count: usize,
        candidates: &BTreeSet<String>,
    ) -> ProbeScope {
        let mut expected_queries = Vec::new();
        for provider in DohProvider::defaults() {
            for query_name in candidates {
                for query in provider.query_plan(address_family) {
                    expected_queries.push(ProbeDnsQueryKey {
                        provider: provider.provider(),
                        query_name: query_name.clone(),
                        record_type: query.record_type(),
                    });
                }
            }
        }
        ProbeScope {
            provider_profile: ProbeProviderProfile {
                id: PROBE_PROFILE_ID.to_owned(),
                version: PROBE_PROFILE_VERSION,
            },
            address_family,
            budget_version: PROBE_BUDGET_VERSION,
            official_host: official_host.to_owned(),
            route_host_input_count,
            candidate_hosts: candidates.iter().cloned().collect(),
            expected_queries,
        }
    }

    pub(super) fn failed_discovery(data: DohFailedDiscovery) -> DohResolution {
        let candidates = data.candidates.into_iter().collect::<BTreeSet<_>>();
        DohResolution {
            scope: Self::scope(
                data.address_family,
                &data.official_host,
                data.inputs.len(),
                &candidates,
            ),
            inputs: data.inputs,
            views: Vec::new(),
            routes: Vec::new(),
            failures: Vec::new(),
            diagnostics: Vec::new(),
            stop_reason: data.stop_reason,
        }
    }

    pub(super) fn cname_chain(root: &str, view: &ProbeDnsView) -> Option<CnameChain> {
        let mut aliases = BTreeMap::new();
        let mut edges = BTreeSet::<(String, String)>::new();
        for record in view.records.iter().filter(|record| {
            record.section == "answer" && record.class == 1 && record.record_type == 5
        }) {
            let target = Self::canonical_hostname(&record.data)?;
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
        let mut links = Vec::new();
        while let Some(target) = aliases.get(&current) {
            if targets.len() >= MAX_CNAME_HOPS || !seen.insert(target.clone()) {
                return None;
            }
            let record = view.records.iter().find(|record| {
                record.section == "answer"
                    && record.class == 1
                    && record.record_type == 5
                    && record.owner == current
            })?;
            links.push(ProbeDnsSourceLink {
                view_id: view.id.clone(),
                record_id: record.id.clone(),
            });
            current = target.clone();
            targets.push(current.clone());
        }
        if aliases.keys().any(|owner| !seen.contains(owner)) {
            return None;
        }
        Some(CnameChain {
            targets,
            links,
            terminal: current,
        })
    }

    pub(super) fn has_answer_cname(view: &ProbeDnsView) -> bool {
        view.records
            .iter()
            .any(|record| record.section == "answer" && record.record_type == 5)
    }

    pub(super) fn route_sources(
        route_host: &str,
        view: &ProbeDnsView,
        allow_non_global_addresses: bool,
    ) -> Result<Vec<ProbeRouteSource>, Vec<IpAddr>> {
        let Some(chain) = Self::cname_chain(route_host, view) else {
            return Err(Vec::new());
        };
        let expected_type = view.record_type.number();
        let mut addresses = Vec::new();
        let mut sources = Vec::new();
        for record in view.records.iter().filter(|record| {
            record.section == "answer"
                && record.class == 1
                && record.record_type == expected_type
                && record.owner == chain.terminal
        }) {
            let Ok(address) = record.data.parse::<IpAddr>() else {
                continue;
            };
            let address = match address {
                IpAddr::V4(address) => IpAddr::V4(address),
                IpAddr::V6(address) => address
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(address)),
            };
            addresses.push(address);
            if !allow_non_global_addresses
                && !ProbeAddressFamily::is_global_unicast_address(address)
            {
                return Err(addresses);
            }
            sources.push(ProbeRouteSource {
                provider: view.provider,
                route_host: route_host.to_owned(),
                address,
                record_type: view.record_type,
                address_view_id: view.id.clone(),
                address_record_id: record.id.clone(),
                cname_links: chain.links.clone(),
            });
        }
        Ok(sources)
    }

    pub(super) fn canonical_hostname(value: &str) -> Option<String> {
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
}
