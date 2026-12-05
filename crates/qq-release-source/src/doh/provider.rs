use qq_release_core::{ProbeAddressFamily, ProbeProvider, ProbeRecordType};

#[derive(Clone, Copy)]
pub(super) struct DohProvider {
    provider: ProbeProvider,
    endpoint: &'static str,
    required: bool,
}

#[derive(Clone, Copy)]
pub(super) struct DohQuerySpec {
    record_type: ProbeRecordType,
    required: bool,
    expands_candidates: bool,
    selected_address: bool,
}

const PROVIDERS: [DohProvider; 4] = [
    DohProvider::new(
        ProbeProvider::Cloudflare,
        "https://cloudflare-dns.com/dns-query",
        true,
    ),
    DohProvider::new(ProbeProvider::Google, "https://dns.google/dns-query", true),
    DohProvider::new(
        ProbeProvider::AdGuard,
        "https://dns.adguard-dns.com/dns-query",
        true,
    ),
    DohProvider::new(ProbeProvider::DnsPod, "https://doh.pub/dns-query", false),
];

impl DohProvider {
    const fn new(provider: ProbeProvider, endpoint: &'static str, required: bool) -> Self {
        Self {
            provider,
            endpoint,
            required,
        }
    }

    pub(super) fn defaults() -> &'static [Self] {
        &PROVIDERS
    }

    pub(super) fn provider(self) -> ProbeProvider {
        self.provider
    }

    pub(super) fn endpoint(self) -> &'static str {
        self.endpoint
    }

    pub(super) fn required(self) -> bool {
        self.required
    }

    pub(super) fn query_plan(self, family: ProbeAddressFamily) -> [DohQuerySpec; 3] {
        let (selected, alternate) = match family {
            ProbeAddressFamily::Ipv4 => (ProbeRecordType::A, ProbeRecordType::Aaaa),
            ProbeAddressFamily::Ipv6 => (ProbeRecordType::Aaaa, ProbeRecordType::A),
            ProbeAddressFamily::Dual => (ProbeRecordType::A, ProbeRecordType::Aaaa),
        };
        [
            DohQuerySpec::new(self, ProbeRecordType::Cname, family),
            DohQuerySpec::new(self, selected, family),
            DohQuerySpec::new(self, alternate, family),
        ]
    }
}

impl DohQuerySpec {
    fn new(
        provider: DohProvider,
        record_type: ProbeRecordType,
        family: ProbeAddressFamily,
    ) -> Self {
        let selected_address = match family {
            ProbeAddressFamily::Ipv4 => record_type == ProbeRecordType::A,
            ProbeAddressFamily::Ipv6 => record_type == ProbeRecordType::Aaaa,
            ProbeAddressFamily::Dual => {
                matches!(record_type, ProbeRecordType::A | ProbeRecordType::Aaaa)
            }
        };
        let expands_candidates = record_type == ProbeRecordType::Cname || selected_address;
        Self {
            record_type,
            required: provider.required()
                && (record_type == ProbeRecordType::Cname || selected_address),
            expands_candidates,
            selected_address,
        }
    }

    pub(super) fn record_type(self) -> ProbeRecordType {
        self.record_type
    }

    pub(super) fn required(self) -> bool {
        self.required
    }

    pub(super) fn expands_candidates(self) -> bool {
        self.expands_candidates
    }

    pub(super) fn selected_address(self) -> bool {
        self.selected_address
    }
}

#[cfg(test)]
mod tests {
    use qq_release_core::{ProbeAddressFamily, ProbeProvider, ProbeRecordType};

    use super::{DohProvider, DohQuerySpec};

    struct QueryPlanCase {
        family: ProbeAddressFamily,
        selected: ProbeRecordType,
        alternate: ProbeRecordType,
    }

    #[test]
    fn fixed_profile_has_three_required_views_and_one_optional_provider() {
        let providers = DohProvider::defaults();
        assert_eq!(providers.len(), 4);
        assert_eq!(
            providers
                .iter()
                .map(|provider| provider.provider())
                .collect::<Vec<_>>(),
            vec![
                ProbeProvider::Cloudflare,
                ProbeProvider::Google,
                ProbeProvider::AdGuard,
                ProbeProvider::DnsPod,
            ]
        );
        assert_eq!(
            providers
                .iter()
                .map(|provider| provider.endpoint())
                .collect::<Vec<_>>(),
            vec![
                "https://cloudflare-dns.com/dns-query",
                "https://dns.google/dns-query",
                "https://dns.adguard-dns.com/dns-query",
                "https://doh.pub/dns-query",
            ]
        );
        assert!(providers[..3].iter().all(|provider| provider.required()));
        assert!(!providers[3].required());
    }

    #[test]
    fn query_plan_selects_required_and_diagnostic_address_families_in_order() {
        for case in [
            QueryPlanCase {
                family: ProbeAddressFamily::Ipv4,
                selected: ProbeRecordType::A,
                alternate: ProbeRecordType::Aaaa,
            },
            QueryPlanCase {
                family: ProbeAddressFamily::Ipv6,
                selected: ProbeRecordType::Aaaa,
                alternate: ProbeRecordType::A,
            },
            QueryPlanCase {
                family: ProbeAddressFamily::Dual,
                selected: ProbeRecordType::A,
                alternate: ProbeRecordType::Aaaa,
            },
        ] {
            let provider = DohProvider::defaults()[0];
            let plan: [DohQuerySpec; 3] = provider.query_plan(case.family);
            assert_eq!(
                plan.map(DohQuerySpec::record_type),
                [ProbeRecordType::Cname, case.selected, case.alternate]
            );
            assert!(plan[0].required());
            assert!(plan[0].expands_candidates());
            assert!(!plan[0].selected_address());
            assert!(plan[1].required());
            assert!(plan[1].expands_candidates());
            assert!(plan[1].selected_address());
            assert_eq!(plan[2].required(), case.family == ProbeAddressFamily::Dual);
            assert_eq!(
                plan[2].expands_candidates(),
                case.family == ProbeAddressFamily::Dual
            );
            assert_eq!(
                plan[2].selected_address(),
                case.family == ProbeAddressFamily::Dual
            );
        }

        let optional = DohProvider::defaults()[3].query_plan(ProbeAddressFamily::Ipv4);
        assert!(optional.iter().all(|query| !query.required()));
    }
}
