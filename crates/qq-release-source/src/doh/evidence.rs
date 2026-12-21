use hex::encode;
use qq_release_core::{
    ProbeDiagnostic, ProbeDiagnosticSeverity, ProbeDnsRecord, ProbeDnsResult, ProbeDnsView,
    ProbeErrorKind, ProbeFailure, ProbeFailureData, ProbeProvider, ProbeRecordType, ProbeStage,
    ProbeStopReason,
};
use sha2::{Digest, Sha256};

use super::{
    budget::DohBudgetStop,
    provider::DohProvider,
    wire::{WireError, WireMessage, WireRecord},
};

pub(super) struct DohEvidence;

impl DohEvidence {
    pub(super) fn empty_view(
        profile: DohProvider,
        query_name: &str,
        record_type: ProbeRecordType,
    ) -> ProbeDnsView {
        ProbeDnsView {
            id: Self::view_id(profile.provider(), query_name, record_type),
            provider: profile.provider(),
            endpoint: profile.endpoint().to_owned(),
            query_name: query_name.to_owned(),
            record_type,
            result: ProbeDnsResult::Failed,
            dns_id: None,
            flags: None,
            rcode: None,
            attempts: Vec::new(),
            records: Vec::new(),
            response_sha256: None,
            error_kind: Some("request_failed".to_owned()),
        }
    }

    pub(super) fn view_id(
        provider: ProbeProvider,
        query_name: &str,
        record_type: ProbeRecordType,
    ) -> String {
        let identity = format!(
            "{}\n{query_name}\n{}",
            provider.as_str(),
            record_type.as_str()
        );
        encode(Sha256::digest(identity.as_bytes()))
    }

    pub(super) fn core_record(record: WireRecord) -> ProbeDnsRecord {
        ProbeDnsRecord {
            id: record.id,
            owner: record.owner,
            section: record.section,
            record_type: record.record_type,
            class: record.class,
            data: record.data,
            ttl: record.ttl,
        }
    }

    pub(super) fn has_matching_answer(message: &WireMessage, record_type: ProbeRecordType) -> bool {
        message.records.iter().any(|record| {
            record.section == "answer"
                && record.class == 1
                && (record.record_type == record_type.number()
                    || (matches!(record_type, ProbeRecordType::A | ProbeRecordType::Aaaa)
                        && record.record_type == ProbeRecordType::Cname.number()))
        })
    }

    pub(super) fn wire_error_name(error: WireError) -> &'static str {
        match error {
            WireError::Malformed => "malformed_dns",
            WireError::UnexpectedResponse => "unexpected_dns_response",
            WireError::Truncated => "truncated_dns_response",
            WireError::ServerFailure => "servfail",
        }
    }

    pub(super) fn budget_stop_reason(reason: DohBudgetStop) -> ProbeStopReason {
        match reason {
            DohBudgetStop::QueryCount => ProbeStopReason::DnsQueryBudget,
            DohBudgetStop::ResponseBytes => ProbeStopReason::DnsResponseByteBudget,
        }
    }

    pub(super) fn dns_failure(route_host: &str, attempts: u8) -> ProbeFailure {
        ProbeFailure::new(ProbeFailureData {
            route_hosts: vec![route_host.to_owned()],
            connected_ip: None,
            matrix_sequence: None,
            stage: ProbeStage::Dns,
            error_kind: ProbeErrorKind::ResolutionFailed,
            final_status: None,
            attempts: attempts.max(1),
        })
    }

    pub(super) fn diagnostic(
        severity: ProbeDiagnosticSeverity,
        provider: ProbeProvider,
        query_name: &str,
        record_type: ProbeRecordType,
        attempts: u8,
    ) -> ProbeDiagnostic {
        ProbeDiagnostic {
            severity,
            provider: Some(provider),
            query_name: Some(query_name.to_owned()),
            record_type: Some(record_type),
            error_kind: ProbeErrorKind::ResolutionFailed,
            attempts: attempts.max(1),
        }
    }
}
