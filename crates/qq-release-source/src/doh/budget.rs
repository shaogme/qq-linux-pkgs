use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use qq_release_core::{ProbeDnsQueryKey, ProbeProvider, ProbeRecordType};
use tokio::sync::Mutex;

pub(super) const MAX_QUERIES_PER_PROVIDER: usize = 64;
const MAX_QUERIES_TOTAL: usize = 256;
pub(super) const MAX_RESPONSE_BYTES_TOTAL: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DohBudgetStop {
    QueryCount,
    ResponseBytes,
}

#[derive(Clone)]
pub(super) struct DohBudget {
    queries: Arc<Mutex<BTreeSet<ProbeDnsQueryKey>>>,
    response_bytes: Arc<AtomicU64>,
    stop_reason: Arc<Mutex<Option<DohBudgetStop>>>,
}

impl DohBudget {
    pub(super) fn new() -> Self {
        Self {
            queries: Arc::new(Mutex::new(BTreeSet::new())),
            response_bytes: Arc::new(AtomicU64::new(0)),
            stop_reason: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) async fn register_query(
        &self,
        provider: ProbeProvider,
        query_name: &str,
        record_type: ProbeRecordType,
    ) -> bool {
        let mut queries = self.queries.lock().await;
        let key = ProbeDnsQueryKey {
            provider,
            query_name: query_name.to_owned(),
            record_type,
        };
        if queries.contains(&key) {
            return true;
        }
        let provider_count = queries
            .iter()
            .filter(|query| query.provider == provider)
            .count();
        if queries.len() >= MAX_QUERIES_TOTAL || provider_count >= MAX_QUERIES_PER_PROVIDER {
            *self.stop_reason.lock().await = Some(DohBudgetStop::QueryCount);
            return false;
        }
        queries.insert(key);
        true
    }

    pub(super) async fn add_response_bytes(&self, amount: usize) -> bool {
        let Ok(amount) = u64::try_from(amount) else {
            *self.stop_reason.lock().await = Some(DohBudgetStop::ResponseBytes);
            return false;
        };
        loop {
            let current = self.response_bytes.load(Ordering::Relaxed);
            let Some(next) = current
                .checked_add(amount)
                .filter(|next| *next <= MAX_RESPONSE_BYTES_TOTAL)
            else {
                *self.stop_reason.lock().await = Some(DohBudgetStop::ResponseBytes);
                return false;
            };
            if self
                .response_bytes
                .compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
            {
                return true;
            }
        }
    }

    pub(super) async fn stop_reason(&self) -> Option<DohBudgetStop> {
        *self.stop_reason.lock().await
    }
}

#[cfg(test)]
mod tests {
    use qq_release_core::{ProbeProvider, ProbeRecordType};
    use tokio::join;

    use super::{DohBudget, DohBudgetStop, MAX_QUERIES_PER_PROVIDER, MAX_RESPONSE_BYTES_TOTAL};

    #[tokio::test]
    async fn response_budget_is_shared_and_never_reserves_bytes_past_its_limit() {
        let budget = DohBudget::new();
        assert!(
            budget
                .add_response_bytes(MAX_RESPONSE_BYTES_TOTAL as usize - 1)
                .await
        );
        assert!(budget.add_response_bytes(1).await);
        assert!(!budget.add_response_bytes(1).await);
        assert_eq!(
            budget.stop_reason().await,
            Some(DohBudgetStop::ResponseBytes)
        );

        let fresh = DohBudget::new();
        let left = fresh.clone();
        let right = fresh.clone();
        let (left_added, right_added) = join!(
            left.add_response_bytes(MAX_RESPONSE_BYTES_TOTAL as usize),
            right.add_response_bytes(1),
        );
        assert_ne!(left_added, right_added);
        assert_eq!(
            fresh.stop_reason().await,
            Some(DohBudgetStop::ResponseBytes)
        );
    }

    #[tokio::test]
    async fn query_budget_keys_keep_provider_and_record_type_isolated() {
        let budget = DohBudget::new();
        assert!(
            budget
                .register_query(
                    ProbeProvider::Cloudflare,
                    "edge.example",
                    ProbeRecordType::A
                )
                .await
        );
        assert!(
            budget
                .register_query(ProbeProvider::Google, "edge.example", ProbeRecordType::A)
                .await
        );
        assert!(
            budget
                .register_query(
                    ProbeProvider::Cloudflare,
                    "edge.example",
                    ProbeRecordType::Aaaa
                )
                .await
        );
        assert!(
            budget
                .register_query(
                    ProbeProvider::Cloudflare,
                    "EDGE.EXAMPLE",
                    ProbeRecordType::A
                )
                .await
        );

        let limited = DohBudget::new();
        for index in 0..MAX_QUERIES_PER_PROVIDER {
            assert!(
                limited
                    .register_query(
                        ProbeProvider::AdGuard,
                        &format!("host-{index}.example"),
                        ProbeRecordType::A,
                    )
                    .await
            );
        }
        assert!(
            !limited
                .register_query(ProbeProvider::AdGuard, "last.example", ProbeRecordType::A,)
                .await
        );
        assert_eq!(limited.stop_reason().await, Some(DohBudgetStop::QueryCount));
    }
}
