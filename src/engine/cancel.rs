use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Cooperative, thread-safe cancellation. A cancelled token stays cancelled.
/// Cancellation is observed between entries and reads; it cannot interrupt a
/// blocking operating-system filesystem call. Use a new scanner to start afresh.
#[derive(Clone, Debug, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_is_shared_but_independent_tokens_are_isolated() {
        let token = CancellationToken::new();
        let cloned = token.clone();
        std::thread::spawn(move || cloned.cancel()).join().unwrap();
        assert!(token.is_cancelled());
        token.cancel();
        assert!(!CancellationToken::new().is_cancelled());
    }
}
