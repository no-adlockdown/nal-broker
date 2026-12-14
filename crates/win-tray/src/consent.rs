//! One dialog owns one response. An uncertain transport result is terminal:
//! the broker might have consumed the nonce before the reply was lost.
use std::{
    cell::Cell,
    time::{Duration, Instant},
};

pub(super) const WINDOW: Duration = Duration::from_secs(35);

pub(super) struct Consent {
    pub deadline: Instant,
    answered: Cell<bool>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Action {
    Send(bool),
    EditReason,
    Close,
}

impl Consent {
    pub fn new(now: Instant) -> Self {
        Self {
            deadline: now + WINDOW,
            answered: Cell::new(false),
        }
    }

    pub fn choose(&self, now: Instant, approve: bool, required: bool, reason: &str) -> Action {
        if self.answered.get() || now >= self.deadline {
            return Action::Close;
        }
        let reason = reason.trim();
        if approve
            && ((required && reason.is_empty())
                || reason.chars().count() > 500
                || reason.chars().any(char::is_control))
        {
            return Action::EditReason;
        }
        self.answered.set(true);
        Action::Send(approve)
    }
}

#[test]
fn consent_cancel_expiry_and_ambiguous_delivery_are_terminal() {
    let now = Instant::now();
    let cancel = Consent::new(now);
    assert_eq!(cancel.choose(now, false, true, ""), Action::Send(false));
    assert_eq!(cancel.choose(now, true, false, ""), Action::Close);
    let expired = Consent::new(now);
    assert_eq!(expired.choose(now + WINDOW, true, false, ""), Action::Close);
    let submit = Consent::new(now);
    for invalid in ["  ", "a\nb", &"가".repeat(501)] {
        assert_eq!(submit.choose(now, true, true, invalid), Action::EditReason);
    }
    assert_eq!(
        submit.choose(now, true, true, "업무 확인"),
        Action::Send(true)
    );
    // No success acknowledgement is needed to keep the one-shot latch closed.
    assert_eq!(submit.choose(now, true, true, "업무 확인"), Action::Close);
    assert_eq!(submit.choose(now, false, false, ""), Action::Close);
}
