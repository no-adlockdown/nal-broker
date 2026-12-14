#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod native;

#[cfg(windows)]
fn main() {
    if let Err(error) = native::run() {
        native::message(&format!("{error:#}"), true);
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("nal-tray requires Windows");
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct Submission(std::cell::Cell<bool>);

#[cfg(any(windows, test))]
impl Submission {
    fn run<E>(&self, operation: impl FnOnce() -> Result<bool, E>) -> Option<Result<bool, E>> {
        if self.0.replace(true) {
            return None;
        }
        let result = operation();
        // Keep the guard held until destruction on success.
        if !matches!(result, Ok(true)) {
            self.0.set(false);
        }
        Some(result)
    }
}

#[test]
fn cancel_error_retry_and_double_click() {
    let guard = Submission::default();
    assert_eq!(
        guard.run(|| {
            assert_eq!(guard.run(|| Ok::<_, ()>(true)), None);
            Ok::<_, ()>(false)
        }),
        Some(Ok(false))
    );
    assert_eq!(guard.run(|| Err(())), Some(Err(())));
    assert_eq!(guard.run(|| Ok::<_, ()>(true)), Some(Ok(true)));
    assert_eq!(guard.run(|| Ok::<_, ()>(true)), None);
}
