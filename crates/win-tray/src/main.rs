#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod native;

#[cfg(any(windows, test))]
mod consent;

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

#[cfg(any(windows, test))]
fn immediate_prompt(path: &str, elevated: bool) -> String {
    let scope = if elevated {
        "관리자 권한"
    } else {
        "제한된 권한"
    };
    format!("대상 파일\r\n{path}\r\n\r\n정책이 허용하면 지금 {scope}으로 실행합니다. 계속할까요?")
}

#[test]
fn immediate_actions_identify_the_file_and_distinguish_submission() {
    let path = r"C:\Demo\예제 프로그램.exe";
    for (elevated, scope) in [(true, "관리자 권한"), (false, "제한된 권한")] {
        let text = immediate_prompt(path, elevated);
        assert!(text.contains(path));
        assert!(text.contains(&format!("지금 {scope}으로 실행합니다")));
        assert!(!text.contains("요청"));
    }
}
