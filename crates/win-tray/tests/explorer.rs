// The registration script runs on Windows PowerShell 5.1, which otherwise
// interprets Korean text in a BOM-less file using the local ANSI code page.
#[test]
fn explorer_actions_keep_unicode_and_their_original_arguments() {
    let script = include_bytes!("../../../scripts/register-context-menu.ps1");
    let text = std::str::from_utf8(script.strip_prefix(b"\xef\xbb\xbf").unwrap()).unwrap();
    let verbs: Vec<_> = text.lines().filter(|s| s.contains("Mode = ")).collect();
    let expected = [
        ("*", "파일 정보 확인 및 승인 요청", "--gui-inspect", "%1"),
        (
            "exefile",
            "관리자 권한으로 실행 요청",
            "--gui-elevate",
            "%1",
        ),
        ("exefile", "제한된 권한으로 실행", "--gui-drop", "%1"),
        ("Directory", "폴더 권한 요청", "--gui-request-acl", "%1."),
        (
            r"Directory\Background",
            "폴더 권한 요청",
            "--gui-request-acl",
            "%V.",
        ),
    ];
    assert_eq!(verbs.len(), expected.len());
    for (class, label, mode, path) in expected {
        assert!(verbs.iter().any(|v| {
            v.contains(&format!("Class = '{class}'"))
                && v.contains(&format!("Label = 'NAL - {label}'"))
                && v.contains(&format!("Mode = '{mode}'"))
                && v.contains(&format!("Path = '{path}'"))
        }));
    }
}
