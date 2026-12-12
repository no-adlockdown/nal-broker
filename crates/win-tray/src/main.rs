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
