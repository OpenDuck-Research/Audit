#![allow(clippy::exit)]
// Runs the full scan once. tools/verify.sh traces what it does.
fn main() {
    let found = audit_core::scan(
        &audit_core::safefs::Fs::new("/"),
        std::time::SystemTime::now(),
    );
    std::process::exit(i32::from(found.len() != 100));
}
