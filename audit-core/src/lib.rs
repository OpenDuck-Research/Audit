pub mod accounts;
pub mod apps;
pub mod device;
pub mod disk;
pub mod files;
pub mod guide;
pub mod kernel;
pub mod network;
pub mod privacy;
pub mod report;
pub mod safefs;
pub mod sandbox;
pub mod saved;
pub mod updates;

/// Runs every check.
pub fn scan(fs: &safefs::Fs, now: std::time::SystemTime) -> Vec<report::Finding> {
    let mut all = kernel::checks(fs);
    all.extend(device::checks(fs));
    all.extend(disk::checks(fs));
    all.extend(files::checks(fs));
    all.extend(accounts::checks(fs));
    all.extend(network::checks(fs));
    all.extend(privacy::checks(fs));
    all.extend(apps::checks(fs));
    all.extend(updates::checks(fs, now));
    all
}
