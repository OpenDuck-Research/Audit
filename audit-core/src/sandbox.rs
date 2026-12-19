use landlock::{
    ABI, Access, AccessFs, AccessNet, PathBeneath, PathFd, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus,
};

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Lock {
    Full,
    Partial,
    #[default]
    Off,
}

/// Kernel-enforced, for the calling thread only: read files and directories,
/// nothing else. No writing, no running programs, no TCP.
pub fn lock_thread() -> Lock {
    let abi = ABI::V4;
    let applied = || -> Result<RulesetStatus, Box<dyn std::error::Error>> {
        let status = Ruleset::default()
            .handle_access(AccessFs::from_all(abi))?
            .handle_access(AccessNet::from_all(abi))?
            .create()?
            .add_rule(PathBeneath::new(
                PathFd::new("/")?,
                AccessFs::ReadFile | AccessFs::ReadDir,
            ))?
            .restrict_self()?;
        Ok(status.ruleset)
    };
    match applied() {
        Ok(RulesetStatus::FullyEnforced) => Lock::Full,
        Ok(RulesetStatus::PartiallyEnforced) => Lock::Partial,
        _ => Lock::Off,
    }
}
