fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    {
        if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--install-marker")) {
            println!("{}", win_common::ensure_elevation_marker_group()?);
            return Ok(());
        }
        if std::env::args_os().nth(1).as_deref()
            == Some(std::ffi::OsStr::new("--boot-health-guard"))
        {
            anyhow::ensure!(
                win_common::AccessToken::current_process()?
                    .identity()?
                    .user
                    .is_local_system(),
                "boot health guard requires LocalSystem"
            );
            let broker = win_common::start_peer_if_stopped("NalBroker");
            let agent = win_common::start_peer_if_stopped("NalAgent");
            broker?;
            agent?;
            return Ok(());
        }
        win_broker::dispatch()
    }
    #[cfg(not(windows))]
    anyhow::bail!("nal-broker is a Windows service")
}
