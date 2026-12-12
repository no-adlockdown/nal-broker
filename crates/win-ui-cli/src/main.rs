#[cfg(windows)]
mod m2_commands;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(true) => std::process::ExitCode::SUCCESS,
        Ok(false) => std::process::ExitCode::from(2),
        Err(error) => {
            eprintln!("nal-run: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("nal-run requires Windows");
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
fn run() -> anyhow::Result<bool> {
    use anyhow::{bail, ensure, Context};
    use std::{path::Path, time::Duration};
    use win_broker::wire::{BrokerRequest, BrokerResponse};
    use win_broker::{Action, Operation, Request, Response, SCHEMA_VERSION};
    use win_ipc::{Frame, PipeClient};

    const USAGE: &str = "Usage: nal-run elevate <exe_path> [-- args...] | nal-run drop <exe_path> [-- args...] | nal-run check <exe_path>";
    let mut input = std::env::args_os().skip(1);
    let first = input.next();
    let operation = match first.as_deref().and_then(|value| value.to_str()) {
        Some(command @ ("inspect" | "request" | "submit-approval" | "run-grant" | "decisions")) => {
            return m2_commands::run(command, input);
        }
        Some("check") => Operation::Check,
        Some("elevate") => Operation::Elevate,
        Some("drop") => Operation::Drop,
        Some("-h" | "--help") => {
            println!("{USAGE}");
            return Ok(true);
        }
        _ => bail!("{USAGE}"),
    };
    let path = input.next().context(USAGE)?;
    let path = std::path::absolute(Path::new(&path))?;
    let path = path
        .into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("executable path must be Unicode"))?;
    let args = if let Some(separator) = input.next() {
        ensure!(
            separator == "--" && operation != Operation::Check,
            "{USAGE}"
        );
        input
            .map(|arg| {
                arg.into_string()
                    .map_err(|_| anyhow::anyhow!("arguments must be Unicode"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };
    let request = Request {
        version: SCHEMA_VERSION,
        request_id: uuid::Uuid::new_v4(),
        path,
        operation,
        args,
    };
    request.validate()?;
    let id = request.request_id;
    let frame = Frame::protobuf(&BrokerRequest::from(request))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let response = Response::try_from(
        runtime
            .block_on(PipeClient::broker().exchange(&frame, Duration::from_secs(45)))?
            .decode_protobuf::<BrokerResponse>()?,
    )?;
    ensure!(
        response.version == SCHEMA_VERSION && response.request_id == Some(id),
        "broker reply did not match this request"
    );
    if response.action == Action::Deny {
        eprintln!("Denied: {}", response.reason);
        return Ok(false);
    }
    if operation == Operation::Check {
        println!(
            "{:?} (rule {}): {}",
            response.action,
            response.rule_id.as_deref().unwrap_or("-"),
            response.reason
        );
    } else {
        let pid = response
            .pid
            .context("broker response is missing the launched process ID")?;
        ensure!(pid != 0, "broker returned an invalid process ID");
        println!("PID {pid}");
    }
    Ok(true)
}
