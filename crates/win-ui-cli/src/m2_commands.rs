use anyhow::{bail, ensure, Context, Result};
use std::{
    ffi::{OsStr, OsString},
    time::Duration,
};
use win_broker::wire::ResponseAction;
use win_broker::{
    client,
    wire::v2::{ApprovalKind, ApprovalSubmission, FileEvidence, RequestOperation},
};

pub fn run(command: &str, args: impl Iterator<Item = OsString>) -> Result<bool> {
    let args = args
        .map(|arg| {
            arg.into_string()
                .map_err(|_| anyhow::anyhow!("arguments must be Unicode"))
        })
        .collect::<Result<Vec<_>>>()?;
    let request = match (command, args.as_slice()) {
        ("inspect", [path]) | ("inspect", [path, _]) if args.len() == 1 || args[1] == "--json" =>
            client::request(RequestOperation::Inspect, absolute(path)?),
        ("request" | "submit-approval", [path, rest @ ..]) => {
            let (submission, arguments) = parse_submission(rest)?;
            let mut request = client::request(RequestOperation::SubmitApproval, absolute(path)?);
            request.args = arguments;
            request.approval = Some(submission);
            request
        }
        ("run-grant", [id, path, rest @ ..]) => {
            let mut request = client::request(RequestOperation::RunGrant, absolute(path)?);
            request.grant_id = Some(id.clone());
            request.args = match rest {
                [] => Vec::new(),
                [separator, args @ ..] if separator == "--" => args.to_vec(),
                _ => bail!("Usage: nal-run run-grant <id> <path> [-- args...]"),
            };
            request
        }
        ("decisions", []) => client::request(RequestOperation::QueryUserState, String::new()),
        _ => bail!("Usage: nal-run inspect <path> [--json] | nal-run submit-approval <path> --kind <elevate|allow|drop|acl> --reason <text> [options] | nal-run run-grant <id> <path> [-- args...] | nal-run decisions"),
    };
    let response = client::exchange(&request, Duration::from_secs(45))?;
    if response.action == ResponseAction::Deny as i32 {
        eprintln!("Denied: {}", response.reason);
        return Ok(false);
    }
    match command {
        "inspect" => {
            let evidence = response
                .evidence
                .context("broker did not return evidence")?;
            println!(
                "{}",
                serde_json::to_string_pretty(&evidence_json(evidence))?
            );
        }
        "request" | "submit-approval" => println!(
            "{} {}",
            response
                .approval_ticket_id
                .context("broker did not return a ticket")?,
            response.reason
        ),
        "run-grant" => println!(
            "PID {}",
            response.pid.context("broker did not return a process ID")?
        ),
        "decisions" => {
            let tray = response
                .tray_state
                .context("broker did not return user state")?;
            let approvals: Vec<_> = tray.my_approvals.into_iter().map(|approval| serde_json::json!({
                "request_id": approval.request_id, "kind": approval.kind, "target_path": approval.target_path,
                "state": approval.state, "decision_note": approval.decision_note, "grant_id": approval.grant_id,
                "expires_at": approval.expires_at, "remaining_uses": approval.remaining_uses,
                "approved_args": approval.approved_args, "argv_digest": approval.argv_digest.map(hex::encode),
                "template_id": approval.template_id
            })).collect();
            println!("{}", serde_json::to_string_pretty(&approvals)?);
        }
        _ => unreachable!(),
    }
    Ok(true)
}

fn absolute(path: &str) -> Result<String> {
    client::absolute(OsStr::new(path))
}

fn parse_submission(args: &[String]) -> Result<(ApprovalSubmission, Vec<String>)> {
    let split = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let mut options = std::collections::BTreeMap::new();
    let mut pairs = args[..split].chunks_exact(2);
    for pair in &mut pairs {
        ensure!(
            options.insert(pair[0].as_str(), pair[1].as_str()).is_none(),
            "duplicate option {}",
            pair[0]
        );
    }
    ensure!(pairs.remainder().is_empty(), "option requires a value");
    let kind = match options.remove("--kind") {
        Some("elevate") => ApprovalKind::ApprovalElevate,
        Some("allow") => ApprovalKind::ApprovalAllowExec,
        Some("drop") => ApprovalKind::ApprovalDropRights,
        Some("acl") => ApprovalKind::ApprovalAclGrant,
        _ => bail!("--kind must be elevate, allow, drop or acl"),
    };
    let mut submission = ApprovalSubmission {
        kind: kind as i32,
        reason: options
            .remove("--reason")
            .context("--reason is required")?
            .into(),
        requested_duration_seconds: options
            .remove("--ttl")
            .map(str::parse)
            .transpose()?
            .unwrap_or(0),
        ..Default::default()
    };
    if kind == ApprovalKind::ApprovalAclGrant {
        submission.coverage = options
            .remove("--coverage")
            .context("--coverage is required")?
            .into();
        submission.template_or_preset = options
            .remove("--rights")
            .context("--rights is required")?
            .into();
        submission.acl_recursive = match options.remove("--scope") {
            Some("self") => false,
            Some("tree") => true,
            _ => bail!("--scope must be self or tree"),
        };
        ensure!(
            submission.requested_duration_seconds > 0 && split == args.len(),
            "ACL requests require --ttl and disallow execution arguments"
        );
    } else {
        submission.template_or_preset = options.remove("--template").unwrap_or("").into();
        ensure!(
            kind == ApprovalKind::ApprovalAllowExec || !submission.template_or_preset.is_empty(),
            "--template is required"
        );
    }
    ensure!(options.is_empty(), "unknown option");
    let arguments = if split < args.len() {
        args[split + 1..].to_vec()
    } else {
        Vec::new()
    };
    Ok((submission, arguments))
}

fn evidence_json(e: FileEvidence) -> serde_json::Value {
    serde_json::json!({
        "final_path": e.final_path, "file_size": e.file_size, "is_pe": e.is_pe, "is_msi": e.is_msi,
        "volume_serial": e.volume_serial, "file_id_128": hex::encode(e.file_id_128), "hard_link_count": e.hard_link_count,
        "file_sha256": hex::encode(e.file_sha256), "authenticode_sha256": hex::encode(e.authenticode_sha256),
        "authenticode_sha1": e.authenticode_sha1.map(hex::encode),
        "signature_trusted": e.signature_trusted, "wintrust_status": e.wintrust_status, "signature_source": e.signature_source,
        "signer_cn": e.signer_cn, "publisher_dn": e.publisher_dn, "ca_tbs_sha256": hex::encode(e.ca_tbs_sha256),
        "root_tbs_sha256": hex::encode(e.root_tbs_sha256), "leaf_cert_sha256": hex::encode(e.leaf_cert_sha256),
        "company_name": e.company_name, "product_name": e.product_name, "file_version": e.file_version,
        "original_filename": e.original_filename, "internal_name": e.internal_name, "file_description": e.file_description,
        "motw_zone": e.motw_zone, "user_writable": e.user_writable,
        "applocker_hash": e.applocker_hash.map(hex::encode), "ci_page_hashes": e.ci_page_hashes.iter().map(hex::encode).collect::<Vec<_>>(),
        "msi_has_custom_actions": e.msi_has_custom_actions, "msi_custom_action_summary": e.msi_custom_action_summary,
        "msi_umci_warning": e.msi_has_custom_actions.then_some("Unsigned Custom Action binaries or scripts may be blocked by WDAC UMCI.")
    })
}
