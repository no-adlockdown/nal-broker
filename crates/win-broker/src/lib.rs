use anyhow::{bail, ensure, Context, Result};
use common_crypto::Trust;
use common_policy::{conditions::Arguments, matcher, rule, scope};
use common_proto::{Bundle, ElevationFlow, FileKind, Policy, Rule, SignedEnvelope};
use ed25519_dalek::VerifyingKey;
use prost::Message;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;
use win_common::{ExecutableVersion, ExtendedFileId};

#[cfg(windows)]
pub mod client;
pub mod m2;
pub mod wire;

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Check,
    Elevate,
    Drop,
}

#[derive(Debug)]
pub struct Request {
    pub version: u32,
    pub request_id: Uuid,
    pub operation: Operation,
    pub path: String,
    pub args: Vec<String>,
}

impl Request {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.version == SCHEMA_VERSION,
            "unsupported request version"
        );
        ensure!(
            self.request_id.get_version_num() == 4
                && self.request_id.get_variant() == uuid::Variant::RFC4122,
            "request_id must be a version 4 UUID"
        );
        ensure!(
            valid_path(&self.path),
            "expected an absolute Windows .exe path"
        );
        ensure!(
            self.args.len() <= 128
                && self.args.iter().all(|arg| !arg.contains('\0'))
                && self.path.encode_utf16().count()
                    + render_args(&self.args).encode_utf16().count()
                    < 30_000,
            "invalid or excessive command-line arguments"
        );
        ensure!(
            self.operation != Operation::Check || self.args.is_empty(),
            "check does not accept arguments"
        );
        Ok(())
    }
}

pub fn valid_path(path: &str) -> bool {
    if path.encode_utf16().count() > 4096
        || !path
            .get(path.len().saturating_sub(4)..)
            .is_some_and(|s| s.eq_ignore_ascii_case(".exe"))
        || path
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '<' | '>' | '|' | '*' | '?' | '/'))
    {
        return false;
    }
    let (parts, min_parts) = if let Some(rest) = path.strip_prefix("\\\\") {
        (rest, 3)
    } else if matches!(path.as_bytes(), [drive, b':', b'\\', ..] if drive.is_ascii_alphabetic()) {
        (&path[3..], 1)
    } else {
        return false;
    };
    parts.split('\\').count() >= min_parts
        && parts
            .split('\\')
            .all(|part| !part.is_empty() && !part.ends_with(['.', ' ']) && !part.contains(':'))
}

pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_owned();
    }
    let mut result = String::from("\"");
    let mut slashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        let escape = if ch == '"' { slashes + 1 } else { 0 };
        result.extend(std::iter::repeat_n('\\', slashes + escape));
        result.push(ch);
        slashes = 0;
    }
    result.extend(std::iter::repeat_n('\\', slashes * 2));
    result.push('"');
    result
}

pub fn render_args(args: &[String]) -> String {
    args.iter()
        .map(|s| quote_arg(s))
        .collect::<Vec<_>>()
        .join(" ")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Deny,
    Elevate,
    DropRights,
}

#[derive(Debug)]
pub struct Response {
    pub version: u32,
    pub request_id: Option<Uuid>,
    pub action: Action,
    pub rule_id: Option<String>,
    pub pid: Option<u32>,
    pub reason: String,
}

#[derive(Debug)]
pub struct Caller<'a> {
    pub sid: &'a str,
    pub enabled_group_sids: Vec<&'a str>,
    pub deny_only_group_sids: Vec<&'a str>,
}

#[derive(Clone, Debug)]
pub struct FileFacts {
    pub path: String,
    pub user_writable: bool,
    pub sha256: [u8; 32],
    pub authenticode_sha256: [u8; 32],
    pub authenticode_sha1: Option<[u8; 20]>,
    pub publisher: Option<Signer>,
    pub version: Option<ExecutableVersion>,
}

#[derive(Clone, Debug)]
pub struct Signer {
    pub common_name: String,
    pub distinguished_name: String,
    pub ca_tbs_hashes: Vec<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Template {
    Elevated { no_child: bool },
    Restricted { low: bool },
}

#[derive(Debug)]
pub struct Decision<'a> {
    pub action: Action,
    pub rule_id: Option<&'a str>,
    pub reason: &'static str,
    pub template: Option<Template>,
    pub stage: bool,
    pub deadline: Option<i64>,
    pub max_duration: Option<u64>,
}

impl<'a> Decision<'a> {
    fn deny(rule_id: Option<&'a str>, reason: &'static str) -> Self {
        Self {
            action: Action::Deny,
            rule_id,
            reason,
            template: None,
            stage: false,
            deadline: None,
            max_duration: None,
        }
    }
}

pub fn evaluate<'a>(
    bundle: &'a Bundle,
    caller: &Caller<'_>,
    file: &FileFacts,
    req: &Request,
    now: i64,
) -> Decision<'a> {
    if !(bundle.issued_at..bundle.expires_at).contains(&now) {
        return Decision::deny(None, "policy expired");
    }
    let Some(policy) = &bundle.broker_rules else {
        return Decision::deny(None, "no broker policy");
    };
    let mut best = None;
    let mut tied = false;
    for rule in &policy.rules {
        if rule.file_kind != FileKind::Exe as i32
            || rule.not_before.is_some_and(|start| now < start)
            || rule.not_after.is_some_and(|end| now >= end)
            || !in_scope(rule, caller)
        {
            continue;
        }
        let rank = match specificity(rule, file) {
            Ok(Some(rank)) => rank,
            Ok(None) => continue,
            Err(()) => {
                return Decision::deny(Some(&rule.id), "policy requires unsupported file evidence")
            }
        };
        if matches!(rule.action, Some(rule::Action::Deny(_))) {
            return Decision::deny(Some(&rule.id), "policy explicitly denies this file");
        }
        let execution_rule = matches!(
            rule.action,
            Some(rule::Action::Elevate(_) | rule::Action::DropRightsTemplate(_))
        );
        let priority = (execution_rule, rank, std::cmp::Reverse(rule.priority));
        match best {
            Some((current, _)) if priority == current => tied = true,
            Some((current, _)) if priority < current => {}
            _ => {
                best = Some((priority, rule));
                tied = false;
            }
        }
    }
    let Some((_, rule)) = best else {
        return Decision::deny(None, "no matching policy rule");
    };
    let id = Some(rule.id.as_str());
    if tied {
        return Decision::deny(id, "ambiguous policy rules");
    }
    if !conditions_match(rule, &req.args) {
        return Decision::deny(id, "rule conditions were not met");
    }
    let mut decision = Decision {
        action: Action::Allow,
        rule_id: id,
        reason: "policy approved",
        template: None,
        stage: false,
        deadline: Some(
            rule.not_after
                .unwrap_or(bundle.expires_at)
                .min(bundle.expires_at),
        ),
        max_duration: None,
    };
    match rule.action.as_ref() {
        Some(rule::Action::Elevate(elevation)) => {
            if matches!(
                rule.matcher
                    .as_ref()
                    .and_then(|matcher| matcher.value.as_ref()),
                Some(matcher::Value::Path(_))
            ) {
                return Decision::deny(id, "path-only rules cannot authorize elevation");
            }
            if elevation.flow != ElevationFlow::Auto as i32 {
                return Decision::deny(id, "policy requires an approval workflow");
            }
            if rule
                .conditions
                .as_ref()
                .and_then(|c| c.arguments.as_ref())
                .is_none()
                && !req.args.is_empty()
            {
                return Decision::deny(id, "elevation arguments require a signed constraint");
            }
            let no_child = match elevation.template_id.as_str() {
                "elev.app" | "elev.installer" => false,
                "elev.app.nochild" => true,
                _ => return Decision::deny(id, "unknown elevation template"),
            };
            decision.action = Action::Elevate;
            decision.template = Some(Template::Elevated { no_child });
            decision.stage = true;
            decision.max_duration = elevation.max_duration_seconds;
        }
        Some(rule::Action::DropRightsTemplate(template)) => {
            let low = match template.as_str() {
                "drop.standard" => false,
                "drop.low" => true,
                _ => return Decision::deny(id, "unknown restriction template"),
            };
            decision.action = Action::DropRights;
            decision.template = Some(Template::Restricted { low });
            decision.stage = file.user_writable;
        }
        Some(rule::Action::Allow(_) | rule::Action::Audit(_)) => {}
        _ => return Decision::deny(id, "unsupported policy action"),
    }
    if !matches!(
        (req.operation, decision.action),
        (Operation::Check, _)
            | (Operation::Elevate, Action::Elevate)
            | (Operation::Drop, Action::DropRights)
    ) {
        return Decision::deny(
            id,
            "policy decision does not authorize the requested action",
        );
    }
    decision
}

fn in_scope(rule: &Rule, caller: &Caller<'_>) -> bool {
    match rule.scope.as_ref().and_then(|scope| scope.value.as_ref()) {
        Some(scope::Value::Everyone(_)) => true,
        Some(scope::Value::Principals(principals)) => principals.sids.iter().any(|sid| {
            sid == caller.sid
                || caller.enabled_group_sids.contains(&sid.as_str())
                || (matches!(rule.action, Some(rule::Action::Deny(_)))
                    && caller.deny_only_group_sids.contains(&sid.as_str()))
        }),
        None => false,
    }
}

fn specificity(rule: &Rule, file: &FileFacts) -> std::result::Result<Option<u8>, ()> {
    Ok(
        match rule
            .matcher
            .as_ref()
            .and_then(|matcher| matcher.value.as_ref())
            .ok_or(())?
        {
            matcher::Value::Hash(hash) => {
                if hash.authenticode_sha256 != file.authenticode_sha256
                    || hash
                        .file_sha256
                        .as_ref()
                        .is_some_and(|value| value != &file.sha256)
                {
                    return Ok(None);
                }
                if let Some(sha1) = &hash.authenticode_sha1 {
                    let actual = file.authenticode_sha1.as_ref().ok_or(())?;
                    if sha1 != actual {
                        return Ok(None);
                    }
                }
                if !hash.page_hashes.is_empty() {
                    return Err(());
                }
                Some(5)
            }
            matcher::Value::Publisher(publisher) => {
                let Some(signer) = &file.publisher else {
                    return Ok(None);
                };
                if !signer.common_name.eq_ignore_ascii_case(&publisher.leaf_cn) {
                    return Ok(None);
                }
                if !publisher.ca_tbs_hash.is_empty() && {
                    if signer.ca_tbs_hashes.is_empty() {
                        return Err(());
                    }
                    !signer.ca_tbs_hashes.contains(&publisher.ca_tbs_hash)
                } {
                    return Ok(None);
                }
                if !publisher.publisher_dn.is_empty()
                    && !signer
                        .distinguished_name
                        .eq_ignore_ascii_case(&publisher.publisher_dn)
                {
                    return Ok(None);
                }
                let version = file.version.as_ref();
                let text_matches = |expected: Option<&String>, actual: Option<&String>| {
                    expected.is_none_or(|wanted| {
                        actual.is_some_and(|seen| wanted.eq_ignore_ascii_case(seen))
                    })
                };
                if !text_matches(
                    publisher.product.as_ref(),
                    version.and_then(|v| v.product_name.as_ref()),
                ) || !text_matches(
                    publisher.original_filename.as_ref(),
                    version.and_then(|v| v.original_filename.as_ref()),
                ) {
                    return Ok(None);
                }
                let fixed = version.and_then(|v| v.fixed_file_version);
                if publisher.min_version.as_deref().is_some_and(|min| {
                    fixed
                        .zip(common_policy::version_parts(min))
                        .is_none_or(|(a, b)| a < b)
                }) || publisher.max_version.as_deref().is_some_and(|max| {
                    fixed
                        .zip(common_policy::version_parts(max))
                        .is_none_or(|(a, b)| a > b)
                }) {
                    return Ok(None);
                }
                Some(if publisher.original_filename.is_some() {
                    4
                } else if publisher.product.is_some() {
                    3
                } else {
                    2
                })
            }
            matcher::Value::Path(pattern) => {
                let matched = path_matches(pattern, &file.path);
                if matched
                    && file.user_writable
                    && !matches!(rule.action, Some(rule::Action::Deny(_)))
                {
                    return Ok(None);
                }
                matched.then_some(1)
            }
            matcher::Value::Package(_) => return Err(()),
        },
    )
}

fn path_matches(pattern: &str, path: &str) -> bool {
    let normalize = |input: &str| {
        input
            .strip_prefix("\\\\?\\")
            .unwrap_or(input)
            .to_ascii_lowercase()
    };
    let pattern = normalize(pattern);
    let path = normalize(path);
    if let Some(prefix) = pattern.strip_suffix("\\*.exe") {
        return path
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_prefix('\\'))
            .is_some_and(|leaf| !leaf.contains('\\') && leaf.ends_with(".exe"));
    }
    pattern == path
}

fn conditions_match(rule: &Rule, args: &[String]) -> bool {
    let Some(conditions) = &rule.conditions else {
        return true;
    };
    if conditions.require_online
        || conditions.motw_max_zone.is_some()
        || conditions.max_uses.is_some()
    {
        return false;
    }
    match &conditions.arguments {
        Some(Arguments::Exact(value)) => &render_args(args) == value,
        Some(Arguments::Prefix(value)) => {
            let command = render_args(args);
            command == *value
                || command
                    .strip_prefix(value)
                    .is_some_and(|tail| tail.starts_with(' '))
        }
        Some(Arguments::AllowList(allowed)) => allowed.values.contains(&render_args(args)),
        None => true,
    }
}

pub fn unix_seconds() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyCache {
    pub highest: u64,
    pub digest: Option<[u8; 32]>,
    pub envelope_hex: Option<String>,
}

pub struct PolicyTrust<'a> {
    pub roots: &'a [VerifyingKey],
    pub revoked: &'a [String],
    pub group: &'a str,
}

impl PolicyCache {
    pub fn bundle(&self, trust: &PolicyTrust<'_>, now: i64) -> Result<Bundle> {
        let hex = self
            .envelope_hex
            .as_deref()
            .context("no verified policy available")?;
        let raw = decode_envelope(hex)?;
        ensure!(
            self.digest == Some(Sha256::digest(&raw).into()),
            "policy cache digest mismatch"
        );
        let bundle = verify(&raw, self.highest.saturating_sub(1), trust, now)?;
        ensure!(
            bundle.version == self.highest,
            "policy cache version mismatch"
        );
        Ok(bundle)
    }

    pub fn receive(&self, hex: &str, trust: &PolicyTrust<'_>, now: i64) -> Result<Self> {
        if hex.is_empty() {
            return Ok(Self {
                highest: self.highest,
                digest: self.digest,
                envelope_hex: None,
            });
        }
        let raw = decode_envelope(hex)?;
        let digest = Sha256::digest(&raw).into();
        let floor = if self.digest == Some(digest) {
            self.highest.saturating_sub(1)
        } else {
            self.highest
        };
        let verified = verify(&raw, floor, trust, now)?;
        Ok(Self {
            highest: verified.version,
            digest: Some(digest),
            envelope_hex: Some(hex.into()),
        })
    }
}

fn decode_envelope(value: &str) -> Result<Vec<u8>> {
    ensure!(
        value.len() <= MAX_ENVELOPE_BYTES * 2,
        "oversized policy envelope"
    );
    Ok(hex::decode(value)?)
}

fn verify(bytes: &[u8], highest: u64, trust: &PolicyTrust<'_>, now: i64) -> Result<Bundle> {
    let envelope = SignedEnvelope::decode(bytes)?;
    let bundle = common_crypto::verify_bundle(
        &envelope,
        &Trust {
            roots: trust.roots,
            revoked_key_ids: trust.revoked,
            trusted_unix_seconds: now,
        },
        trust.group,
        highest,
    )?;
    ensure!(bundle.expires_at > now, "policy expired");
    validate_policy(
        bundle
            .broker_rules
            .as_ref()
            .context("missing broker rules")?,
    )?;
    Ok(bundle)
}

fn validate_policy(policy: &Policy) -> Result<()> {
    use std::collections::HashSet;
    let mut ids = HashSet::new();
    for rule in &policy.rules {
        ensure!(
            rule.id.len() <= 128 && !rule.id.is_empty() && ids.insert(&rule.id),
            "invalid or repeated rule ID"
        );
        ensure!(
            FileKind::try_from(rule.file_kind).is_ok() && rule.action.is_some(),
            "invalid rule action or file kind"
        );
        match rule.scope.as_ref().and_then(|scope| scope.value.as_ref()) {
            Some(scope::Value::Everyone(_)) => {}
            Some(scope::Value::Principals(list))
                if !list.sids.is_empty()
                    && list.sids.iter().all(|s| common_policy::valid_sid(s)) => {}
            _ => bail!("invalid rule scope"),
        }
        match rule
            .matcher
            .as_ref()
            .and_then(|matcher| matcher.value.as_ref())
        {
            Some(matcher::Value::Hash(hash)) => ensure!(
                hash.authenticode_sha256.len() == 32
                    && hash.file_sha256.as_ref().is_none_or(|v| v.len() == 32)
                    && hash
                        .authenticode_sha1
                        .as_ref()
                        .is_none_or(|v| v.len() == 20),
                "invalid hash matcher"
            ),
            Some(matcher::Value::Publisher(publisher)) => {
                ensure!(
                    !publisher.leaf_cn.is_empty()
                        && (publisher.ca_tbs_hash.is_empty()
                            || [20, 32, 48, 64].contains(&publisher.ca_tbs_hash.len())),
                    "invalid publisher matcher"
                );
                for version in [&publisher.min_version, &publisher.max_version]
                    .into_iter()
                    .flatten()
                {
                    ensure!(
                        common_policy::version_parts(version).is_some(),
                        "invalid publisher version bound"
                    );
                }
            }
            Some(matcher::Value::Path(path)) if rule.file_kind == FileKind::Exe as i32 => {
                let expanded = path
                    .strip_prefix("%OSDRIVE%")
                    .map(|suffix| format!("C:{suffix}"));
                let path = expanded.as_deref().unwrap_or(path);
                let example = path
                    .strip_suffix("\\*.exe")
                    .map(|prefix| format!("{prefix}\\app.exe"));
                ensure!(
                    valid_path(example.as_deref().unwrap_or(path)),
                    "unsupported EXE path matcher"
                );
            }
            Some(matcher::Value::Path(path)) => ensure!(!path.is_empty(), "invalid path matcher"),
            Some(matcher::Value::Package(_)) => {}
            None => bail!("missing file matcher"),
        }
        if let Some(rule::Action::Elevate(elevate)) = &rule.action {
            ensure!(
                ElevationFlow::try_from(elevate.flow).is_ok()
                    && elevate.max_duration_seconds != Some(0),
                "invalid elevation parameters"
            );
        }
    }
    Ok(())
}

pub trait SuspendedProcess {
    fn pid(&self) -> u32;
    fn image_id(&self) -> Result<ExtendedFileId>;
    fn resume(&mut self) -> Result<u32>;
    fn terminate(&mut self);
}

pub trait Executor {
    type Child: SuspendedProcess;
    fn start_suspended(&self, request: &Request, decision: &Decision<'_>) -> Result<Self::Child>;
}

pub fn execute<E: Executor, G>(
    executor: &E,
    request: &Request,
    decision: &Decision<'_>,
    expected: ExtendedFileId,
    before_resume: impl FnOnce(u32) -> Result<G>,
) -> Result<(u32, E::Child)> {
    ensure!(
        decision.template.is_some() && request.operation != Operation::Check,
        "execution is not authorized"
    );
    let mut child = executor.start_suspended(request, decision)?;
    let result = (|| {
        ensure!(
            child.image_id()? == expected,
            "suspended process image identity mismatch"
        );
        let _authorization = before_resume(child.pid())?;
        child.resume()
    })();
    if result.is_err() {
        child.terminate();
    }
    result.map(|pid| (pid, child))
}

pub fn verify_staged_copy(expected: [u8; 32], actual: [u8; 32]) -> Result<()> {
    ensure!(expected == actual, "staged executable hash mismatch");
    Ok(())
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::dispatch;
