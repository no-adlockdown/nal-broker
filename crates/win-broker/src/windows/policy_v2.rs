use crate::wire::v2::FileEvidence;
use crate::{conditions_match, Decision, FileFacts, Request, Template};
use crate::{Action, Caller, Operation};
use anyhow::{anyhow, bail, ensure, Context, Result};
use common_policy::signer_attributes;
use common_proto::{
    m2::{
        rule_v2::{Execution, Selector},
        Attributes, BundleV2, RuleV2,
    },
    scope, Conditions, FileKind, Rule,
};

pub fn file_kind(evidence: &FileEvidence) -> FileKind {
    match () {
        _ if evidence.is_msi => FileKind::Msi,
        _ if evidence.is_pe && evidence.final_path.to_ascii_lowercase().ends_with(".dll") => {
            FileKind::Dll
        }
        _ if evidence.is_pe && evidence.final_path.to_ascii_lowercase().ends_with(".exe") => {
            FileKind::Exe
        }
        _ => FileKind::Script,
    }
}

pub fn authorize<'a>(
    bundle: &'a BundleV2,
    caller: &Caller<'_>,
    facts: &FileFacts,
    evidence: &FileEvidence,
    request: &Request,
    now: i64,
    online: bool,
) -> Result<(Decision<'a>, Option<bool>)> {
    let rules = matching(bundle, caller, facts, evidence, now)?;
    let mut eligible = rules
        .into_iter()
        .filter(|(_, rule)| {
            (matches!(rule.action, 3 | 4) || request.operation == Operation::Check)
                && conditions_apply(rule.conditions.as_ref(), evidence, &request.args, online)
        })
        .collect::<Vec<_>>();
    eligible.sort_unstable_by_key(|(rank, _)| *rank);
    let (rank, rule) = eligible.pop().context("no matching policy rule")?;
    ensure!(
        eligible
            .last()
            .is_none_or(|(previous, _)| *previous != rank),
        "ambiguous matching policy rules"
    );
    let mut decision = Decision {
        action: Action::Allow,
        rule_id: Some(rule.id.as_str()),
        reason: "policy approved",
        template: None,
        stage: false,
        deadline: Some(rule.end.unwrap_or(bundle.expires).min(bundle.expires)),
        max_duration: None,
    };
    let consent = match &rule.execution {
        Some(Execution::Elevation(spec))
            if matches!(request.operation, Operation::Check | Operation::Elevate) =>
        {
            decision.action = Action::Elevate;
            decision.stage = spec.require_staging;
            decision.template = Some(template(&spec.template_id)?);
            decision.max_duration = spec.max_duration_seconds;
            if request.operation == Operation::Check {
                None
            } else {
                let constrained = rule
                    .conditions
                    .as_ref()
                    .is_some_and(|c| c.arguments.is_some());
                crate::m2::requires_consent(
                    spec.flow,
                    false,
                    !request.args.is_empty(),
                    constrained,
                )?
            }
        }
        Some(Execution::DropTemplateId(id))
            if matches!(request.operation, Operation::Check | Operation::Drop) =>
        {
            decision.action = Action::DropRights;
            decision.template = Some(template(id)?);
            decision.stage = evidence.user_writable;
            None
        }
        None if request.operation == Operation::Check => None,
        _ => bail!("policy rule does not authorize the requested action"),
    };
    Ok((decision, consent))
}

pub fn template(id: &str) -> Result<Template> {
    match id {
        "elev.app" | "elev.installer" => Ok(Template::Elevated { no_child: false }),
        "elev.app.nochild" => Ok(Template::Elevated { no_child: true }),
        "drop.standard" => Ok(Template::Restricted { low: false }),
        "drop.low" => Ok(Template::Restricted { low: true }),
        _ => bail!("unsupported execution template"),
    }
}

fn conditions_apply(
    c: Option<&Conditions>,
    e: &FileEvidence,
    args: &[String],
    online: bool,
) -> bool {
    let Some(c) = c else { return true };
    if (c.require_online && !online) || c.max_uses.is_some() {
        return false;
    }
    if c.motw_max_zone
        .is_some_and(|max| e.user_writable || e.motw_zone.is_none_or(|zone| zone > max))
    {
        return false;
    }
    let mut conditions = c.clone();
    conditions.require_online = false;
    conditions.motw_max_zone = None;
    conditions_match(
        &Rule {
            conditions: Some(conditions),
            ..Default::default()
        },
        args,
    )
}

pub fn matching<'a>(
    bundle: &'a BundleV2,
    caller: &Caller<'_>,
    f: &FileFacts,
    e: &FileEvidence,
    now: i64,
) -> Result<Vec<(u8, &'a RuleV2)>> {
    ensure!(
        (bundle.issued..bundle.expires).contains(&now),
        "policy expired"
    );
    let mut matches = Vec::new();
    for rule in &bundle.rules {
        if rule.kind != file_kind(e) as i32
            || rule.start.is_some_and(|start| now < start)
            || rule.end.is_some_and(|end| now >= end)
            || !in_scope(rule, caller)
        {
            continue;
        }
        if let Some(rank) = selector(rule, f, e)? {
            ensure!(
                rule.action != 2,
                "policy explicitly denies this file ({})",
                rule.id
            );
            matches.push((rank, rule));
        }
    }
    Ok(matches)
}

fn in_scope(rule: &RuleV2, caller: &Caller<'_>) -> bool {
    match rule.scope.as_ref().and_then(|scope| scope.value.as_ref()) {
        Some(scope::Value::Everyone(_)) => true,
        Some(scope::Value::Principals(sids)) => sids.sids.iter().any(|sid| {
            sid == caller.sid
                || caller.enabled_group_sids.contains(&sid.as_str())
                || (rule.action == 2 && caller.deny_only_group_sids.contains(&sid.as_str()))
        }),
        None => false,
    }
}

fn selector(rule: &RuleV2, f: &FileFacts, e: &FileEvidence) -> Result<Option<u8>> {
    let rank = match rule.selector.as_ref().context("missing rule selector")? {
        Selector::Hash(hash) => {
            if hash.file_sha256.as_deref() != Some(f.sha256.as_slice()) {
                return Ok(None);
            }
            if hash.authenticode_sha256 != e.authenticode_sha256 {
                ensure!(
                    !e.authenticode_sha256.is_empty(),
                    "required CI hash unavailable"
                );
                return Ok(None);
            }
            if hash.authenticode_sha1.is_some() && hash.authenticode_sha1 != e.authenticode_sha1 {
                ensure!(
                    e.authenticode_sha1.is_some(),
                    "required CI SHA-1 unavailable"
                );
                return Ok(None);
            }
            if hash.applocker_hash.is_some() && hash.applocker_hash != e.applocker_hash {
                ensure!(
                    e.applocker_hash.is_some(),
                    "required AppLocker hash unavailable"
                );
                return Ok(None);
            }
            if !hash.page_hashes.is_empty() {
                ensure!(
                    !e.ci_page_hashes.is_empty(),
                    "required CI page hashes unavailable"
                );
                if hash.page_hashes != e.ci_page_hashes {
                    return Ok(None);
                }
            }
            Some(4)
        }
        Selector::SignerAndAttrs(signer) => {
            let p = signer.publisher.as_ref().context("missing publisher")?;
            let attrs = signer_attributes(signer).map_err(|error| anyhow!(error))?;
            let Some(observed) = &f.publisher else {
                ensure!(
                    !e.signature_trusted && (e.signature_source == "Unsigned" || rule.action != 2),
                    "required publisher evidence unavailable"
                );
                return Ok(None);
            };
            (e.signature_trusted
                && observed.common_name.eq_ignore_ascii_case(&p.leaf_cn)
                && observed
                    .distinguished_name
                    .eq_ignore_ascii_case(&p.publisher_dn)
                && observed.ca_tbs_hashes.contains(&p.ca_tbs_hash)
                && attributes(&attrs, f, e))
            .then_some(3)
        }
        Selector::DeviceDenyAttrs(attrs) => attributes(attrs, f, e).then_some(2),
        Selector::ManagedPath(path) => {
            let path = path.to_uppercase();
            let actual = e.final_path.to_uppercase();
            ((actual == path
                || actual
                    .strip_prefix(&path)
                    .is_some_and(|rest| rest.starts_with('\\')))
                && (rule.action == 2 || !e.user_writable))
                .then_some(1)
        }
    };
    Ok(rank)
}

fn attributes(a: &Attributes, facts: &FileFacts, evidence: &FileEvidence) -> bool {
    let fixed = facts.version.as_ref().and_then(|v| v.fixed_file_version);
    let min = a
        .min_version
        .as_deref()
        .and_then(common_policy::version_parts);
    let max = a
        .max_version
        .as_deref()
        .and_then(common_policy::version_parts);
    [
        (&a.product, &evidence.product_name),
        (&a.company, &evidence.company_name),
        (&a.original_filename, &evidence.original_filename),
        (&a.internal_name, &evidence.internal_name),
        (&a.description, &evidence.file_description),
    ]
    .into_iter()
    .all(|(expected, actual)| expected.as_ref().is_none_or(|wanted| wanted == actual))
        && min.is_none_or(|min| fixed.is_some_and(|found| found >= min))
        && max.is_none_or(|max| fixed.is_some_and(|found| found <= max))
}
