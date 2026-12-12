use anyhow::{bail, Result};
use common_proto::{
    conditions, matcher, rule, scope, Bundle, Conditions, Elevate, ElevationFlow, Empty, Hash,
    KeyCert, Matcher, PayloadType, Policy, Rule, Scope, Sids,
};
use ed25519_dalek::SigningKey;
use prost::Message;
use std::cell::RefCell;
use uuid::Uuid;
use win_broker::{
    evaluate, execute, quote_arg, verify_staged_copy, Action, Caller, Decision, Executor,
    FileFacts, Operation, PolicyCache, PolicyTrust, Request, SuspendedProcess, Template,
    SCHEMA_VERSION,
};
use win_common::ExtendedFileId;

const SID: &str = "S-1-5-21-1-2-3-1000";
const GROUP: &str = "S-1-5-21-1-2-3-1010";
const AUTH_HASH: [u8; 32] = [11; 32];
const FLAT_HASH: [u8; 32] = [23; 32];
const NOW: i64 = 100;

fn request(operation: Operation) -> Request {
    Request {
        version: SCHEMA_VERSION,
        request_id: Uuid::new_v4(),
        operation,
        path: r"C:\Program Files\NAL\fixture.exe".into(),
        args: vec![],
    }
}

fn caller() -> Caller<'static> {
    Caller {
        sid: SID,
        enabled_group_sids: vec![GROUP],
        deny_only_group_sids: vec![],
    }
}

fn facts(user_writable: bool) -> FileFacts {
    FileFacts {
        path: request(Operation::Check).path,
        user_writable,
        sha256: FLAT_HASH,
        authenticode_sha256: AUTH_HASH,
        authenticode_sha1: None,
        publisher: None,
        version: None,
    }
}

fn hash_rule(id: &str, action: rule::Action) -> Rule {
    Rule {
        id: id.into(),
        matcher: Some(Matcher {
            value: Some(matcher::Value::Hash(Hash {
                authenticode_sha256: AUTH_HASH.to_vec(),
                file_sha256: Some(FLAT_HASH.to_vec()),
                ..Hash::default()
            })),
        }),
        scope: Some(Scope {
            value: Some(scope::Value::Principals(Sids {
                sids: vec![GROUP.into()],
            })),
        }),
        action: Some(action),
        ..Rule::default()
    }
}

fn elevate(id: &str) -> Rule {
    hash_rule(
        id,
        rule::Action::Elevate(Elevate {
            template_id: "elev.app.nochild".into(),
            flow: ElevationFlow::Auto as i32,
            ..Elevate::default()
        }),
    )
}

fn bundle(rules: Vec<Rule>) -> Bundle {
    Bundle {
        version: 7,
        host_group_id: "lab".into(),
        issued_at: 50,
        expires_at: 150,
        broker_rules: Some(Policy {
            rules,
            ..Policy::default()
        }),
        ..Bundle::default()
    }
}

#[test]
fn validates_request_schema_paths_and_uuid_before_authorizing() {
    let mut req = request(Operation::Elevate);
    assert!(req.validate().is_ok());
    req.request_id = Uuid::nil();
    assert!(req.validate().is_err());
    req.request_id = Uuid::new_v4();
    req.version = 2;
    assert!(req.validate().is_err());
    req.version = SCHEMA_VERSION;
    for path in [
        r"C:fixture.exe",
        r"C:\file.exe:fixture.exe",
        r"C:\some\..\app.exe",
        r"\\.\C$\app.exe",
        r"\\?\C:\app.exe",
        r"C:\dir. \app.exe",
        r"C:\app.dll",
    ] {
        req.path = path.into();
        assert!(req.validate().is_err(), "{path}");
    }
    req.path = r"\\lab\share\Fixture.exe".into();
    assert!(req.validate().is_ok());

    use win_broker::wire::BrokerRequest;
    let mut wire = BrokerRequest::from(req);
    // Unknown fields cannot supply identity, which is carried outside this message.
    let mut encoded = wire.encode_to_vec();
    encoded.extend_from_slice(&[0x30, 0x2a]);
    let decoded = Request::try_from(BrokerRequest::decode(encoded.as_slice()).unwrap()).unwrap();
    assert!(decoded.validate().is_ok());
    wire.operation = 999;
    assert!(Request::try_from(wire).is_err());
}

#[test]
fn windows_argument_quoting_preserves_argument_boundaries() {
    assert_eq!(quote_arg(""), r#""""#);
    assert_eq!(quote_arg("simple"), "simple");
    assert_eq!(quote_arg(r#"C:\my folder\"#), r#""C:\my folder\\""#);
    assert_eq!(quote_arg(r#"ab\"c"#), r#""ab\\\"c""#);
}

#[test]
fn checks_all_actions_and_never_upgrades_allow_or_drop() {
    for (action, expected) in [
        (rule::Action::Allow(Empty {}), Action::Allow),
        (
            rule::Action::DropRightsTemplate("drop.low".into()),
            Action::DropRights,
        ),
        (rule::Action::Deny(Empty {}), Action::Deny),
    ] {
        let signed = bundle(vec![hash_rule("action", action)]);
        assert_eq!(
            evaluate(
                &signed,
                &caller(),
                &facts(false),
                &request(Operation::Check),
                NOW
            )
            .action,
            expected
        );
        assert_eq!(
            evaluate(
                &signed,
                &caller(),
                &facts(false),
                &request(Operation::Elevate),
                NOW
            )
            .action,
            Action::Deny
        );
        let drop = evaluate(
            &signed,
            &caller(),
            &facts(false),
            &request(Operation::Drop),
            NOW,
        );
        assert_eq!(
            drop.template,
            (expected == Action::DropRights).then_some(Template::Restricted { low: true })
        );
    }
}

#[test]
fn deny_beats_allow_and_deny_only_groups_cannot_elevate() {
    let deny = hash_rule("deny", rule::Action::Deny(Empty {}));
    let signed = bundle(vec![elevate("elevate"), deny]);
    let mut caller = caller();
    caller.deny_only_group_sids = vec![GROUP];
    caller.enabled_group_sids.clear();
    let req = request(Operation::Elevate);
    let result = evaluate(&signed, &caller, &facts(false), &req, NOW);
    assert_eq!(result.rule_id, Some("deny"));
    assert_eq!(result.action, Action::Deny);

    let signed = bundle(vec![elevate("elevate")]);
    assert_eq!(
        evaluate(&signed, &caller, &facts(false), &req, NOW).action,
        Action::Deny
    );
}

#[test]
fn hash_elevation_marks_writable_images_for_staging_and_enforces_args() {
    let mut preferred = elevate("exact");
    preferred.conditions = Some(Conditions {
        arguments: Some(conditions::Arguments::Exact("--read-only".into())),
        ..Conditions::default()
    });
    let mut fallback = elevate("fallback");
    fallback.priority = 20;
    let signed = bundle(vec![preferred, fallback]);
    let mut req = request(Operation::Elevate);
    req.args = vec!["--read-only".into()];
    let decision = evaluate(&signed, &caller(), &facts(true), &req, NOW);
    assert_eq!(
        decision.template,
        Some(Template::Elevated { no_child: true })
    );
    assert!(decision.stage);
    req.args.push("--other".into());
    let decision = evaluate(&signed, &caller(), &facts(true), &req, NOW);
    assert_eq!(decision.rule_id, Some("exact"));
    assert_eq!(decision.action, Action::Deny);
    assert!(verify_staged_copy(FLAT_HASH, FLAT_HASH).is_ok());
    assert!(verify_staged_copy(FLAT_HASH, AUTH_HASH).is_err());
}

#[test]
fn denies_approval_rules_and_path_only_elevation() {
    let mut rule = elevate("approval");
    let Some(rule::Action::Elevate(action)) = &mut rule.action else {
        unreachable!()
    };
    action.flow = ElevationFlow::Approval as i32;
    let req = request(Operation::Elevate);
    let signed = bundle(vec![rule]);
    assert_eq!(
        evaluate(&signed, &caller(), &facts(false), &req, NOW).action,
        Action::Deny
    );

    let mut rule = elevate("path");
    rule.matcher = Some(Matcher {
        value: Some(matcher::Value::Path(req.path.clone())),
    });
    let signed = bundle(vec![rule]);
    assert_eq!(
        evaluate(&signed, &caller(), &facts(false), &req, NOW).action,
        Action::Deny
    );
}

#[test]
fn verifies_signatures_scope_expiry_and_persisted_rollback_floor() {
    let root = SigningKey::from_bytes(&[4; 32]);
    let key = SigningKey::from_bytes(&[5; 32]);
    let cert = common_crypto::certify(
        &root,
        &KeyCert {
            key_id: "lab-online".into(),
            public_key: key.verifying_key().to_bytes().to_vec(),
            usages: vec![PayloadType::Bundle as i32],
            not_before: 50,
            not_after: 145,
        },
    );
    let roots = [root.verifying_key()];
    let trust = PolicyTrust {
        roots: &roots,
        revoked: &[],
        group: "lab",
    };
    let signed = bundle(vec![elevate("rule")]);
    let encode = |bundle: &Bundle| {
        hex::encode(common_crypto::sign_bundle(&key, &cert, bundle).encode_to_vec())
    };
    let raw = encode(&signed);
    let cache = PolicyCache::default().receive(&raw, &trust, NOW).unwrap();
    assert_eq!(cache.bundle(&trust, NOW).unwrap().version, 7);
    assert!(cache.bundle(&trust, 146).is_err());
    let wrong = PolicyTrust {
        group: "other",
        ..trust
    };
    assert!(cache.bundle(&wrong, NOW).is_err());
    let revoked = ["lab-online".into()];
    let revoked = PolicyTrust {
        revoked: &revoked,
        ..trust
    };
    assert!(cache.bundle(&revoked, NOW).is_err());
    let mut corrupted = common_crypto::sign_bundle(&key, &cert, &signed);
    corrupted.signature[0] ^= 1;
    assert!(cache
        .receive(&hex::encode(corrupted.encode_to_vec()), &trust, NOW)
        .is_err());

    let disabled = cache.receive("", &trust, NOW).unwrap();
    let restored: PolicyCache =
        serde_json::from_slice(&serde_json::to_vec(&disabled).unwrap()).unwrap();
    assert!(restored.bundle(&trust, NOW).is_err());
    assert!(restored.receive(&raw, &trust, NOW).is_ok());
    assert!(restored
        .receive(
            &encode(&Bundle {
                version: 6,
                ..signed.clone()
            }),
            &trust,
            NOW
        )
        .is_err());
    assert!(restored
        .receive(
            &encode(&Bundle {
                expires_at: 151,
                ..signed
            }),
            &trust,
            NOW
        )
        .is_err());
}

struct Mock<'a> {
    id: ExtendedFileId,
    log: &'a RefCell<Vec<&'static str>>,
}

impl<'a> Executor for Mock<'a> {
    type Child = Mock<'a>;
    fn start_suspended(&self, _: &Request, _: &Decision<'_>) -> Result<Self::Child> {
        self.log.borrow_mut().push("suspend");
        Ok(Self {
            id: self.id,
            log: self.log,
        })
    }
}
impl SuspendedProcess for Mock<'_> {
    fn pid(&self) -> u32 {
        123
    }
    fn image_id(&self) -> Result<ExtendedFileId> {
        self.log.borrow_mut().push("identity");
        Ok(self.id)
    }
    fn resume(&mut self) -> Result<u32> {
        self.log.borrow_mut().push("resume");
        Ok(self.pid())
    }
    fn terminate(&mut self) {
        self.log.borrow_mut().push("terminate");
    }
}

#[test]
fn verifies_suspended_image_and_audit_before_resuming_or_terminates() {
    let log = RefCell::new(vec![]);
    let id = ExtendedFileId {
        volume_serial_number: 10,
        file_id: [9; 16],
    };
    let executor = Mock { id, log: &log };
    let signed = bundle(vec![elevate("elevate")]);
    let req = request(Operation::Elevate);
    let decision = evaluate(&signed, &caller(), &facts(true), &req, NOW);
    let replacement = ExtendedFileId {
        volume_serial_number: 11,
        ..id
    };
    assert!(
        execute(&executor, &req, &decision, replacement, |_| -> Result<()> {
            panic!("mismatched image reached audit")
        })
        .is_err()
    );
    assert_eq!(log.take(), ["suspend", "identity", "terminate"]);

    assert!(execute(&executor, &req, &decision, id, |_| -> Result<()> {
        log.borrow_mut().push("audit");
        bail!("audit unavailable")
    })
    .is_err());
    assert_eq!(log.take(), ["suspend", "identity", "audit", "terminate"]);

    let (pid, _) = execute(&executor, &req, &decision, id, |pid| {
        assert_eq!(pid, 123);
        log.borrow_mut().push("audit");
        Ok(())
    })
    .unwrap();
    assert_eq!(pid, 123);
    assert_eq!(log.take(), ["suspend", "identity", "audit", "resume"]);
}
