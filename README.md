# nal-broker v0.3.0

`NalBroker` runs as a LocalSystem Windows service. `nal-run.exe` submits an
explicit request from the interactive user's session. The user channel carries
versioned Protobuf requests and replies. The separate SYSTEM-only agent channel
carries signed policy and `common_proto::Event` JSON over the authenticated
`nal-winbase` pipe transport.

The broker preserves `Broker.v1` and the legacy `Internal.v1` JSON
endpoint. The separate SYSTEM-only `Internal.v2` endpoint carries up to 4 MiB
of raw signed envelope bytes and relays approval submissions to the enrolled
agent. A v2 bundle first raises the durable policy floor and blocks execution
while prepared. The broker activates it after the authenticated agent reports
successful OS application of the same version and digest. The two services
must use the same enrolled host ID, group, target generation, and trust roots.

The broker keeps a protected pending request and grant ledger under
`broker-data`. At execution it rechecks the caller's SID and logon session, the
file's SHA-256 and NTFS identity, the approved argument vector, the active
policy, and any required consent. It commits the grant use before starting the
process. Serving a grant requires fresh signed gateway time. Preserve
`broker-data`, including `grants.sqlite` and `grants.initialized`, across
upgrades and backups.

## Build

The workspace pins `nal-common` and `nal-winbase` to `v0.3.0` over HTTPS. The Linux host needs Rust, `protoc`, and
`cargo-xwin`.

```sh
cargo test --locked
export CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS='-C target-feature=+crt-static'
cargo xwin build --release --locked --target x86_64-pc-windows-msvc
for name in nal-broker nal-run nal-tray; do
  llvm-readobj --coff-imports "target/x86_64-pc-windows-msvc/release/$name.exe"
done
```

The output contains three x64 PE executables, with `nal-tray.exe` using the
Windows GUI subsystem. The three binaries use the static MSVC runtime.
The tray builds against native Win32 and Shell APIs.

## Win10 and Win11 lab setup

1. Use 64-bit Windows PowerShell as an administrator. Install `nal-broker.exe`, `nal-run.exe`, `nal-tray.exe`, and `nal-agent.exe`
   side by side in the protected `C:\Program Files\NAL` directory. Sign
   `nal-tray.exe` with the deployment code-signing certificate and trust its
   chain on both guests for the High IL consent path. Enroll the agent according to its
   README. Record the host ID shown by enrollment and the host group configured
   on the policy server. Copy the authentic server `root.pub` (32 raw bytes)
   to a protected provisioning directory.
2. Provision the broker and register its own-process service on each VM.
   Replace the host ID and root key path below. This example assumes a fresh
   install and the server's default host group.

   ```powershell
   $install = Join-Path $env:ProgramFiles 'NAL'
   $data = Join-Path $install 'broker-data'
   New-Item -ItemType Directory -Path $data | Out-Null
   icacls.exe $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
   if ($LASTEXITCODE) { throw 'Broker state ACL installation failed' }
   New-Item -ItemType Directory -Path "$data\work","$data\audit" | Out-Null
   $keyPath = 'C:\NALSetup\root.pub'
   $root = [IO.File]::ReadAllBytes($keyPath)
   if ($root.Length -ne 32) { throw 'Expected a 32-byte Ed25519 root key' }
   $config = @{
       host_id = '<enrolled-host-id>'
       host_group_id = 'default'
       target_generation = 1  # Match the agent's enrollment generation
       root_public_keys_hex = @([BitConverter]::ToString($root).Replace('-', ''))
       revoked_key_ids = @()
   } | ConvertTo-Json
   [IO.File]::WriteAllText("$data\config.json", $config, [Text.UTF8Encoding]::new($false))
   & "$install\nal-broker.exe" --install-marker
   if ($LASTEXITCODE) { throw 'Elevation marker installation failed' }
   New-Service -Name NalBroker -DisplayName 'NAL Endpoint Privilege Broker' -StartupType Automatic -BinaryPathName ('"{0}\nal-broker.exe"' -f $install)
   sc.exe failure NalBroker reset= 86400 actions= 'restart/5000/restart/15000/restart/30000'
   sc.exe failureflag NalBroker 1
   Start-Service NalBroker
   .\scripts\register-context-menu.ps1
   .\scripts\register-boot-health-guard.ps1
   ```

3. Run the enrolled agent under SCM as `NalAgent` and LocalSystem. Publish a
   signed bundle with separate EXE fixture rules scoped to a test user or test
   group. For elevation, pin a self-contained benign executable by its
   Authenticode SHA-256 and preferably its flat SHA-256. Use `elev.app.nochild`
   with the `Auto` flow and a short duration. For the drop fixture use
   `drop.standard` or `drop.low`. Wait for the agent to apply the bundle and
   receive its v2 OS application receipt. The agent and broker should both
   report the same applied version before testing execution. Legacy tests can
   be run using the v1 ring before activating the first v2 policy.
4. From the test user's interactive desktop, verify `sc.exe query NalBroker`
   succeeds. The launcher requires `SERVICE_QUERY_STATUS` to verify the
   service PID before sending data. Run these commands from a regular terminal
   for elevation and an elevated administrator terminal for the restricted
   token check, with a signed rule in scope for each caller.

   ```powershell
   $run = Join-Path $env:ProgramFiles 'NAL\nal-run.exe'
   & $run check "$env:USERPROFILE\Downloads\elev-fixture.exe"
   & $run elevate "$env:USERPROFILE\Downloads\elev-fixture.exe"
   & $run drop 'C:\Program Files\NAL\drop-fixture.exe'
   & $run elevate 'C:\Windows\System32\cmd.exe'
   ```

   Compare the returned PIDs with the fixtures' session, user SID, IL and
   groups. Elevation should show High IL, enabled Administrators and the
   marker SID. Check the image path is under `broker-data\work` even when the
   input is the user's Downloads directory. The drop fixture should show
   Medium or Low IL with Administrators disabled or deny-only. The shell
   command should receive an explicit denial. Confirm matching broker events
   arrive in the agent spool or server after acknowledgement.
5. Validate expiration, rollback, policy withdrawal, user scope and a locked
   writer on the requested executable. Validate the AppLocker rules targeting
   the provisioned marker SID in enforcement mode for templates that allow
   children. The `elev.app.nochild` template independently prohibits creating
   child processes.

6. On each VM open a standard-user RDP session. Use Explorer's **NAL - Inspect
   and request approval** verb on an EXE, then copy the displayed evidence and
   submit a request with a known argument vector. Use the folder and background
   verbs with `Self` and `Tree` requests in a registered NTFS root. Windows 11
   lists the verbs under **Show more options**. Include a folder name containing
   spaces and Korean characters, and check separate user sessions cannot see
   each other's approvals.
7. Approve an eligible fixture through the administrator console. Check tray
   status and the request details. Use **승인된 항목 실행** or `nal-run run-grant`.
   Compare a request with altered arguments, one with the approved arguments,
   and a retry after consumption. For consent, sign the tray and check that
   closing or cancelling the dialog denies the request without consuming it.
   Check that an embedded MSI Custom Action is identified and its UMCI warning
   appears before an administrator reviews the request.
8. Restart Explorer, terminate the tray for one test session, and terminate
   each service separately. Observe icon restoration, session tray restart,
   SCM and peer-service restart, and the broker audit record. The SYSTEM
   `\NAL\BootHealthGuard` task runs at startup and every 15 minutes. The task
   starts stopped services and leaves policy recovery to `nal-recover.exe`.

Remove the verbs and app identity with `scripts\unregister-context-menu.ps1`.
Remove the scheduled task with `scripts\register-boot-health-guard.ps1
-Unregister`. During an intentional maintenance stop, disable the scheduled
task and stop both services together so the peer watchdog does not restart
one of them.

## M2 commands

```powershell
nal-run inspect 'C:\Apps\Fixture.exe' --json
nal-run submit-approval 'C:\Apps\Fixture.exe' --kind elevate --template elev.app.nochild --reason 'Run the report' -- 'annual report'
nal-run request 'C:\Team\Reports' --kind acl --scope tree --rights read --ttl 28800 --coverage strict --reason 'Quarterly review'
nal-run decisions
nal-run run-grant '<grant-id>' 'C:\Apps\Fixture.exe' -- 'annual report'
```

The MSI launcher accepts self-contained packages that use embedded compressed
media. Packages with Custom Actions remain inspectable and can be submitted
for review. Their dependencies require additional validation before elevated
execution. Signer matching requires Authenticode trust and verified
certificate attributes. AppLocker-specific and CI page hashes are returned
only when available, and policy checks that depend on unavailable evidence
fail closed.

## Legacy ring behavior

- Elevation always runs a rehashed, protected single-file copy. The broker sets
  the current directory to the native system directory and supplies a minimal
  environment, a private temporary directory and image load mitigations.
  Restricted launches also stage user-writable or indeterminate source paths.
- Elevated tokens use Windows S4U, `Network` logon followed by a primary-token
  duplicate and caller-session assignment. The service checks that the new
  logon keeps the user's SID and has the required enabled groups. Windows and
  domain configuration must permit S4U. Validate native S4U, AppLocker and ACL
  behavior in the Win10 and Win11 labs before deployment.
- EXE rules support exact content hashes or publisher evidence for elevation.
  Protected path rules apply to other decisions. Consent, justification,
  approval, online-only, MOTW, usage counters and page hashes require
  additional evidence and fail closed. `check` evaluates an empty argument
  list. `Allow` is informational for `check`; an explicit launch requires the
  matching Elevate or DropRights action.
- The v0.1 agent sync uses a 64 KiB frame with a hex-encoded envelope, which
  limits the binary envelope to about 32 KiB. Use small lab bundles. The
  broker clock uses the local system clock and the signed key and bundle
  validity periods.
