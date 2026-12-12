use super::{check, wide, SecurityDescriptor};
use crate::{verify_staged_copy, wire::v2::FileEvidence, FileFacts, Signer};
use anyhow::{ensure, Context, Result};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    slice,
};
use uuid::Uuid;
use win_common::{
    create_system_staging_dir, ExtendedFileId, LockedFile, SignatureError, SignatureSource,
};
use win_ipc::PipePeer;
use windows_sys::{
    core::w,
    Win32::{
        Foundation::{HANDLE, INVALID_HANDLE_VALUE, TRUST_E_NOSIGNATURE},
        Security::{
            Authorization::{SetNamedSecurityInfoW, SE_FILE_OBJECT},
            Cryptography::{
                Catalog::*, CertNameToStrW, CERT_CONTEXT, CERT_NAME_STR_REVERSE_FLAG,
                CERT_X500_NAME_STR,
            },
            WinTrust::*,
            DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{
            FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO, FILE_SHARE_READ,
        },
    },
};

const MAX_IMAGE: usize = 128 * 1024 * 1024;

pub struct PrivateDir(pub PathBuf);
impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl PrivateDir {
    pub fn create(parent: &Path) -> Result<Self> {
        Ok(Self(create_system_staging_dir(
            parent,
            Uuid::new_v4().to_string(),
        )?))
    }

    pub fn grant(&self, trustee: &str, rights: &str) -> Result<()> {
        let descriptor =
            SecurityDescriptor::new(&format!("D:P(A;OICI;FA;;;SY)(A;OICI;{rights};;;{trustee})"))?;
        let path = self
            .0
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let result = unsafe {
            SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                descriptor.dacl()?,
                null(),
            )
        };
        ensure!(result == 0, "could not set staging ACL (Win32 {result})");
        Ok(())
    }
}

pub struct Image {
    pub locked: LockedFile,
    pub path: PathBuf,
    pub id: ExtendedFileId,
}

impl Image {
    pub fn from_lock(locked: LockedFile) -> Result<Self> {
        let path = locked.final_path()?;
        let id = locked.extended_file_id()?;
        Ok(Self { locked, path, id })
    }
}

pub struct Inspected {
    pub original: Image,
    pub staged: Option<(Image, PrivateDir)>,
    pub facts: FileFacts,
    pub evidence: FileEvidence,
    pub chain_hashes: Vec<Vec<u8>>,
}

impl Inspected {
    pub fn open(root: &Path, peer: &PipePeer, path: &str) -> Result<Self> {
        Self::collect(root, peer, path, true)
    }

    pub fn collect(root: &Path, peer: &PipePeer, path: &str, legacy: bool) -> Result<Self> {
        let mut original = Image::from_lock(LockedFile::open_as(path, &peer.token)?)?;
        let final_path = original
            .path
            .to_str()
            .context("invalid Unicode in final image path")?
            .to_owned();
        let normalized = final_path.strip_prefix("\\\\?\\").unwrap_or(&final_path);
        ensure!(
            if !legacy {
                common_policy::valid_local_path(normalized)
            } else {
                crate::valid_path(normalized)
                    || normalized
                        .strip_prefix("UNC\\")
                        .is_some_and(|rest| crate::valid_path(&format!("\\\\{rest}")))
            },
            "unsupported final image path"
        );
        let user_writable = original
            .locked
            .is_user_writable(&peer.token)
            .unwrap_or(true);
        let is_msi = !legacy && normalized.to_ascii_lowercase().ends_with(".msi");
        let sha256 = original.locked.sha256()?;
        let (mut evidence_file, staged) = match open_evidence(&original) {
            Ok(file) if !is_msi => (file, None),
            Ok(_) => {
                let staged = stage(root, &mut original, sha256)?;
                (open_evidence(&staged.0)?, Some(staged))
            }
            Err(_) if user_writable => {
                let staged = stage(root, &mut original, sha256)?;
                (open_evidence(&staged.0)?, Some(staged))
            }
            Err(error) => return Err(error),
        };
        let size = evidence_file.metadata()?.len();
        let version = if legacy {
            original.locked.executable_version(MAX_IMAGE)?
        } else {
            None
        };
        let mut m2 = FileEvidence {
            final_path: if legacy {
                final_path.clone()
            } else {
                normalized.into()
            },
            file_size: size,
            volume_serial: original.id.volume_serial_number,
            file_id_128: original.id.file_id.to_vec(),
            hard_link_count: original.locked.hard_link_count()?,
            file_sha256: sha256.to_vec(),
            user_writable,
            is_msi,
            ..Default::default()
        };
        if !legacy {
            m2.motw_zone = marker_zone(peer, &original).ok();
        }
        let mut version = version;
        if !legacy && size <= MAX_IMAGE as u64 {
            let mut bytes = Vec::new();
            evidence_file.seek(SeekFrom::Start(0))?;
            (&mut evidence_file).take(size).read_to_end(&mut bytes)?;
            m2.is_pe = pelite::PeFile::from_bytes(&bytes).is_ok();
            if m2.is_pe {
                version = pe_metadata(&bytes, &mut m2).unwrap_or(None);
            }
        }
        let catalog = CatalogAdmin::new(w!("SHA256"))?;
        let ci_hash = catalog.hash(&mut evidence_file);
        let authenticode_sha256 = if legacy {
            ci_hash?
        } else {
            ci_hash.unwrap_or_default()
        };
        let authenticode_sha1 = CatalogAdmin::new(w!("SHA1"))
            .and_then(|admin| admin.hash(&mut evidence_file))
            .ok();
        if authenticode_sha256 != [0; 32] {
            m2.authenticode_sha256 = authenticode_sha256.to_vec();
        }
        m2.authenticode_sha1 = authenticode_sha1.map(|hash| hash.to_vec());
        let evidence_image = staged.as_ref().map_or(&original, |(image, _)| image);
        let evidence_path = evidence_image
            .path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let msi = if is_msi {
            let result = win_common::inspect_msi(&evidence_image.path)?;
            m2.msi_has_custom_actions = !result.custom_actions.is_empty();
            m2.msi_custom_action_summary = result
                .custom_actions
                .iter()
                .take(40)
                .map(|action| {
                    format!(
                        "{} (type {}, Binary table: {})",
                        action.name, action.action_type, action.source_in_binary_table
                    )
                })
                .collect();
            Some(result.signature)
        } else {
            None
        };
        let signature = msi.unwrap_or_else(|| original.locked.verify_authenticode());
        let trust = if legacy && staged.is_some() {
            signer(
                &evidence_file,
                &evidence_path,
                &catalog,
                &authenticode_sha256,
                None,
            )?
        } else {
            match signature {
                Ok(publisher) => {
                    m2.signature_trusted = true;
                    m2.signature_source = format!("{:?}", publisher.source);
                    m2.leaf_cert_sha256 = publisher.sha256_thumbprint.to_vec();
                    let result = signer(
                        &evidence_file,
                        &evidence_path,
                        &catalog,
                        &authenticode_sha256,
                        Some(publisher.source),
                    );
                    if legacy {
                        result?
                    } else {
                        result.unwrap_or(None)
                    }
                }
                Err(SignatureError::Untrusted(status)) if status == TRUST_E_NOSIGNATURE => {
                    m2.signature_source = "Unsigned".into();
                    m2.wintrust_status = status;
                    None
                }
                Err(error) if legacy => return Err(error.into()),
                Err(error) => {
                    m2.wintrust_status = match error {
                        SignatureError::Untrusted(status) => status,
                        _ => -1,
                    };
                    m2.signature_source = "Untrusted".into();
                    None
                }
            }
        };
        if let Some(details) = &trust {
            let publisher = &details.signer;
            m2.leaf_cert_sha256.clone_from(&details.leaf);
            m2.root_tbs_sha256.clone_from(&details.root_tbs);
            m2.signer_cn.clone_from(&publisher.common_name);
            m2.publisher_dn.clone_from(&publisher.distinguished_name);
            m2.ca_tbs_sha256 = publisher
                .ca_tbs_hashes
                .iter()
                .find(|hash| hash.len() == 32)
                .cloned()
                .unwrap_or_default();
        }
        let chain_hashes = trust
            .as_ref()
            .map_or_else(Vec::new, |details| details.chain.clone());
        let facts = FileFacts {
            path: final_path,
            user_writable,
            sha256,
            authenticode_sha256,
            authenticode_sha1,
            publisher: trust.map(|details| details.signer),
            version,
        };
        Ok(Self {
            original,
            staged,
            facts,
            evidence: m2,
            chain_hashes,
        })
    }

    pub fn stage(&mut self, root: &Path, trustee: &str) -> Result<()> {
        if self.staged.is_none() {
            self.staged = Some(stage(root, &mut self.original, self.facts.sha256)?);
        }
        self.staged
            .as_ref()
            .context("missing staged image")?
            .1
            .grant(trustee, "FRFX")
    }
}

fn pe_metadata(
    bytes: &[u8],
    evidence: &mut FileEvidence,
) -> Result<Option<win_common::ExecutableVersion>> {
    let version = win_common::parse_executable_version(bytes)?;
    let image = pelite::PeFile::from_bytes(bytes)?;
    let Ok(resources) = image.resources() else {
        return Ok(version);
    };
    let Ok(info) = resources.version_info() else {
        return Ok(version);
    };
    let language = info.translation().first().copied().or_else(|| {
        info.file_info()
            .strings
            .keys()
            .copied()
            .min_by_key(|lang| (lang.lang_id, lang.charset_id))
    });
    let value = |key| {
        language
            .and_then(|lang| info.value(lang, key))
            .unwrap_or_default()
            .chars()
            .filter(|character| !character.is_control())
            .take(512)
            .collect()
    };
    evidence.company_name = value("CompanyName");
    evidence.product_name = value("ProductName");
    evidence.original_filename = value("OriginalFilename");
    evidence.internal_name = value("InternalName");
    evidence.file_description = value("FileDescription");
    evidence.file_version = value("FileVersion");
    Ok(version)
}

fn stage(root: &Path, original: &mut Image, hash: [u8; 32]) -> Result<(Image, PrivateDir)> {
    let directory = PrivateDir::create(root)?;
    let name = original
        .path
        .file_name()
        .context("missing final executable name")?;
    let target = directory.0.join(name);
    {
        let mut output = OpenOptions::new()
            .write(true)
            .share_mode(0)
            .create_new(true)
            .open(&target)?;
        original.locked.copy_to(&mut output)?;
        output.sync_all()?;
    }
    let mut staged = LockedFile::open(target)?;
    verify_staged_copy(hash, staged.sha256()?)?;
    Ok((Image::from_lock(staged)?, directory))
}

fn open_evidence(image: &Image) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&image.path)?;
    check_evidence_id(file.as_raw_handle(), image.id)?;

    Ok(file)
}

fn check_evidence_id(handle: HANDLE, expected: ExtendedFileId) -> Result<()> {
    let mut info = FILE_ID_INFO::default();
    check(unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    })?;
    ensure!(
        expected.volume_serial_number == info.VolumeSerialNumber
            && expected.file_id == info.FileId.Identifier,
        "evidence does not refer to the locked image"
    );
    Ok(())
}

fn marker_zone(peer: &PipePeer, image: &Image) -> Result<u32> {
    let mut stream = image.path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    let file = match super::token::as_interactive_peer(peer, || {
        Ok(OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&stream)?)
    }) {
        Ok(file) => file,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            // Independently check the pathname still resolves to the pinned object.
            open_evidence(image)?;
            return Ok(0);
        }
        Err(error) => return Err(error),
    };
    check_evidence_id(file.as_raw_handle(), image.id)?;
    let mut data = String::new();
    file.take(4096).read_to_string(&mut data)?;
    let mut zone_section = false;
    for line in data.lines().map(str::trim) {
        if line.starts_with('[') {
            zone_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
        }
        if zone_section {
            if let Some(zone) = line.strip_prefix("ZoneId=") {
                let zone = zone.trim().parse()?;
                ensure!(zone <= 4, "unsupported MOTW zone");
                return Ok(zone);
            }
        }
    }
    anyhow::bail!("invalid MOTW stream")
}

struct CollectedSigner {
    signer: Signer,
    leaf: Vec<u8>,
    root_tbs: Vec<u8>,
    chain: Vec<Vec<u8>>,
}

struct CatalogAdmin(isize);
impl CatalogAdmin {
    fn new(algorithm: *const u16) -> Result<Self> {
        let mut value = 0;
        check(unsafe {
            CryptCATAdminAcquireContext2(&mut value, &DRIVER_ACTION_VERIFY, algorithm, null(), 0)
        })?;
        Ok(Self(value))
    }
    fn hash<const N: usize>(&self, file: &mut File) -> Result<[u8; N]> {
        file.seek(SeekFrom::Start(0))?;
        let mut bytes = [0; N];
        let mut size = N as u32;
        check(unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                self.0,
                file.as_raw_handle().cast(),
                &mut size,
                bytes.as_mut_ptr(),
                0,
            )
        })?;
        ensure!(size as usize == N, "unexpected Authenticode digest size");
        file.seek(SeekFrom::Start(0))?;
        Ok(bytes)
    }
}
impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}
struct Catalog<'a>(&'a CatalogAdmin, isize);
impl Drop for Catalog<'_> {
    fn drop(&mut self) {
        unsafe { CryptCATAdminReleaseCatalogContext(self.0 .0, self.1, 0) };
    }
}

fn signer(
    file: &File,
    path: &[u16],
    admin: &CatalogAdmin,
    digest: &[u8; 32],
    source: Option<SignatureSource>,
) -> Result<Option<CollectedSigner>> {
    let handle: HANDLE = file.as_raw_handle().cast();
    if source != Some(SignatureSource::Catalog) {
        let mut file_info = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            hFile: handle,
            ..Default::default()
        };
        let mut trust = TrustState::new(
            WTD_CHOICE_FILE,
            WINTRUST_DATA_0 {
                pFile: &mut file_info,
            },
        );
        let status = trust.call();
        if status == 0 {
            return Ok(Some(trust.signer()?));
        }
        ensure!(
            status == TRUST_E_NOSIGNATURE && source.is_none(),
            "image trust verification failed (0x{:08x})",
            status as u32
        );
    }
    let context = unsafe {
        CryptCATAdminEnumCatalogFromHash(
            admin.0,
            digest.as_ptr(),
            digest.len() as u32,
            0,
            null_mut(),
        )
    };
    if context == 0 {
        ensure!(source.is_none(), "registered catalog unavailable for image");
        return Ok(None);
    }
    let context = Catalog(admin, context);
    let mut info = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    check(unsafe { CryptCATCatalogInfoFromContext(context.1, &mut info, 0) })?;
    ensure!(
        info.wszCatalogFile.contains(&0),
        "unterminated catalog file path"
    );
    let tag = wide(&hex::encode_upper(digest));
    let mut hash = *digest;
    let mut member = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: info.wszCatalogFile.as_ptr(),
        pcwszMemberTag: tag.as_ptr(),
        pcwszMemberFilePath: path.as_ptr(),
        hMemberFile: handle,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    let mut trust = TrustState::new(
        WTD_CHOICE_CATALOG,
        WINTRUST_DATA_0 {
            pCatalog: &mut member,
        },
    );
    let status = trust.call();
    ensure!(
        status == 0,
        "catalog verification failed (0x{:08x})",
        status as u32
    );
    Ok(Some(trust.signer()?))
}

struct TrustState(WINTRUST_DATA);
impl TrustState {
    fn new(choice: u32, subject: WINTRUST_DATA_0) -> Self {
        Self(WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
            dwUnionChoice: choice,
            Anonymous: subject,
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL
                | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
                | WTD_DISABLE_MD2_MD4,
            ..Default::default()
        })
    }
    fn call(&mut self) -> i32 {
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut WINTRUST_ACTION_GENERIC_VERIFY_V2.clone(),
                (&raw mut self.0).cast(),
            )
        }
    }

    fn signer(&self) -> Result<CollectedSigner> {
        // Windows owns the chain pointers for as long as the WinTrust state lives.
        unsafe {
            let data = WTHelperProvDataFromStateData(self.0.hWVTStateData);
            ensure!(!data.is_null(), "verified signer data is missing");
            let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0);
            ensure!(!signer.is_null(), "verified signer is missing");
            let certificate = |index| {
                WTHelperGetProvCertFromChain(signer, index)
                    .as_ref()
                    .and_then(|entry| entry.pCert.as_ref())
            };
            let leaf = certificate(0).context("verified leaf certificate is missing")?;
            let oid = windows_sys::Win32::Security::Cryptography::szOID_COMMON_NAME;
            let name = |buf: *mut u16, len| {
                windows_sys::Win32::Security::Cryptography::CertGetNameStringW(
                    leaf,
                    windows_sys::Win32::Security::Cryptography::CERT_NAME_ATTR_TYPE,
                    0,
                    oid.cast(),
                    buf,
                    len,
                )
            };
            let common_name = read_win_string(name)?;
            let subject = &leaf
                .pCertInfo
                .as_ref()
                .context("leaf cert info missing")?
                .Subject;
            let dn = |buf, len| {
                CertNameToStrW(
                    leaf.dwCertEncodingType,
                    subject,
                    CERT_X500_NAME_STR | CERT_NAME_STR_REVERSE_FLAG,
                    buf,
                    len,
                )
            };
            let distinguished_name = read_win_string(dn)?;
            let ca_tbs_hashes = certificate(1)
                .map(certificate_tbs_hashes)
                .transpose()?
                .unwrap_or_default();
            let der_hash = |cert: &CERT_CONTEXT| -> Result<Vec<u8>> {
                ensure!(
                    !cert.pbCertEncoded.is_null() && cert.cbCertEncoded != 0,
                    "missing certificate bytes"
                );
                Ok(Sha256::digest(slice::from_raw_parts(
                    cert.pbCertEncoded,
                    cert.cbCertEncoded as usize,
                ))
                .to_vec())
            };
            let chain = (0..(*signer).csCertChain.min(64))
                .filter_map(certificate)
                .map(der_hash)
                .collect::<Result<Vec<_>>>()?;
            let root_tbs = (*signer)
                .csCertChain
                .checked_sub(1)
                .and_then(certificate)
                .map(certificate_tbs_hashes)
                .transpose()?
                .unwrap_or_default()
                .into_iter()
                .find(|hash| hash.len() == 32)
                .unwrap_or_default();
            Ok(CollectedSigner {
                signer: Signer {
                    common_name,
                    distinguished_name,
                    ca_tbs_hashes,
                },
                leaf: der_hash(leaf)?,
                root_tbs,
                chain,
            })
        }
    }
}
impl Drop for TrustState {
    fn drop(&mut self) {
        self.0.dwStateAction = WTD_STATEACTION_CLOSE;
        self.call();
    }
}

fn read_win_string(f: impl Fn(*mut u16, u32) -> u32) -> Result<String> {
    let len = f(null_mut(), 0);
    ensure!((1..=32_768).contains(&len), "invalid signer string size");
    let mut buffer = vec![0; len as usize];
    ensure!(
        f(buffer.as_mut_ptr(), len) == len && buffer.last() == Some(&0),
        "signer string read failed"
    );
    Ok(String::from_utf16(&buffer[..buffer.len() - 1])?)
}

fn certificate_tbs_hashes(cert: &CERT_CONTEXT) -> Result<Vec<Vec<u8>>> {
    ensure!(
        !cert.pbCertEncoded.is_null(),
        "missing CA certificate bytes"
    );
    let der = unsafe { slice::from_raw_parts(cert.pbCertEncoded, cert.cbCertEncoded as usize) };
    let cert = der_sequence(der)?;
    let tbs = der_sequence(cert.1)?.0;
    Ok(vec![
        Sha1::digest(tbs).to_vec(),
        Sha256::digest(tbs).to_vec(),
        Sha384::digest(tbs).to_vec(),
        Sha512::digest(tbs).to_vec(),
    ])
}

fn der_sequence(der: &[u8]) -> Result<(&[u8], &[u8])> {
    ensure!(der.len() >= 2 && der[0] == 0x30, "expected DER sequence");
    let leading = usize::from(der[1]);
    let (start, len) = if leading < 128 {
        (2, leading)
    } else {
        let width = leading - 128;
        ensure!(
            (1..=4).contains(&width) && der.len() >= 2 + width,
            "invalid DER length"
        );
        let len = der[2..2 + width]
            .iter()
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
        (2 + width, len)
    };
    let end = start + len;
    ensure!(end <= der.len(), "truncated DER sequence");
    Ok((&der[..end], &der[start..end]))
}

/// Permit only a single, staged package with compressed embedded media.
pub fn require_self_contained_msi(path: &str) -> Result<()> {
    use windows_sys::Win32::{
        Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS},
        System::ApplicationInstallationAndServicing::*,
    };
    #[derive(Default)]
    struct Installer(MSIHANDLE);
    impl Drop for Installer {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe { MsiCloseHandle(self.0) };
            }
        }
    }
    fn ok(result: u32) -> Result<()> {
        ensure!(
            result == ERROR_SUCCESS,
            "read-only MSI inspection failed ({result})"
        );
        Ok(())
    }
    let mut db = Installer::default();
    ok(unsafe { MsiOpenDatabaseW(wide(path).as_ptr(), null(), &mut db.0) })?;
    let mut summary = Installer::default();
    ok(unsafe { MsiGetSummaryInformationW(db.0, null(), 0, &mut summary.0) })?;
    let (mut kind, mut word_count) = (0, 0);
    ok(unsafe {
        MsiSummaryInfoGetPropertyW(
            summary.0,
            15,
            &mut kind,
            &mut word_count,
            null_mut(),
            null_mut(),
            null_mut(),
        )
    })?;
    ensure!(
        kind == 3 && word_count & 0b110 == 0b010,
        "MSI source must be compressed and self-contained"
    );

    let mut view = Installer::default();
    ok(unsafe { MsiDatabaseOpenViewW(db.0, w!("SELECT `Cabinet` FROM `Media`"), &mut view.0) })?;
    ok(unsafe { MsiViewExecute(view.0, 0) })?;
    let mut count = 0;
    loop {
        let mut record = Installer::default();
        let result = unsafe { MsiViewFetch(view.0, &mut record.0) };
        if result == ERROR_NO_MORE_ITEMS {
            break;
        }
        ok(result)?;
        count += 1;
        ensure!(count <= 1024, "too many MSI media rows");
        let mut buf = [0u16; 256];
        let mut size = buf.len() as u32;
        ok(unsafe { MsiRecordGetStringW(record.0, 1, buf.as_mut_ptr(), &mut size) })?;
        ensure!(
            size > 1 && buf[0] == u16::from(b'#'),
            "external MSI media cannot be staged safely"
        );
    }
    ensure!(count > 0, "MSI has no embedded media");
    ensure!(
        win_common::inspect_msi(path)?.custom_actions.is_empty(),
        "MSI custom actions require separate dependency verification"
    );
    Ok(())
}
