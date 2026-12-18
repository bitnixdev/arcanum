use age::armor::{ArmoredReader, Format};
use age::cli_common::{StdinGuard, read_identities, read_recipients};
use age::secrecy::ExposeSecret;
use age::{EncryptError, Identity, Recipient};
use clap::{Parser, Subcommand, ValueEnum};
use digest::Digest;
use dirs::cache_dir;
use edit::{edit_file, get_editor};
use serde::{Deserialize, Serialize};
use sha3::Sha3_256;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use toor::config::Config;
use toor::project::find_project_root;

const PQ_WARNING_URL: &str = "https://age-encryption.org/pq-warning";
const KNOWN_PQ_STANZA_TAGS: &[&str] = &["mlkem768x25519", "mlkem768p256tagv2", "mlkem768p256tag"];
const KNOWN_LEGACY_STANZA_TAGS: &[&str] =
    &["X25519", "ssh-ed25519", "ssh-rsa", "p256tag", "piv-p256"];

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum PqcRequired {
    AllowInsecure,
    AllowOnlyDecrypt,
    Yes,
}

impl PqcRequired {
    fn as_str(self) -> &'static str {
        match self {
            Self::AllowInsecure => "ALLOW_INSECURE",
            Self::AllowOnlyDecrypt => "ALLOW_ONLY_DECRYPT",
            Self::Yes => "YES",
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum PqcWarnings {
    Default,
    Verbose,
    Silence,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
struct PqcPolicy {
    required: PqcRequired,
    warnings: PqcWarnings,
}

impl PqcPolicy {
    fn from_env() -> Result<Self, String> {
        let required = std::env::var("AGE_PQC_REQUIRED").ok();
        let warnings = std::env::var("AGE_PQC_WARNINGS").ok();
        Self::from_values(required.as_deref(), warnings.as_deref())
    }

    fn from_values(required: Option<&str>, warnings: Option<&str>) -> Result<Self, String> {
        let required = match required {
            None | Some("") | Some("ALLOW_INSECURE") => PqcRequired::AllowInsecure,
            Some("ALLOW_ONLY_DECRYPT") => PqcRequired::AllowOnlyDecrypt,
            Some("YES") => PqcRequired::Yes,
            Some(_) => {
                return Err(
                    "Invalid AGE_PQC_REQUIRED value. Use YES, ALLOW_ONLY_DECRYPT, or ALLOW_INSECURE."
                        .to_string(),
                );
            }
        };
        let warnings = match warnings {
            None | Some("") => PqcWarnings::Default,
            Some("VERBOSE") => PqcWarnings::Verbose,
            Some("SILENCE_I_KNOW_ITS_NOT_SAFE") => PqcWarnings::Silence,
            Some(_) => {
                return Err(
                    "Invalid AGE_PQC_WARNINGS value. Use VERBOSE or SILENCE_I_KNOW_ITS_NOT_SAFE."
                        .to_string(),
                );
            }
        };
        Ok(Self { required, warnings })
    }

    fn check_encrypt_recipients(&self, recipients: &[String]) -> Result<(), String> {
        let mut pq_recipients = Vec::new();
        let mut legacy_recipients = Vec::new();

        for recipient in recipients {
            let kind = classify_recipient(recipient);
            if kind.is_post_quantum() {
                pq_recipients.push((kind, recipient.as_str()));
            } else if kind.is_legacy() {
                legacy_recipients.push((kind, recipient.as_str()));
            }
        }

        if !pq_recipients.is_empty() && !legacy_recipients.is_empty() {
            let mut msg = format!(
                "Cannot mix post-quantum and legacy non-PQ recipients in the same file. See {}\n",
                PQ_WARNING_URL
            );
            msg.push_str("Post-quantum recipients:\n");
            for (kind, r) in &pq_recipients {
                msg.push_str(&format!(
                    "  [{}] {}\n",
                    kind.label(),
                    format_recipient(r, false)
                ));
            }
            msg.push_str("Legacy non-PQ recipients:\n");
            for (kind, r) in &legacy_recipients {
                msg.push_str(&format!(
                    "  [{}] {}\n",
                    kind.label(),
                    format_recipient(r, false)
                ));
            }
            msg.push_str(
                "Replace the legacy recipients with post-quantum keys (`arcanum keygen`) and update your config.",
            );
            return Err(msg);
        }

        if !legacy_recipients.is_empty() && self.required != PqcRequired::AllowInsecure {
            let mut msg = format!(
                "Cannot encrypt to legacy non-PQ recipient(s) because AGE_PQC_REQUIRED={}. See {}\n",
                self.required.as_str(),
                PQ_WARNING_URL
            );
            for (kind, r) in &legacy_recipients {
                msg.push_str(&format!(
                    "  [{}] {}\n",
                    kind.label(),
                    format_recipient(r, false)
                ));
            }
            return Err(msg.trim_end().to_string());
        }

        Ok(())
    }

    fn check_encrypt_labels(
        &self,
        all_postquantum: bool,
        recipients: &[String],
    ) -> Result<Option<String>, String> {
        if all_postquantum {
            return Ok(None);
        }

        if self.required != PqcRequired::AllowInsecure {
            return Err(format!(
                "Cannot encrypt to a recipient that does not assert post-quantum security because AGE_PQC_REQUIRED={}. See {}",
                self.required.as_str(),
                PQ_WARNING_URL
            ));
        }

        if self.warnings == PqcWarnings::Silence {
            return Ok(None);
        }

        let mut warning = format!(
            "Warning: The encrypted file could be decrypted by a future quantum computer. See {}",
            PQ_WARNING_URL
        );
        if self.warnings == PqcWarnings::Verbose {
            let mut detailed = false;
            for recipient in recipients {
                let kind = classify_recipient(recipient);
                if !kind.is_post_quantum() {
                    warning.push_str(&format!(
                        "\n  Non-PQ recipient ({}): {}",
                        kind.detail(),
                        format_recipient(recipient, false)
                    ));
                    detailed = true;
                }
            }
            if !detailed {
                warning
                    .push_str("\n  At least one recipient did not assert the postquantum label.");
            }
        }
        Ok(Some(warning))
    }

    fn check_decrypt_header<R>(
        &self,
        decryptor: &age::Decryptor<R>,
    ) -> Result<Option<String>, String> {
        let legacy_tags: Vec<&str> = KNOWN_LEGACY_STANZA_TAGS
            .iter()
            .copied()
            .filter(|tag| decryptor.has_recipient_stanza_tag(tag) == Some(true))
            .collect();

        let has_known_pq = decryptor.is_scrypt()
            || KNOWN_PQ_STANZA_TAGS
                .iter()
                .any(|tag| decryptor.has_recipient_stanza_tag(tag) == Some(true));

        let is_post_quantum = legacy_tags.is_empty() && has_known_pq;
        if is_post_quantum {
            return Ok(None);
        }

        if self.required == PqcRequired::Yes {
            let detail = if !legacy_tags.is_empty() {
                format!(
                    "This file includes non-post-quantum stanza(s) ({}), which were rejected by AGE_PQC_REQUIRED=YES.",
                    legacy_tags.join(", ")
                )
            } else {
                "This file is not known to use post-quantum encryption and was rejected by AGE_PQC_REQUIRED=YES."
                    .to_string()
            };
            return Err(format!("{} See {}", detail, PQ_WARNING_URL));
        }

        if self.warnings == PqcWarnings::Silence {
            return Ok(None);
        }

        let mut warning = format!(
            "Warning: The encrypted file could be decrypted by a future quantum computer. See {}",
            PQ_WARNING_URL
        );
        if self.warnings == PqcWarnings::Verbose {
            if !legacy_tags.is_empty() {
                warning.push_str(&format!(
                    "\n  This file contains non-post-quantum recipient stanza(s): {}",
                    legacy_tags.join(", ")
                ));
            } else {
                warning.push_str(
                    "\n  This file contains recipient stanza(s) not known to be post-quantum.",
                );
            }
        }
        Ok(Some(warning))
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum RecipientKind {
    Pq,
    TagPq,
    LegacyX25519,
    LegacyTag,
    LegacySsh,
    Plugin,
    Unknown,
}

impl RecipientKind {
    fn is_post_quantum(self) -> bool {
        matches!(self, Self::Pq | Self::TagPq)
    }

    fn is_legacy(self) -> bool {
        matches!(self, Self::LegacyX25519 | Self::LegacyTag | Self::LegacySsh)
    }

    fn label(self) -> &'static str {
        match self {
            Self::Pq | Self::TagPq => "pq",
            Self::LegacyX25519 | Self::LegacyTag | Self::LegacySsh => "legacy",
            Self::Plugin => "plugin",
            Self::Unknown => "unknown",
        }
    }

    fn detail(self) -> &'static str {
        match self {
            Self::Pq => "mlkem768x25519",
            Self::TagPq => "mlkem768p256tagv2",
            Self::LegacyX25519 => "X25519",
            Self::LegacyTag => "p256tag",
            Self::LegacySsh => "SSH",
            Self::Plugin => "plugin",
            Self::Unknown => "unknown",
        }
    }
}

fn classify_recipient(recipient: &str) -> RecipientKind {
    let trimmed = recipient.trim();
    if let Some((hrp, _)) = trimmed.rsplit_once('1') {
        match hrp {
            "age1pq" => return RecipientKind::Pq,
            "age1tagpq" => return RecipientKind::TagPq,
            "age" => return RecipientKind::LegacyX25519,
            "age1tag" => return RecipientKind::LegacyTag,
            _ if hrp.starts_with("age1") => return RecipientKind::Plugin,
            _ => {}
        }
    }
    if trimmed.starts_with("ssh-") {
        return RecipientKind::LegacySsh;
    }
    RecipientKind::Unknown
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FilePqcStatus {
    PostQuantum,
    Legacy,
    Mixed,
    Plugin,
    PostQuantumAndPlugin,
    LegacyAndPlugin,
    Unknown,
}

impl FilePqcStatus {
    fn from_recipients<'a>(recipients: impl IntoIterator<Item = &'a str>) -> Self {
        let mut has_pq = false;
        let mut has_legacy = false;
        let mut has_plugin = false;
        let mut has_unknown = false;

        for recipient in recipients {
            match classify_recipient(recipient) {
                RecipientKind::Pq | RecipientKind::TagPq => has_pq = true,
                RecipientKind::LegacyX25519
                | RecipientKind::LegacyTag
                | RecipientKind::LegacySsh => has_legacy = true,
                RecipientKind::Plugin => has_plugin = true,
                RecipientKind::Unknown => has_unknown = true,
            }
        }

        if has_pq && has_legacy {
            Self::Mixed
        } else if has_pq && has_plugin {
            Self::PostQuantumAndPlugin
        } else if has_legacy && has_plugin {
            Self::LegacyAndPlugin
        } else if has_pq && !has_unknown {
            Self::PostQuantum
        } else if has_legacy && !has_unknown {
            Self::Legacy
        } else if has_plugin && !has_unknown {
            Self::Plugin
        } else {
            Self::Unknown
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::PostQuantum => "pq",
            Self::Legacy => "legacy",
            Self::Mixed => "mixed - INVALID",
            Self::Plugin => "plugin",
            Self::PostQuantumAndPlugin => "pq+plugin",
            Self::LegacyAndPlugin => "legacy+plugin",
            Self::Unknown => "unknown",
        }
    }
}

fn format_recipient(recipient: &str, full: bool) -> String {
    let trimmed = recipient.trim();
    if full || trimmed.len() <= 120 {
        return trimmed.to_string();
    }
    if let (Some(prefix), Some(suffix)) = (trimmed.get(..24), trimmed.get(trimmed.len() - 8..)) {
        format!("{}...{}", prefix, suffix)
    } else {
        trimmed.to_string()
    }
}

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
#[command(propagate_version = true)]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    #[clap(long)]
    identity: Vec<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Encrypt a file
    Encrypt {
        plaintext: PathBuf,
        ciphertext: PathBuf,
    },

    /// Warn once about legacy ciphertexts in a devShell decryption batch.
    #[command(hide = true)]
    WarnLegacy { ciphertexts: Vec<PathBuf> },

    /// Decrypt a file
    Decrypt {
        ciphertext: PathBuf,
        plaintext: PathBuf,
    },

    /// Decrypt a file to stdout for textconv (no cache lookup)
    Textconv { ciphertext: PathBuf },

    /// Edit the plaintext of a file
    Edit { ciphertext: PathBuf },

    /// Re-encrypt a file to all configured recipients, or all files if none specified
    Rekey { ciphertext: Option<PathBuf> },

    /// Resolve merge conflicts in an encrypted file
    Merge { ciphertext: PathBuf },

    /// Show plaintext diffs for changed encrypted files
    ///
    /// With jj, the default comparison ends at the working-copy parent so the
    /// most recently committed change is shown even when the working copy is empty.
    Diff {
        /// Version-control backend to query
        #[arg(long, value_enum, default_value = "auto")]
        vcs: VcsArg,

        /// Compare the jj working-copy parent or Git working tree with this revision
        #[arg(long, value_name = "REV")]
        from: Option<String>,

        /// Encrypted files or directories to include
        #[arg(value_name = "FILE")]
        files: Vec<PathBuf>,
    },

    /// List configured files and their recipients
    List {
        /// Print full recipient keys without abbreviating long post-quantum keys
        #[arg(long)]
        full: bool,
    },

    /// Generate a new post-quantum age identity (ML-KEM-768 + X25519)
    Keygen {
        /// Write the generated identity to this file (defaults to stdout)
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,

        /// Convert an existing identity file to its public recipient key(s)
        #[arg(short = 'y', long = "public-key", value_name = "IDENTITY")]
        public_key: Option<PathBuf>,

        /// Overwrite the output file if it already exists
        #[arg(long)]
        force: bool,
    },

    /// Regenerate a cache file for the current project
    ///
    /// Needed when adding new files to the project or changing the recipients.
    Cache,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, ValueEnum)]
enum VcsArg {
    Auto,
    Jj,
    Git,
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Vcs {
    Jj,
    Git,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArcanumFile {
    #[serde(default)]
    dest: Option<PathBuf>,
    source: PathBuf,
    #[serde(default)]
    directory_permissions: Option<String>,
    make_directory: bool,
    group: String,
    owner: String,
    permissions: String,
    recipients: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct EditFile {
    dest: PathBuf,
    source: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ArcanumConfig {
    files: HashMap<String, ArcanumFile>,
    admin_recipients: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CacheFile {
    nixos: Option<HashMap<String, ArcanumConfig>>,
    darwin: Option<HashMap<String, ArcanumConfig>>,
    dev_shells: Option<HashMap<String, HashMap<String, ArcanumConfig>>>,
    home_manager: Option<HashMap<String, HashMap<String, ArcanumConfig>>>,
    flake: Option<ArcanumConfig>,
}

struct ResolvedRecipients {
    raw: Vec<String>,
    parsed: Vec<Box<dyn Recipient + Send>>,
}

impl CacheFile {
    fn recipient_strings_for_file(&self, source: &Path) -> BTreeSet<String> {
        let mut recipients: BTreeSet<String> = BTreeSet::new();
        if let Some(flake) = &self.flake {
            for file in flake.files.values() {
                if source == file.source {
                    recipients.extend(file.recipients.clone());
                    recipients.extend(flake.admin_recipients.clone());
                }
            }
        }

        if let Some(nixos_configs) = &self.nixos {
            for config in nixos_configs.values() {
                for file in config.files.values() {
                    if source == file.source {
                        recipients.extend(file.recipients.clone());
                        recipients.extend(config.admin_recipients.clone());
                    }
                }
            }
        }

        if let Some(darwin_configs) = &self.darwin {
            for config in darwin_configs.values() {
                for file in config.files.values() {
                    if source == file.source {
                        recipients.extend(file.recipients.clone());
                        recipients.extend(config.admin_recipients.clone());
                    }
                }
            }
        }

        if let Some(hm_configs) = &self.home_manager {
            for config in hm_configs.values() {
                for system in config.values() {
                    for file in system.files.values() {
                        if source == file.source {
                            recipients.extend(file.recipients.clone());
                            recipients.extend(system.admin_recipients.clone());
                        }
                    }
                }
            }
        }

        if let Some(ds_configs) = &self.dev_shells {
            for config in ds_configs.values() {
                for system in config.values() {
                    for file in system.files.values() {
                        if source == file.source {
                            recipients.extend(file.recipients.clone());
                            recipients.extend(system.admin_recipients.clone());
                        }
                    }
                }
            }
        }

        recipients
    }

    fn recipients_for_file(
        &self,
        source: &Path,
        policy: PqcPolicy,
    ) -> Result<ResolvedRecipients, String> {
        let recipients = self.recipient_strings_for_file(source);

        if !recipients.is_empty() {
            let status = FilePqcStatus::from_recipients(recipients.iter().map(String::as_str));
            eprintln!("Recipients for {} [{}]:", source.display(), status.label());
            for recipient in &recipients {
                let kind = classify_recipient(recipient);
                eprintln!(
                    " - [{}] {}",
                    kind.label(),
                    format_recipient(recipient, false)
                );
            }
        }

        let raw: Vec<String> = recipients.into_iter().collect();
        parse_recipients(&raw, policy)
    }
}

fn parse_recipients(raw: &[String], policy: PqcPolicy) -> Result<ResolvedRecipients, String> {
    if raw.is_empty() {
        return Ok(ResolvedRecipients {
            raw: Vec::new(),
            parsed: Vec::new(),
        });
    }

    policy.check_encrypt_recipients(raw)?;

    let mut stdin_guard = StdinGuard::new(true);
    let parsed = read_recipients(raw.to_vec(), vec![], vec![], None, &mut stdin_guard)
        .map_err(|e| format!("Failed to parse recipients: {}", e))?;

    Ok(ResolvedRecipients {
        raw: raw.to_vec(),
        parsed,
    })
}

fn update_edited_plaintext(
    project_root: &Path,
    ciphertext: &Path,
    plaintext: &[u8],
) -> Result<Vec<PathBuf>, String> {
    let Some(files) = std::env::var_os("ARCANUM_EDIT_FILES") else {
        return Ok(Vec::new());
    };
    let files: Vec<EditFile> = serde_json::from_slice(files.as_encoded_bytes())
        .map_err(|e| format!("Invalid ARCANUM_EDIT_FILES: {}", e))?;
    update_edited_plaintext_files(project_root, ciphertext, plaintext, files)
}

fn update_edited_plaintext_files(
    project_root: &Path,
    ciphertext: &Path,
    plaintext: &[u8],
    files: Vec<EditFile>,
) -> Result<Vec<PathBuf>, String> {
    let ciphertext = absolute_path(project_root, ciphertext);
    let mut updated = Vec::new();

    for file in files {
        if absolute_path(project_root, &file.source) != ciphertext {
            continue;
        }
        let destination = normalize_path(&absolute_path(project_root, &file.dest));
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create {:?}: {}", parent, e))?;
        }
        std::fs::write(&destination, plaintext)
            .map_err(|e| format!("Failed to update {:?}: {}", destination, e))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed to restrict {:?}: {}", destination, e))?;
        }
        updated.push(destination);
    }

    updated.sort();
    updated.dedup();
    Ok(updated)
}

fn absolute_path(project_root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        project_root.join(path)
    }
}

/// Best-effort removal of plaintext temp files when arcanum is killed while an
/// editor still has one open. `Drop` covers the normal path; this covers the
/// signals a terminal or a supervisor can send us.
#[cfg(unix)]
mod signal_cleanup {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use std::sync::Once;
    use std::sync::atomic::{AtomicPtr, Ordering};

    /// More slots than any one command needs; merge uses the most, at three.
    const SLOTS: usize = 8;

    /// Paths are kept as leaked C strings so the handler only has to call
    /// `unlink(2)`, which is async-signal-safe. The strings are never freed:
    /// reclaiming one could race a handler that already read the pointer.
    static PATHS: [AtomicPtr<libc::c_char>; SLOTS] =
        [const { AtomicPtr::new(ptr::null_mut()) }; SLOTS];

    static INSTALL: Once = Once::new();

    const CAUGHT: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];

    extern "C" fn handler(sig: libc::c_int) {
        for slot in &PATHS {
            let path = slot.swap(ptr::null_mut(), Ordering::AcqRel);
            if !path.is_null() {
                unsafe { libc::unlink(path) };
            }
        }
        // Die the way we were asked to, so the exit status is not a lie.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    fn install() {
        INSTALL.call_once(|| {
            let handler = handler as extern "C" fn(libc::c_int) as libc::sighandler_t;
            for sig in CAUGHT {
                unsafe { libc::signal(sig, handler) };
            }
        });
    }

    /// Registers `path` for removal on signal, returning the slot it claimed.
    pub fn register(path: &Path) -> Option<usize> {
        install();
        let raw = CString::new(path.as_os_str().as_bytes()).ok()?.into_raw();
        for (index, slot) in PATHS.iter().enumerate() {
            if slot
                .compare_exchange(ptr::null_mut(), raw, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Some(index);
            }
        }
        // Out of slots. The file is still removed on drop.
        unsafe { drop(CString::from_raw(raw)) };
        None
    }

    /// Releases a slot after the file is gone, so a later signal cannot unlink
    /// a path that something else has since reused.
    pub fn unregister(slot: usize) {
        PATHS[slot].store(ptr::null_mut(), Ordering::Release);
    }
}

/// A temp file holding decrypted plaintext, named after the encrypted file with
/// its `.age` suffix stripped so editors pick the right syntax mode:
/// `secrets/github-actions.toml.age` becomes `github-actions.<id>.toml`.
///
/// The file is removed on drop and, on unix, when arcanum is killed by a
/// catchable signal while the editor is still running.
struct PlaintextTempFile {
    file: temp_file::TempFile,
    #[cfg(unix)]
    slot: Option<usize>,
}

impl PlaintextTempFile {
    /// `label` is inserted before the random id, e.g. `Some("ours")` yields
    /// `github-actions.ours.<id>.toml`.
    fn new(ciphertext: &Path, label: Option<&str>) -> Result<Self, String> {
        let (stem, extension) = plaintext_name_parts(ciphertext);
        let prefix = match label {
            Some(label) => format!("{}.{}.", stem, label),
            None => format!("{}.", stem),
        };
        let file = temp_file::TempFileBuilder::new()
            .prefix(prefix)
            .suffix(format!(".{}", extension))
            .build()
            .map_err(|e| format!("Failed to create temp file: {}", e))?;

        // Created empty, so this lands before any plaintext is written.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("Failed to restrict {:?}: {}", file.path(), e))?;
        }

        #[cfg(unix)]
        let slot = signal_cleanup::register(file.path());

        Ok(Self {
            file,
            #[cfg(unix)]
            slot,
        })
    }

    fn path(&self) -> &Path {
        self.file.path()
    }
}

impl Drop for PlaintextTempFile {
    fn drop(&mut self) {
        // Remove before releasing the slot, so a signal arriving in between
        // still finds a live registration. `temp_file`'s own drop then no-ops.
        let _ = std::fs::remove_file(self.file.path());
        #[cfg(unix)]
        if let Some(slot) = self.slot {
            signal_cleanup::unregister(slot);
        }
    }
}

/// Splits an encrypted path into the stem and extension to use for its
/// plaintext temp file: `github-actions.toml.age` -> `("github-actions", "toml")`.
fn plaintext_name_parts(ciphertext: &Path) -> (String, String) {
    let inner = if ciphertext.extension().is_some_and(|ext| ext == "age") {
        ciphertext.file_stem()
    } else {
        ciphertext.file_name()
    };
    let inner = Path::new(inner.unwrap_or_else(|| std::ffi::OsStr::new("")));

    let stem = inner
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or("arcanum");
    let extension = inner
        .extension()
        .and_then(|ext| ext.to_str())
        .filter(|ext| !ext.is_empty())
        .unwrap_or("txt");

    (stem.to_string(), extension.to_string())
}

fn require_project_root(cwd: &Path) -> PathBuf {
    let config = Config { root_pattern: None };
    match find_project_root(cwd.to_path_buf(), config) {
        Some(project_root) => project_root,
        None => {
            eprintln!("Could not find project root, are you in a project?");
            std::process::exit(1);
        }
    }
}

// Match the hook's regular-file check. Leave errors and strict policy enforcement to rage.
fn needs_pq_warning(path: &Path, policy: PqcPolicy) -> bool {
    if !path.is_file() {
        return false;
    }
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let Ok(header) = age::Decryptor::new(ArmoredReader::new(std::io::BufReader::new(file))) else {
        return false;
    };
    matches!(policy.check_decrypt_header(&header), Ok(Some(_)))
}

fn main() {
    let cli = Cli::parse();

    let policy = match PqcPolicy::from_env() {
        Ok(policy) => policy,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    if let Commands::Keygen {
        output,
        public_key,
        force,
    } = &cli.command
    {
        if let Err(e) = run_keygen(output.as_deref(), public_key.as_deref(), *force) {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
        return;
    }

    let identities = identity_files(&cli);

    // You can check for the existence of subcommands, and if found use their
    // matches just as you would the top level cmd
    match &cli.command {
        Commands::Encrypt {
            plaintext,
            ciphertext,
        } => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            let cache: CacheFile = load_cache_file(&project_root);
            let data = if plaintext.display().to_string() == "-" {
                let mut buffer = String::new();
                std::io::stdin().read_to_string(&mut buffer).unwrap();
                buffer.into_bytes()
            } else if plaintext.exists() {
                std::fs::read(plaintext).unwrap()
            } else {
                eprintln!("plaintext does not exist at {:?}, aborting", plaintext);
                return;
            };
            let recipients = match cache.recipients_for_file(ciphertext, policy) {
                Ok(recipients) => recipients,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            if recipients.parsed.is_empty() {
                eprintln!("No recipients found for {:?}", ciphertext);
                return;
            }
            let ciphertext_data = match ciphertext_from_plaintext_buffer(&data, &recipients, policy)
            {
                Ok((ciphertext_data, warning)) => {
                    if let Some(warning) = warning {
                        eprintln!("{}", warning);
                    }
                    ciphertext_data
                }
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            if let Some(parent) = ciphertext.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(ciphertext, ciphertext_data).unwrap();
            eprintln!("Wrote ciphertext to {:?}", ciphertext);
        }
        Commands::WarnLegacy { ciphertexts } => {
            if policy.warnings == PqcWarnings::Default
                && ciphertexts
                    .iter()
                    .any(|path| needs_pq_warning(path, policy))
            {
                eprintln!(
                    "Warning: Some Arcanum secrets still use legacy encryption. Re-encrypt them with post-quantum recipients. See {PQ_WARNING_URL}"
                );
            }
        }
        Commands::Decrypt {
            ciphertext,
            plaintext,
        } => {
            if plaintext.display().to_string() == "-" {
                let plaintext_data =
                    plaintext_from_ciphertext_source(ciphertext, &identities, policy);
                std::io::stdout().write_all(&plaintext_data).unwrap();
            } else {
                let plaintext_data =
                    plaintext_from_ciphertext_source(ciphertext, &identities, policy);
                if plaintext_data.is_empty() {
                    eprintln!("plaintext is empty, not writing to {:?}", plaintext);
                    return;
                }
                std::fs::write(plaintext, plaintext_data).unwrap();
                eprintln!("Wrote plaintext to {:?}", plaintext);
            }
        }
        Commands::Textconv { ciphertext } => {
            let plaintext_data = plaintext_from_ciphertext_source(ciphertext, &identities, policy);
            std::io::stdout().write_all(&plaintext_data).unwrap();
        }
        Commands::Rekey { ciphertext } => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            let cache: CacheFile = load_cache_file(&project_root);
            if let Some(ciphertext_path) = ciphertext {
                // Rekey single file
                let recipients = match cache.recipients_for_file(ciphertext_path, policy) {
                    Ok(recipients) => recipients,
                    Err(e) => {
                        eprintln!("Error: {}", e);
                        std::process::exit(1);
                    }
                };
                if recipients.parsed.is_empty() {
                    eprintln!("No recipients found for {:?}", ciphertext_path);
                    std::process::exit(1);
                }
                let plaintext_data =
                    plaintext_from_ciphertext_source(ciphertext_path, &identities, policy);
                let ciphertext_data =
                    match ciphertext_from_plaintext_buffer(&plaintext_data, &recipients, policy) {
                        Ok((ciphertext_data, warning)) => {
                            if let Some(warning) = warning {
                                eprintln!("{}", warning);
                            }
                            ciphertext_data
                        }
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            std::process::exit(1);
                        }
                    };
                std::fs::write(ciphertext_path, ciphertext_data).unwrap();
                eprintln!("Rekeyed ciphertext at {:?}", ciphertext_path);
            } else {
                // Rekey all files
                let mut files_to_rekey = Vec::new();

                // Collect all files from flake config
                if let Some(flake_config) = &cache.flake {
                    for file in flake_config.files.values() {
                        if file.source.exists() {
                            files_to_rekey.push(file.source.clone());
                        }
                    }
                }

                // Collect all files from nixos configs
                if let Some(nixos_configs) = &cache.nixos {
                    for config in nixos_configs.values() {
                        for file in config.files.values() {
                            if file.source.exists() {
                                files_to_rekey.push(file.source.clone());
                            }
                        }
                    }
                }

                // Collect all files from darwin configs
                if let Some(darwin_configs) = &cache.darwin {
                    for config in darwin_configs.values() {
                        for file in config.files.values() {
                            if file.source.exists() {
                                files_to_rekey.push(file.source.clone());
                            }
                        }
                    }
                }

                // Collect all files from home_manager configs
                if let Some(home_manager_configs) = &cache.home_manager {
                    for config in home_manager_configs.values() {
                        for system in config.values() {
                            for file in system.files.values() {
                                if file.source.exists() {
                                    files_to_rekey.push(file.source.clone());
                                }
                            }
                        }
                    }
                }

                // Collect all files from dev_shells configs
                if let Some(dev_shells_configs) = &cache.dev_shells {
                    for config in dev_shells_configs.values() {
                        for system in config.values() {
                            for file in system.files.values() {
                                if file.source.exists() {
                                    files_to_rekey.push(file.source.clone());
                                }
                            }
                        }
                    }
                }

                // Remove duplicates and sort
                files_to_rekey.sort();
                files_to_rekey.dedup();

                if files_to_rekey.is_empty() {
                    eprintln!("No files found to rekey");
                    return;
                }

                eprintln!("Rekeying {} files...", files_to_rekey.len());

                for file_path in files_to_rekey {
                    eprintln!("Rekeying {:?}", file_path);
                    let recipients = match cache.recipients_for_file(&file_path, policy) {
                        Ok(recipients) => recipients,
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            std::process::exit(1);
                        }
                    };
                    if recipients.parsed.is_empty() {
                        eprintln!("No recipients found for {:?}, skipping", file_path);
                        continue;
                    }
                    let plaintext_data =
                        plaintext_from_ciphertext_source(&file_path, &identities, policy);
                    let ciphertext_data = match ciphertext_from_plaintext_buffer(
                        &plaintext_data,
                        &recipients,
                        policy,
                    ) {
                        Ok((ciphertext_data, warning)) => {
                            if let Some(warning) = warning {
                                eprintln!("{}", warning);
                            }
                            ciphertext_data
                        }
                        Err(e) => {
                            eprintln!("Error: {}", e);
                            std::process::exit(1);
                        }
                    };
                    std::fs::write(&file_path, ciphertext_data).unwrap();
                    eprintln!("Rekeyed ciphertext at {:?}", file_path);
                }
            }
        }
        Commands::Edit { ciphertext } => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            let cache: CacheFile = load_cache_file(&project_root);
            let recipients = match cache.recipients_for_file(ciphertext, policy) {
                Ok(recipients) => recipients,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            if recipients.parsed.is_empty() {
                eprintln!("No recipients found, unable to edit.");
                std::process::exit(1);
            }

            let ciphertext_path = absolute_path(&project_root, ciphertext);
            let original_plaintext_data =
                plaintext_from_ciphertext_source(&ciphertext_path, &identities, policy);
            if let Err(e) = edit_plaintext(
                &project_root,
                &ciphertext_path,
                &original_plaintext_data,
                &recipients,
                &identities,
                policy,
                open_editor,
            ) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Merge { ciphertext } => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            let cache: CacheFile = load_cache_file(&project_root);
            let recipients = match cache.recipients_for_file(ciphertext, policy) {
                Ok(recipients) => recipients,
                Err(e) => {
                    eprintln!("Error: {}", e);
                    std::process::exit(1);
                }
            };
            if recipients.parsed.is_empty() {
                eprintln!("No recipients found for {:?}", ciphertext);
                return;
            }

            // Check if file has merge conflicts
            let file_content = match std::fs::read_to_string(ciphertext) {
                Ok(content) => content,
                Err(e) => {
                    eprintln!("Failed to read file {:?}: {}", ciphertext, e);
                    return;
                }
            };

            if !file_content.contains("<<<<<<< ") || !file_content.contains(">>>>>>> ") {
                eprintln!(
                    "File {:?} does not appear to have merge conflicts",
                    ciphertext
                );
                return;
            }

            eprintln!("Resolving merge conflicts in {:?}", ciphertext);

            // Extract the conflicting versions using git show
            let relative_path = if ciphertext.is_absolute() {
                match ciphertext.strip_prefix(&project_root) {
                    Ok(path) => path,
                    Err(_) => {
                        eprintln!(
                            "File {:?} is not within project root {:?}",
                            ciphertext, project_root
                        );
                        return;
                    }
                }
            } else {
                // Already a relative path
                ciphertext.as_path()
            };

            // Check if we're in the middle of a merge or rebase
            let merge_head_exists = project_root.join(".git/MERGE_HEAD").exists();
            let rebase_apply_exists = project_root.join(".git/rebase-apply").exists();
            let rebase_merge_exists = project_root.join(".git/rebase-merge").exists();

            let in_merge = merge_head_exists;
            let in_rebase = rebase_apply_exists || rebase_merge_exists;

            if !in_merge && !in_rebase {
                eprintln!("Not currently in a merge or rebase state.");
                eprintln!("This command should be run during an active merge or rebase conflict.");
                return;
            }

            let conflict_type = if in_merge { "merge" } else { "rebase" };
            eprintln!("Detected {} conflict", conflict_type);

            // Get the conflicting versions based on conflict type
            let (ours_output, theirs_output) = if in_merge {
                // For merge conflicts
                let ours = Command::new("git")
                    .current_dir(&project_root)
                    .args(["show", &format!("HEAD:{}", relative_path.display())])
                    .output();
                let theirs = Command::new("git")
                    .current_dir(&project_root)
                    .args(["show", &format!("MERGE_HEAD:{}", relative_path.display())])
                    .output();
                (ours, theirs)
            } else {
                // For rebase conflicts - use git index stages
                let ours = Command::new("git")
                    .current_dir(&project_root)
                    .args(["show", &format!(":2:{}", relative_path.display())])
                    .output();
                let theirs = Command::new("git")
                    .current_dir(&project_root)
                    .args(["show", &format!(":3:{}", relative_path.display())])
                    .output();
                (ours, theirs)
            };

            // Also try alternative approaches if the above fail
            let ours_alt_output = if ours_output.as_ref().map_or(true, |o| !o.status.success()) {
                if in_merge {
                    Some(
                        Command::new("git")
                            .current_dir(&project_root)
                            .args(["show", &format!("HEAD~1:{}", relative_path.display())])
                            .output(),
                    )
                } else {
                    // For rebase, try getting the base version
                    Some(
                        Command::new("git")
                            .current_dir(&project_root)
                            .args(["show", &format!("HEAD:{}", relative_path.display())])
                            .output(),
                    )
                }
            } else {
                None
            };

            let theirs_alt_output = if theirs_output.as_ref().map_or(true, |o| !o.status.success())
            {
                if in_merge {
                    // Try getting from the merge commit's second parent
                    Some(
                        Command::new("git")
                            .current_dir(&project_root)
                            .args([
                                "show",
                                &format!("$(cat .git/MERGE_HEAD):{}", relative_path.display()),
                            ])
                            .output(),
                    )
                } else {
                    // For rebase, try getting from the original commit being applied
                    let orig_commit_path = if rebase_apply_exists {
                        project_root.join(".git/rebase-apply/original-commit")
                    } else {
                        project_root.join(".git/rebase-merge/stopped-sha")
                    };

                    if orig_commit_path.exists() {
                        if let Ok(commit_hash) = std::fs::read_to_string(&orig_commit_path) {
                            let commit_hash = commit_hash.trim();
                            Some(
                                Command::new("git")
                                    .current_dir(&project_root)
                                    .args([
                                        "show",
                                        &format!("{}:{}", commit_hash, relative_path.display()),
                                    ])
                                    .output(),
                            )
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            } else {
                None
            };

            // Try to get clean versions, with fallbacks
            let ours_ciphertext = match ours_output {
                Ok(output) if output.status.success() => {
                    eprintln!("Successfully extracted ours version using git show");
                    output.stdout
                }
                _ => {
                    if let Some(Ok(alt_output)) = ours_alt_output {
                        if alt_output.status.success() {
                            eprintln!(
                                "Successfully extracted ours version using alternative method"
                            );
                            alt_output.stdout
                        } else {
                            eprintln!("Failed to extract ours version:");
                            if let Ok(ours) = ours_output {
                                let ref_name = if in_merge { "HEAD" } else { ":2" };
                                eprintln!(
                                    "  git show {}:{} failed: {}",
                                    ref_name,
                                    relative_path.display(),
                                    ours.status
                                );
                                eprintln!("  stderr: {}", String::from_utf8_lossy(&ours.stderr));
                            }
                            eprintln!("  Alternative method also failed: {}", alt_output.status);
                            eprintln!("  stderr: {}", String::from_utf8_lossy(&alt_output.stderr));
                            return;
                        }
                    } else {
                        eprintln!("Failed to extract ours version and no alternative available");
                        return;
                    }
                }
            };

            let theirs_ciphertext = match theirs_output {
                Ok(output) if output.status.success() => {
                    eprintln!("Successfully extracted theirs version using git show");
                    output.stdout
                }
                _ => {
                    if let Some(Ok(alt_output)) = theirs_alt_output {
                        if alt_output.status.success() {
                            eprintln!(
                                "Successfully extracted theirs version using alternative method"
                            );
                            alt_output.stdout
                        } else {
                            eprintln!("Failed to extract theirs version:");
                            if let Ok(theirs) = theirs_output {
                                let ref_name = if in_merge { "MERGE_HEAD" } else { ":3" };
                                eprintln!(
                                    "  git show {}:{} failed: {}",
                                    ref_name,
                                    relative_path.display(),
                                    theirs.status
                                );
                                eprintln!("  stderr: {}", String::from_utf8_lossy(&theirs.stderr));
                            }
                            eprintln!("  Alternative method also failed: {}", alt_output.status);
                            eprintln!("  stderr: {}", String::from_utf8_lossy(&alt_output.stderr));
                            return;
                        }
                    } else {
                        eprintln!("Failed to extract theirs version and no alternative available");
                        return;
                    }
                }
            };

            let ours_plaintext = decrypt_or_exit(&ours_ciphertext, &identities, policy);
            let theirs_plaintext = decrypt_or_exit(&theirs_ciphertext, &identities, policy);
            if ours_plaintext.is_empty() || theirs_plaintext.is_empty() {
                eprintln!("Failed to decrypt one or both conflicting versions");
                return;
            }

            if let Err(e) = merge_plaintexts(
                ciphertext,
                &ours_plaintext,
                &theirs_plaintext,
                &recipients,
                policy,
                in_merge,
                |ours, theirs, _| {
                    Command::new("git")
                        .args([
                            "merge-file",
                            "-p",
                            ours.to_str().unwrap(),
                            ours.to_str().unwrap(), // base - using ours as base
                            theirs.to_str().unwrap(),
                        ])
                        .output()
                },
            ) {
                eprintln!("Error: {}", e);
                std::process::exit(1);
            }
        }
        Commands::Diff { vcs, from, files } => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            if let Err(e) = show_secret_diff(
                &project_root,
                &cwd,
                &identities,
                policy,
                *vcs,
                from.as_deref(),
                files,
            ) {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        }
        Commands::List { full } => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            let cache: CacheFile = load_cache_file(&project_root);
            let mut files: BTreeMap<PathBuf, BTreeSet<(char, String)>> = BTreeMap::new();

            if let Some(flake_config) = &cache.flake {
                for file in flake_config.files.values() {
                    let entry = files.entry(file.source.clone()).or_default();
                    for r in &flake_config.admin_recipients {
                        entry.insert(('F', r.clone()));
                    }
                    for r in &file.recipients {
                        entry.insert(('R', r.clone()));
                    }
                }
            }

            if let Some(nixos_configs) = &cache.nixos {
                for config in nixos_configs.values() {
                    for file in config.files.values() {
                        let entry = files.entry(file.source.clone()).or_default();
                        for r in &config.admin_recipients {
                            entry.insert(('N', r.clone()));
                        }
                        for r in &file.recipients {
                            entry.insert(('R', r.clone()));
                        }
                    }
                }
            }

            if let Some(darwin_configs) = &cache.darwin {
                for config in darwin_configs.values() {
                    for file in config.files.values() {
                        let entry = files.entry(file.source.clone()).or_default();
                        for r in &config.admin_recipients {
                            entry.insert(('M', r.clone()));
                        }
                        for r in &file.recipients {
                            entry.insert(('R', r.clone()));
                        }
                    }
                }
            }

            if let Some(hm_configs) = &cache.home_manager {
                for config in hm_configs.values() {
                    for system in config.values() {
                        for file in system.files.values() {
                            let entry = files.entry(file.source.clone()).or_default();
                            for r in &system.admin_recipients {
                                entry.insert(('H', r.clone()));
                            }
                            for r in &file.recipients {
                                entry.insert(('R', r.clone()));
                            }
                        }
                    }
                }
            }

            if let Some(ds_configs) = &cache.dev_shells {
                for config in ds_configs.values() {
                    for system in config.values() {
                        for file in system.files.values() {
                            let entry = files.entry(file.source.clone()).or_default();
                            for r in &system.admin_recipients {
                                entry.insert(('D', r.clone()));
                            }
                            for r in &file.recipients {
                                entry.insert(('R', r.clone()));
                            }
                        }
                    }
                }
            }

            if files.is_empty() {
                eprintln!("No files configured.");
                return;
            }

            println!(
                "Legend: F=Flake, N=NixOS, M=macOS/Darwin, H=Home Manager, D=Dev Shell, R=File Recipient"
            );
            println!(
                "Status: [pq]=post-quantum, [legacy]=non-PQ, [plugin]=plugin, [mixed - INVALID]=cannot mix PQ and legacy"
            );
            println!();

            let mut mixed_files = Vec::new();
            for (path, recipients) in &files {
                let status = FilePqcStatus::from_recipients(
                    recipients.iter().map(|(_, recipient)| recipient.as_str()),
                );
                if status == FilePqcStatus::Mixed {
                    mixed_files.push(path.clone());
                }
                println!("{} [{}]", path.display(), status.label());
                for (source_kind, recipient) in recipients {
                    let key_kind = classify_recipient(recipient);
                    println!(
                        "  {} [{}] {}",
                        source_kind,
                        key_kind.label(),
                        format_recipient(recipient, *full)
                    );
                }
                println!();
            }

            if !mixed_files.is_empty() {
                eprintln!(
                    "Warning: {} file(s) mix post-quantum and legacy non-PQ recipients and cannot be encrypted until all recipients are post-quantum. See {}",
                    mixed_files.len(),
                    PQ_WARNING_URL
                );
                for path in &mixed_files {
                    eprintln!("  - {}", path.display());
                }
            }
        }
        Commands::Keygen { .. } => unreachable!("handled before identity lookup"),
        Commands::Cache => {
            let cwd = std::env::current_dir().unwrap();
            let project_root = require_project_root(&cwd);
            let cache_path = cache_file_path(&project_root);
            generate_cache_file(&project_root, &cache_path);
        }
    }
}

fn show_secret_diff(
    project_root: &Path,
    cwd: &Path,
    identities: &IdentitySources,
    policy: PqcPolicy,
    vcs_arg: VcsArg,
    from: Option<&str>,
    files: &[PathBuf],
) -> Result<(), String> {
    let vcs = resolve_vcs(project_root, vcs_arg)?;
    let file_args = project_relative_files(files, cwd, project_root)?;
    let changed_paths = changed_paths(vcs, project_root, from, &file_args)?;
    let explicit_files = !file_args.is_empty();
    let base_rev = from.unwrap_or(default_base_rev(vcs));
    let mut saw_encrypted_file = false;
    let mut printed_diff = false;

    if changed_paths.is_empty() {
        eprintln!("No changed files found.");
        return Ok(());
    }

    for path in changed_paths {
        let old_ciphertext = read_base_file(vcs, project_root, base_rev, &path)?;
        let new_ciphertext = read_current_file(vcs, project_root, &path)?;
        let old_is_age = old_ciphertext
            .as_deref()
            .is_some_and(looks_like_age_ciphertext);
        let new_is_age = new_ciphertext
            .as_deref()
            .is_some_and(looks_like_age_ciphertext);

        if !old_is_age && !new_is_age {
            if explicit_files {
                eprintln!("Skipping {}: not an age ciphertext", path.display());
            }
            continue;
        }

        saw_encrypted_file = true;

        let old_plaintext = if old_is_age {
            let ciphertext = old_ciphertext.as_deref().unwrap();
            let (plaintext, warning) = decrypt_ciphertext_buffer(ciphertext, identities, policy)
                .map_err(|e| {
                    format!(
                        "Failed to decrypt {} at {}: {}",
                        path.display(),
                        base_rev,
                        e
                    )
                })?;
            if let Some(warning) = warning {
                eprintln!("{}: {}", path.display(), warning);
            }
            plaintext
        } else {
            Vec::new()
        };

        let new_plaintext = if new_is_age {
            let ciphertext = new_ciphertext.as_deref().unwrap();
            let (plaintext, warning) = decrypt_ciphertext_buffer(ciphertext, identities, policy)
                .map_err(|e| match diff_target_rev(vcs) {
                    Some(revision) => format!(
                        "Failed to decrypt {} at {}: {}",
                        path.display(),
                        revision,
                        e
                    ),
                    None => format!("Failed to decrypt current {}: {}", path.display(), e),
                })?;
            if let Some(warning) = warning {
                eprintln!("{}: {}", path.display(), warning);
            }
            plaintext
        } else {
            Vec::new()
        };

        if old_plaintext == new_plaintext {
            continue;
        }

        let old_label = if old_is_age {
            format!("a/{} ({})", path.display(), base_rev)
        } else {
            "/dev/null".to_string()
        };
        let new_label = if new_is_age {
            match diff_target_rev(vcs) {
                Some(revision) => format!("b/{} ({})", path.display(), revision),
                None => format!("b/{} (current)", path.display()),
            }
        } else {
            "/dev/null".to_string()
        };

        if print_plaintext_diff(&old_label, &old_plaintext, &new_label, &new_plaintext)? {
            printed_diff = true;
        }
    }

    if !saw_encrypted_file {
        eprintln!("No changed encrypted files found.");
    } else if !printed_diff {
        eprintln!("No plaintext changes in changed encrypted files.");
    }

    Ok(())
}

fn resolve_vcs(project_root: &Path, vcs_arg: VcsArg) -> Result<Vcs, String> {
    match vcs_arg {
        VcsArg::Auto => {
            if command_succeeds(project_root, "jj", &["root"]) {
                Ok(Vcs::Jj)
            } else if command_succeeds(project_root, "git", &["rev-parse", "--show-toplevel"]) {
                Ok(Vcs::Git)
            } else {
                Err("Could not find a jj or git repository.".to_string())
            }
        }
        VcsArg::Jj => {
            if command_succeeds(project_root, "jj", &["root"]) {
                Ok(Vcs::Jj)
            } else {
                Err("Could not find a jj repository.".to_string())
            }
        }
        VcsArg::Git => {
            if command_succeeds(project_root, "git", &["rev-parse", "--show-toplevel"]) {
                Ok(Vcs::Git)
            } else {
                Err("Could not find a git repository.".to_string())
            }
        }
    }
}

fn command_succeeds(project_root: &Path, program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .current_dir(project_root)
        .args(args)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

fn default_base_rev(vcs: Vcs) -> &'static str {
    match vcs {
        Vcs::Jj => "@--",
        Vcs::Git => "HEAD",
    }
}

fn diff_target_rev(vcs: Vcs) -> Option<&'static str> {
    match vcs {
        // `jj commit` leaves an empty working-copy commit. Diff its parent so
        // the change that was just committed does not disappear from output.
        Vcs::Jj => Some("@-"),
        Vcs::Git => None,
    }
}

fn project_relative_files(
    files: &[PathBuf],
    cwd: &Path,
    project_root: &Path,
) -> Result<Vec<PathBuf>, String> {
    let mut relative_files = Vec::new();
    let normalized_project_root = normalize_path(project_root);
    for file in files {
        let absolute = if file.is_absolute() {
            file.clone()
        } else {
            cwd.join(file)
        };
        let absolute = normalize_path(&absolute);
        let relative = absolute
            .strip_prefix(&normalized_project_root)
            .map_err(|_| {
                format!(
                    "{} is not inside project root {}",
                    file.display(),
                    project_root.display()
                )
            })?;
        relative_files.push(relative.to_path_buf());
    }
    Ok(relative_files)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn changed_paths(
    vcs: Vcs,
    project_root: &Path,
    from: Option<&str>,
    files: &[PathBuf],
) -> Result<Vec<PathBuf>, String> {
    let output = match vcs {
        Vcs::Jj => {
            let mut command = Command::new("jj");
            command
                .current_dir(project_root)
                .arg("diff")
                .arg("--name-only");
            if let Some(from) = from {
                command
                    .arg("--from")
                    .arg(from)
                    .arg("--to")
                    .arg(diff_target_rev(vcs).expect("jj has a revision diff target"));
            } else {
                command
                    .arg("--revision")
                    .arg(diff_target_rev(vcs).expect("jj has a revision diff target"));
            }
            if !files.is_empty() {
                command.arg("--");
                for file in files {
                    command.arg(file);
                }
            }
            command
                .output()
                .map_err(|e| format!("Failed to run jj diff: {}", e))?
        }
        Vcs::Git => {
            let mut command = Command::new("git");
            command
                .current_dir(project_root)
                .arg("diff")
                .arg("--name-only")
                .arg(from.unwrap_or(default_base_rev(vcs)))
                .arg("--");
            for file in files {
                command.arg(file);
            }
            command
                .output()
                .map_err(|e| format!("Failed to run git diff: {}", e))?
        }
    };

    if !output.status.success() {
        return Err(format!(
            "{} diff failed:\n{}",
            vcs_name(vcs),
            command_output_error(&output)
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut paths = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(PathBuf::from)
        .collect::<Vec<_>>();
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn vcs_name(vcs: Vcs) -> &'static str {
    match vcs {
        Vcs::Jj => "jj",
        Vcs::Git => "git",
    }
}

fn command_output_error(output: &std::process::Output) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        return stderr.trim().to_string();
    }
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn read_base_file(
    vcs: Vcs,
    project_root: &Path,
    base_rev: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, String> {
    match vcs {
        Vcs::Jj => read_jj_file(project_root, base_rev, path),
        Vcs::Git => read_git_revision_file(project_root, base_rev, path),
    }
}

fn read_current_file(
    vcs: Vcs,
    project_root: &Path,
    path: &Path,
) -> Result<Option<Vec<u8>>, String> {
    match vcs {
        Vcs::Jj => read_jj_file(
            project_root,
            diff_target_rev(vcs).expect("jj has a revision diff target"),
            path,
        ),
        Vcs::Git => match std::fs::read(project_root.join(path)) {
            Ok(contents) => Ok(Some(contents)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("Failed to read {}: {}", path.display(), e)),
        },
    }
}

fn read_jj_file(
    project_root: &Path,
    revision: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, String> {
    let output = Command::new("jj")
        .current_dir(project_root)
        .arg("file")
        .arg("show")
        .arg("--revision")
        .arg(revision)
        .arg(path)
        .output()
        .map_err(|e| format!("Failed to run jj file show: {}", e))?;

    if output.status.success() {
        Ok(Some(output.stdout))
    } else {
        Ok(None)
    }
}

fn read_git_revision_file(
    project_root: &Path,
    revision: &str,
    path: &Path,
) -> Result<Option<Vec<u8>>, String> {
    let revision_path = format!("{}:{}", revision, path.display());
    let output = Command::new("git")
        .current_dir(project_root)
        .arg("show")
        .arg("--no-ext-diff")
        .arg(revision_path)
        .output()
        .map_err(|e| format!("Failed to run git show: {}", e))?;

    if output.status.success() {
        Ok(Some(output.stdout))
    } else {
        Ok(None)
    }
}

fn looks_like_age_ciphertext(contents: &[u8]) -> bool {
    let first_non_whitespace = contents
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(contents.len());
    let trimmed = &contents[first_non_whitespace..];
    trimmed.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
        || trimmed.starts_with(b"age-encryption.org/v1")
}

#[derive(Clone, Debug, Default)]
struct IdentitySources {
    explicit: Vec<String>,
    defaults: Vec<String>,
}

fn load_identities(sources: &IdentitySources) -> Result<Vec<Box<dyn Identity>>, String> {
    let mut loaded: Vec<Box<dyn Identity>> = Vec::new();

    if !sources.explicit.is_empty() {
        let mut stdin_guard = StdinGuard::new(true);
        let explicit = read_identities(sources.explicit.clone(), Some(30), &mut stdin_guard)
            .map_err(|e| format!("Failed to read identities: {}", e))?;
        loaded.extend(explicit);
    }

    for path in &sources.defaults {
        let mut stdin_guard = StdinGuard::new(true);
        if let Ok(default_ids) = read_identities(vec![path.clone()], Some(30), &mut stdin_guard) {
            loaded.extend(default_ids);
        }
    }

    Ok(loaded)
}

fn decrypt_ciphertext_buffer(
    contents: &[u8],
    identities: &IdentitySources,
    policy: PqcPolicy,
) -> Result<(Vec<u8>, Option<String>), String> {
    let armor_reader = ArmoredReader::new(contents);
    let decryptor =
        age::Decryptor::new(armor_reader).map_err(|e| format!("Invalid age ciphertext: {}", e))?;

    let warning = policy.check_decrypt_header(&decryptor)?;

    let mut decrypted = vec![];
    let identity = load_identities(identities)?;
    let identity_refs: Vec<&dyn Identity> = identity.iter().map(|i| i.as_ref()).collect();
    let mut reader = decryptor
        .decrypt(identity_refs.into_iter())
        .map_err(|_| "You do not have an identity able to decrypt this file.".to_string())?;
    reader
        .read_to_end(&mut decrypted)
        .map_err(|e| format!("Failed to decrypt ciphertext: {}", e))?;

    Ok((decrypted, warning))
}

fn print_plaintext_diff(
    old_label: &str,
    old_plaintext: &[u8],
    new_label: &str,
    new_plaintext: &[u8],
) -> Result<bool, String> {
    let old_temp = temp_file::empty();
    let new_temp = temp_file::empty();
    std::fs::write(old_temp.path(), old_plaintext)
        .map_err(|e| format!("Failed to write diff input: {}", e))?;
    std::fs::write(new_temp.path(), new_plaintext)
        .map_err(|e| format!("Failed to write diff input: {}", e))?;

    let output = Command::new("diff")
        .arg("-u")
        .arg("--label")
        .arg(old_label)
        .arg("--label")
        .arg(new_label)
        .arg(old_temp.path())
        .arg(new_temp.path())
        .output()
        .map_err(|e| format!("Failed to run diff: {}", e))?;

    if !output.status.success() && output.status.code() != Some(1) {
        return Err(format!("diff failed:\n{}", command_output_error(&output)));
    }

    if output.stdout.is_empty() {
        return Ok(false);
    }

    std::io::stdout()
        .write_all(&output.stdout)
        .map_err(|e| format!("Failed to write diff output: {}", e))?;
    Ok(true)
}

fn cache_file_hash(project_root: &Path) -> String {
    let mut hasher = Sha3_256::new();
    hasher.update(project_root.to_string_lossy().as_bytes());
    let hash = hasher.finalize();
    hash[..4].iter().map(|b| format!("{:02x}", b)).collect()
}

fn cache_file_path(project_root: &Path) -> PathBuf {
    let hash = cache_file_hash(project_root);
    let dir = cache_dir().unwrap();
    if !dir.exists() {
        std::fs::create_dir_all(&dir).unwrap();
    }
    dir.join(format!("arcanum-{}.json", hash))
}

fn default_identity_candidates(
    home_dir: Option<&Path>,
    xdg_config_home: Option<&Path>,
    config_dir: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let mut push_unique = |path: PathBuf| {
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    };

    if let Some(xdg) = xdg_config_home.filter(|p| !p.as_os_str().is_empty()) {
        push_unique(xdg.join("age/keys.txt"));
        push_unique(xdg.join("arcanum/key.txt"));
    }

    if let Some(home) = home_dir {
        push_unique(home.join(".config/age/keys.txt"));
        push_unique(home.join(".config/arcanum/key.txt"));
    }

    if let Some(cfg) = config_dir {
        push_unique(cfg.join("age/keys.txt"));
        push_unique(cfg.join("arcanum/key.txt"));
    }

    if let Some(home) = home_dir {
        push_unique(home.join(".ssh/id_ed25519"));
        push_unique(home.join(".ssh/id_rsa"));
    }

    candidates
}

fn identity_files(cli: &Cli) -> IdentitySources {
    let mut explicit = Vec::new();
    for identity in &cli.identity {
        if identity.exists() {
            let s = identity.display().to_string();
            if !explicit.contains(&s) {
                explicit.push(s);
            }
        } else {
            eprintln!(
                "Warning: identity file does not exist: {}",
                identity.display()
            );
        }
    }

    let xdg_config_home = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let home_dir = dirs::home_dir();
    let config_dir = dirs::config_dir();

    let mut defaults = Vec::new();
    for candidate in default_identity_candidates(
        home_dir.as_deref(),
        xdg_config_home.as_deref(),
        config_dir.as_deref(),
    ) {
        if candidate.exists() {
            let s = candidate.display().to_string();
            if !explicit.contains(&s) && !defaults.contains(&s) {
                defaults.push(s);
            }
        }
    }

    IdentitySources { explicit, defaults }
}

fn load_cache_file(project_root: &Path) -> CacheFile {
    let cache = cache_file_path(project_root);
    if cache.exists() {
        let data = std::fs::read_to_string(&cache).unwrap();
        if let Ok(cache_file) = serde_json::from_str::<CacheFile>(&data) {
            return cache_file;
        }
    }
    generate_cache_file(project_root, &cache)
}

fn generate_cache_file(project_root: &Path, cache: &Path) -> CacheFile {
    let result = Command::new("nix")
        .arg("eval")
        .arg("--json")
        .arg(".#lib.arcanum")
        .current_dir(project_root)
        .output()
        .unwrap();

    if !result.status.success() {
        eprintln!("nix eval failed");
        eprintln!("stdout: {}", String::from_utf8_lossy(&result.stdout));
        eprintln!("stderr: {}", String::from_utf8_lossy(&result.stderr));
        std::process::exit(1);
    }
    let data = String::from_utf8(result.stdout).unwrap();
    let cache_file = serde_json::from_str(&data).unwrap();
    std::fs::write(cache, data).unwrap();
    cache_file
}

fn plaintext_from_ciphertext_source(
    source: &Path,
    identities: &IdentitySources,
    policy: PqcPolicy,
) -> Vec<u8> {
    if !source.exists() {
        eprintln!("ciphertext does not exist: {:?}", source);
        return vec![];
    }

    let encrypted = std::fs::read(source).unwrap();
    decrypt_or_exit(&encrypted, identities, policy)
}

fn decrypt_or_exit(encrypted: &[u8], identities: &IdentitySources, policy: PqcPolicy) -> Vec<u8> {
    match decrypt_ciphertext_buffer(encrypted, identities, policy) {
        Ok((decrypted, warning)) => {
            if let Some(warning) = warning {
                eprintln!("{}", warning);
            }
            decrypted
        }
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    }
}

fn open_editor(path: &Path) -> Result<(), String> {
    eprintln!(
        "Opening plaintext in editor: {}",
        get_editor().map_err(|e| e.to_string())?.display()
    );
    edit_file(path).map_err(|e| e.to_string())
}

fn edit_plaintext(
    project_root: &Path,
    ciphertext_path: &Path,
    original_plaintext_data: &[u8],
    recipients: &ResolvedRecipients,
    identities: &IdentitySources,
    policy: PqcPolicy,
    editor: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let t = PlaintextTempFile::new(ciphertext_path, None)?;
    std::fs::write(t.path(), original_plaintext_data).unwrap();
    editor(t.path())?;
    let plaintext_data = std::fs::read(t.path()).unwrap();
    drop(t);
    if plaintext_data.is_empty() {
        eprintln!(
            "edited plaintext is empty, not writing to {:?}",
            ciphertext_path
        );
        return Ok(());
    }
    if plaintext_data == original_plaintext_data {
        eprintln!(
            "Plaintext is unchanged, not writing to {:?}",
            ciphertext_path
        );
        eprintln!("If you want to re-encrypt the files to new recipents, use the 'rekey' command.");
        return Ok(());
    }
    let ciphertext_data = encrypt_with_warning(&plaintext_data, recipients, policy)?;
    // The recipient labels already passed policy for these exact bytes.
    let verify_policy = PqcPolicy {
        required: PqcRequired::AllowInsecure,
        warnings: PqcWarnings::Silence,
    };
    decrypt_ciphertext_buffer(&ciphertext_data, identities, verify_policy)?;

    if let Some(parent) = ciphertext_path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(ciphertext_path, ciphertext_data).unwrap();
    eprintln!("Wrote ciphertext to {:?}", ciphertext_path);
    for destination in update_edited_plaintext(project_root, ciphertext_path, &plaintext_data)? {
        eprintln!("Updated decrypted file at {:?}", destination);
    }
    Ok(())
}

fn merge_plaintexts(
    ciphertext: &Path,
    ours_plaintext: &[u8],
    theirs_plaintext: &[u8],
    recipients: &ResolvedRecipients,
    policy: PqcPolicy,
    in_merge: bool,
    merge: impl FnOnce(&Path, &Path, &Path) -> std::io::Result<std::process::Output>,
) -> Result<(), String> {
    let conflict_type = if in_merge { "merge" } else { "rebase" };

    // Create temporary files for the decrypted versions
    let plain_temp = |label: &str| match PlaintextTempFile::new(ciphertext, Some(label)) {
        Ok(temp) => Some(temp),
        Err(e) => {
            eprintln!("{}", e);
            None
        }
    };
    let (Some(ours_plain_temp), Some(theirs_plain_temp), Some(merged_temp)) = (
        plain_temp("ours"),
        plain_temp("theirs"),
        plain_temp("merged"),
    ) else {
        return Ok(());
    };

    std::fs::write(ours_plain_temp.path(), ours_plaintext).unwrap();
    std::fs::write(theirs_plain_temp.path(), theirs_plaintext).unwrap();

    eprintln!("Attempting automatic merge of plaintext versions...");

    // Try to merge using git merge-file
    let merge_result = merge(
        ours_plain_temp.path(),
        theirs_plain_temp.path(),
        merged_temp.path(),
    );

    match merge_result {
        Ok(output) if output.status.success() => {
            // Successful automatic merge
            eprintln!("Automatic merge successful!");
            std::fs::write(merged_temp.path(), &output.stdout).unwrap();
        }
        _ => {
            // Merge failed, need manual resolution
            eprintln!("Automatic merge failed. Opening editor for manual resolution...");
            eprintln!("Ours version: {:?}", ours_plain_temp.path());
            eprintln!("Theirs version: {:?}", theirs_plain_temp.path());

            // Create a file with conflict markers for manual editing
            let mut conflict_content = String::new();
            let ours_label = if in_merge {
                "HEAD (ours)"
            } else {
                "Current (ours)"
            };
            let theirs_label = if in_merge {
                "MERGE_HEAD (theirs)"
            } else {
                "Incoming (theirs)"
            };

            conflict_content.push_str(&format!("<<<<<<< {}\n", ours_label));
            conflict_content.push_str(&String::from_utf8_lossy(&ours_plaintext));
            if !ours_plaintext.ends_with(b"\n") {
                conflict_content.push('\n');
            }
            conflict_content.push_str("=======\n");
            conflict_content.push_str(&String::from_utf8_lossy(&theirs_plaintext));
            if !theirs_plaintext.ends_with(b"\n") {
                conflict_content.push('\n');
            }
            conflict_content.push_str(&format!(">>>>>>> {}\n", theirs_label));

            std::fs::write(merged_temp.path(), conflict_content).unwrap();

            eprintln!(
                "Opening merged file in editor: {}",
                get_editor().unwrap().display()
            );
            edit_file(merged_temp.path()).map_err(|e| e.to_string())?;
        }
    }

    let merged_plaintext = std::fs::read(merged_temp.path()).unwrap();

    if merged_plaintext.is_empty() {
        eprintln!("Merged plaintext is empty, not writing to {:?}", ciphertext);
        return Ok(());
    }

    // Check if there are still conflict markers
    let merged_content = String::from_utf8_lossy(&merged_plaintext);
    if merged_content.contains("<<<<<<< ") || merged_content.contains(">>>>>>> ") {
        eprintln!("Warning: Conflict markers still present in merged content");
        eprintln!("Please resolve all conflicts before proceeding");
        return Ok(());
    }

    // Show diff information
    eprintln!("\n=== MERGE SUMMARY ===");

    // Show diff between ours and theirs
    eprintln!("Differences between conflicting versions:");
    let diff_result = Command::new("diff")
        .args([
            "-u",
            ours_plain_temp.path().to_str().unwrap(),
            theirs_plain_temp.path().to_str().unwrap(),
        ])
        .output();

    match diff_result {
        Ok(output) => {
            let diff_output = String::from_utf8_lossy(&output.stdout);
            if !diff_output.trim().is_empty() {
                // Replace temp file paths with meaningful labels in diff output
                let diff_labeled = diff_output
                    .replace(
                        ours_plain_temp.path().to_str().unwrap(),
                        &format!("{} (ours)", conflict_type),
                    )
                    .replace(
                        theirs_plain_temp.path().to_str().unwrap(),
                        &format!("{} (theirs)", conflict_type),
                    );
                eprintln!("{}", diff_labeled);
            } else {
                eprintln!("No differences found between versions");
            }
        }
        Err(_) => {
            // Fallback: show simple line counts
            let ours_lines = String::from_utf8_lossy(&ours_plaintext).lines().count();
            let theirs_lines = String::from_utf8_lossy(&theirs_plaintext).lines().count();
            let merged_lines = merged_content.lines().count();
            eprintln!("Ours version: {} lines", ours_lines);
            eprintln!("Theirs version: {} lines", theirs_lines);
            eprintln!("Merged result: {} lines", merged_lines);
        }
    }

    // Show a summary of the final merged content
    let merged_lines = merged_content.lines().count();
    let merged_chars = merged_content.len();
    eprintln!(
        "\nFinal merged result: {} lines, {} characters",
        merged_lines, merged_chars
    );

    // Show first few lines of merged content as preview
    let preview_lines: Vec<&str> = merged_content.lines().take(5).collect();
    if !preview_lines.is_empty() {
        eprintln!(
            "Preview of merged content (first {} lines):",
            preview_lines.len()
        );
        for (i, line) in preview_lines.iter().enumerate() {
            eprintln!("  {}: {}", i + 1, line);
        }
        if merged_lines > 5 {
            eprintln!("  ... ({} more lines)", merged_lines - 5);
        }
    }
    // Show how the final result compares to each original version
    eprintln!("Changes from ours version to final result:");
    let ours_to_final_diff = Command::new("diff")
        .args([
            "-u",
            ours_plain_temp.path().to_str().unwrap(),
            merged_temp.path().to_str().unwrap(),
        ])
        .output();

    match ours_to_final_diff {
        Ok(output) if !output.stdout.is_empty() => {
            let diff_output = String::from_utf8_lossy(&output.stdout);
            let diff_labeled = diff_output
                .replace(
                    ours_plain_temp.path().to_str().unwrap(),
                    &format!("{} (ours)", conflict_type),
                )
                .replace(merged_temp.path().to_str().unwrap(), "final result");
            eprintln!("{}", diff_labeled);
        }
        _ => eprintln!("No changes from ours version"),
    }

    eprintln!("Changes from theirs version to final result:");
    let theirs_to_final_diff = Command::new("diff")
        .args([
            "-u",
            theirs_plain_temp.path().to_str().unwrap(),
            merged_temp.path().to_str().unwrap(),
        ])
        .output();

    match theirs_to_final_diff {
        Ok(output) if !output.stdout.is_empty() => {
            let diff_output = String::from_utf8_lossy(&output.stdout);
            let diff_labeled = diff_output
                .replace(
                    theirs_plain_temp.path().to_str().unwrap(),
                    &format!("{} (theirs)", conflict_type),
                )
                .replace(merged_temp.path().to_str().unwrap(), "final result");
            eprintln!("{}", diff_labeled);
        }
        _ => eprintln!("No changes from theirs version"),
    }

    eprintln!("====================\n");

    // Encrypt the merged result
    drop((ours_plain_temp, theirs_plain_temp, merged_temp));
    let merged_ciphertext = encrypt_with_warning(&merged_plaintext, recipients, policy)?;
    std::fs::write(ciphertext, merged_ciphertext).unwrap();
    eprintln!(
        "Successfully resolved merge conflicts and wrote to {:?}",
        ciphertext
    );
    Ok(())
}

fn encrypt_with_warning(
    data: &[u8],
    recipients: &ResolvedRecipients,
    policy: PqcPolicy,
) -> Result<Vec<u8>, String> {
    let (encrypted, warning) = ciphertext_from_plaintext_buffer(data, recipients, policy)?;
    if let Some(w) = warning {
        eprintln!("{}", w);
    }
    Ok(encrypted)
}
struct LabelCapturingRecipient<'a> {
    inner: &'a dyn Recipient,
    all_postquantum: &'a std::cell::Cell<bool>,
}
impl Recipient for LabelCapturingRecipient<'_> {
    fn wrap_file_key(
        &self,
        key: &age_core::format::FileKey,
    ) -> Result<
        (
            Vec<age_core::format::Stanza>,
            std::collections::HashSet<String>,
        ),
        EncryptError,
    > {
        let (stanzas, labels) = self.inner.wrap_file_key(key)?;
        if !labels.contains("postquantum") {
            self.all_postquantum.set(false);
        }
        Ok((stanzas, labels))
    }
}

fn ciphertext_from_plaintext_buffer(
    plaintext: &[u8],
    recipients: &ResolvedRecipients,
    policy: PqcPolicy,
) -> Result<(Vec<u8>, Option<String>), String> {
    policy.check_encrypt_recipients(&recipients.raw)?;

    let all_postquantum = std::cell::Cell::new(true);
    let wrapped: Vec<_> = recipients
        .parsed
        .iter()
        .map(|r| LabelCapturingRecipient {
            inner: r.as_ref(),
            all_postquantum: &all_postquantum,
        })
        .collect();
    let recipient_refs = wrapped.iter().map(|r| r as &dyn Recipient);
    let encryptor = age::Encryptor::with_recipients(recipient_refs).map_err(|e| {
        match e {
            EncryptError::IncompatibleRecipients { .. } => format!(
                "Cannot combine incompatible recipient types in the same file (for example, post-quantum and non-post-quantum recipients). See {}",
                PQ_WARNING_URL
            ),
            other => format!("Failed to initialize encryptor: {}", other),
        }
    })?;
    let warning = policy.check_encrypt_labels(all_postquantum.get(), &recipients.raw)?;
    let mut encrypted = vec![];
    let mut armored_writer =
        age::armor::ArmoredWriter::wrap_output(&mut encrypted, Format::AsciiArmor)
            .map_err(|e| format!("Failed to initialize armored writer: {}", e))?;
    let mut writer = encryptor
        .wrap_output(&mut armored_writer)
        .map_err(|e| format!("Failed to write encrypted header: {}", e))?;
    writer
        .write_all(plaintext)
        .map_err(|e| format!("Failed to encrypt plaintext: {}", e))?;
    writer
        .finish()
        .map_err(|e| format!("Failed to finish encryption: {}", e))?;
    armored_writer
        .finish()
        .map_err(|e| format!("Failed to finish armored output: {}", e))?;

    Ok((encrypted, warning))
}

fn format_utc_timestamp(now: SystemTime) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

fn create_secret_parent_dir(parent: &Path) -> Result<(), String> {
    if parent.is_dir() {
        return Ok(());
    }

    if let Some(grandparent) = parent.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(grandparent).map_err(|e| {
            format!(
                "Failed to create directory {}: {}",
                grandparent.display(),
                e
            )
        })?;
    }

    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }

    match builder.create(parent) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && parent.is_dir() => Ok(()),
        Err(e) => Err(format!(
            "Failed to create directory {}: {}",
            parent.display(),
            e
        )),
    }
}

fn write_secret_output(path: &Path, contents: &[u8], force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "Refusing to overwrite existing file {} (use --force to overwrite)",
            path.display()
        ));
    }

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_secret_parent_dir(parent)?;
    }

    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if force {
        options.create(true).truncate(true);
    } else {
        options.create_new(true);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(path)
        .map_err(|e| format!("Failed to create {}: {}", path.display(), e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set permissions on {}: {}", path.display(), e))?;
    }

    file.write_all(contents)
        .map_err(|e| format!("Failed to write {}: {}", path.display(), e))?;
    Ok(())
}

fn run_keygen(
    output: Option<&Path>,
    public_key_from: Option<&Path>,
    force: bool,
) -> Result<(), String> {
    if let Some(identity_path) = public_key_from {
        let identity_file = age::IdentityFile::from_file(identity_path.display().to_string())
            .map_err(|e| {
                format!(
                    "Failed to read identity file {}: {}",
                    identity_path.display(),
                    e
                )
            })?;
        let mut buf = Vec::new();
        identity_file
            .write_recipients_file(&mut buf)
            .map_err(|e| format!("Failed to derive public key(s): {}", e))?;

        if let Some(out_path) = output {
            if out_path.exists() && !force {
                return Err(format!(
                    "Refusing to overwrite existing file {} (use --force to overwrite)",
                    out_path.display()
                ));
            }
            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed to create directory {}: {}", parent.display(), e)
                })?;
            }
            std::fs::write(out_path, &buf)
                .map_err(|e| format!("Failed to write {}: {}", out_path.display(), e))?;
        } else {
            std::io::stdout()
                .write_all(&buf)
                .map_err(|e| format!("Failed to write public key(s): {}", e))?;
        }
        return Ok(());
    }

    let identity = age::pq::Identity::generate();
    let public_key = identity.to_public();
    let created = format_utc_timestamp(SystemTime::now());
    let secret = identity.to_string();
    let rendered = format!(
        "# created: {}\n# public key: {}\n{}\n",
        created,
        public_key,
        secret.expose_secret()
    );

    if let Some(out_path) = output {
        write_secret_output(out_path, rendered.as_bytes(), force)?;
    } else {
        std::io::stdout()
            .write_all(rendered.as_bytes())
            .map_err(|e| format!("Failed to write identity: {}", e))?;
    }

    eprintln!("Public key: {}", public_key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jj_diff_defaults_to_the_working_copy_parent() {
        assert_eq!(default_base_rev(Vcs::Jj), "@--");
        assert_eq!(diff_target_rev(Vcs::Jj), Some("@-"));
    }

    #[test]
    fn git_diff_defaults_to_head_and_the_working_tree() {
        assert_eq!(default_base_rev(Vcs::Git), "HEAD");
        assert_eq!(diff_target_rev(Vcs::Git), None);
    }

    #[test]
    fn plaintext_name_parts_strips_the_age_suffix() {
        assert_eq!(
            plaintext_name_parts(Path::new("secrets/github-actions.toml.age")),
            ("github-actions".to_string(), "toml".to_string())
        );
    }

    #[test]
    fn plaintext_name_parts_falls_back_when_there_is_no_inner_extension() {
        assert_eq!(
            plaintext_name_parts(Path::new("secrets/project.age")),
            ("project".to_string(), "txt".to_string())
        );
    }

    #[test]
    fn plaintext_name_parts_handles_paths_that_are_not_age_files() {
        assert_eq!(
            plaintext_name_parts(Path::new("secrets/project.env")),
            ("project".to_string(), "env".to_string())
        );
    }

    #[test]
    fn relative_paths_are_resolved_from_the_project_root() {
        assert_eq!(
            absolute_path(
                Path::new("/project"),
                Path::new("secrets/github-actions.toml.age")
            ),
            PathBuf::from("/project/secrets/github-actions.toml.age")
        );
    }

    #[test]
    fn absolute_paths_are_not_changed() {
        assert_eq!(
            absolute_path(
                Path::new("/project"),
                Path::new("/elsewhere/github-actions.toml.age")
            ),
            PathBuf::from("/elsewhere/github-actions.toml.age")
        );
    }

    #[test]
    fn edited_plaintext_updates_only_the_matching_destination() {
        let matching = temp_file::empty();
        let other = temp_file::empty();
        std::fs::write(matching.path(), b"old matching value").unwrap();
        std::fs::write(other.path(), b"old other value").unwrap();
        let files = vec![
            EditFile {
                source: PathBuf::from("secrets/project.env.age"),
                dest: matching.path().to_path_buf(),
            },
            EditFile {
                source: PathBuf::from("secrets/other.env.age"),
                dest: other.path().to_path_buf(),
            },
        ];

        let updated = update_edited_plaintext_files(
            Path::new("/project"),
            Path::new("secrets/project.env.age"),
            b"new matching value",
            files,
        )
        .unwrap();

        assert_eq!(updated, vec![matching.path().to_path_buf()]);
        assert_eq!(
            std::fs::read(matching.path()).unwrap(),
            b"new matching value"
        );
        assert_eq!(std::fs::read(other.path()).unwrap(), b"old other value");
    }

    #[test]
    fn relative_destination_is_resolved_from_the_project_root() {
        let project_root = {
            let placeholder = temp_file::empty();
            let path = placeholder.path().to_path_buf();
            drop(placeholder);
            std::fs::create_dir(&path).unwrap();
            path
        };
        let destination = PathBuf::from(".github-actions.toml");
        let files = vec![EditFile {
            source: PathBuf::from("secrets/github-actions.toml.age"),
            dest: destination,
        }];

        let updated = update_edited_plaintext_files(
            &project_root,
            Path::new("secrets/github-actions.toml.age"),
            b"plaintext",
            files,
        )
        .unwrap();

        let destination = project_root.join(".github-actions.toml");
        assert_eq!(updated, vec![destination.clone()]);
        assert_eq!(std::fs::read(&destination).unwrap(), b"plaintext");
        std::fs::remove_dir_all(project_root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn updated_plaintext_is_only_readable_by_the_owner() {
        use std::os::unix::fs::PermissionsExt;
        let destination = temp_file::empty();
        let files = vec![EditFile {
            source: PathBuf::from("secrets/project.env.age"),
            dest: destination.path().to_path_buf(),
        }];

        update_edited_plaintext_files(
            Path::new("/project"),
            Path::new("secrets/project.env.age"),
            b"plaintext",
            files,
        )
        .unwrap();

        let mode = std::fs::metadata(destination.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{:o}", mode);
    }

    #[test]
    fn plaintext_temp_file_is_named_after_the_ciphertext() {
        let temp = PlaintextTempFile::new(Path::new("secrets/github-actions.toml.age"), None)
            .expect("temp file");
        let name = temp
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(name.starts_with("github-actions."), "{}", name);
        assert!(name.ends_with(".toml"), "{}", name);
        assert!(temp.path().exists());
    }

    #[test]
    fn plaintext_temp_file_includes_the_label() {
        let temp = PlaintextTempFile::new(Path::new("secrets/project.env.age"), Some("ours"))
            .expect("temp file");
        let name = temp
            .path()
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(name.starts_with("project.ours."), "{}", name);
        assert!(name.ends_with(".env"), "{}", name);
    }

    #[cfg(unix)]
    #[test]
    fn plaintext_temp_file_is_only_readable_by_the_owner() {
        use std::os::unix::fs::PermissionsExt;
        let temp =
            PlaintextTempFile::new(Path::new("secrets/project.env.age"), None).expect("temp file");
        let mode = std::fs::metadata(temp.path()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{:o}", mode);
    }

    #[test]
    fn plaintext_temp_file_is_removed_on_drop() {
        let path = {
            let temp = PlaintextTempFile::new(Path::new("secrets/project.env.age"), None)
                .expect("temp file");
            std::fs::write(temp.path(), b"plaintext").unwrap();
            temp.path().to_path_buf()
        };
        assert!(!path.exists(), "{:?} was left behind", path);
    }

    /// Re-runs itself in a child process that gets killed mid-"edit", which is
    /// the only way to observe the signal handler without killing the harness.
    #[cfg(unix)]
    #[test]
    fn plaintext_temp_file_is_removed_when_killed_by_a_signal() {
        const REPORT_TO: &str = "ARCANUM_TEST_SIGNAL_REPORT_TO";

        if let Ok(report_to) = std::env::var(REPORT_TO) {
            let temp = PlaintextTempFile::new(Path::new("secrets/project.env.age"), None)
                .expect("temp file");
            std::fs::write(temp.path(), b"plaintext").unwrap();
            std::fs::write(&report_to, temp.path().as_os_str().as_encoded_bytes()).unwrap();
            unsafe { libc::raise(libc::SIGTERM) };
            unreachable!("SIGTERM should have terminated the child");
        }

        let report_to = temp_file::empty();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "--quiet",
                "tests::plaintext_temp_file_is_removed_when_killed_by_a_signal",
            ])
            .env(REPORT_TO, report_to.path())
            .status()
            .expect("re-run test binary");

        assert_eq!(
            status.code(),
            None,
            "child should have died from the signal, not exited"
        );

        let reported = std::fs::read(report_to.path()).unwrap();
        assert!(!reported.is_empty(), "child never reported its temp file");
        let leaked = PathBuf::from(String::from_utf8(reported).unwrap());
        assert!(!leaked.exists(), "{:?} survived the signal", leaked);
    }

    #[test]
    fn pqc_policy_parses_env_values() {
        assert_eq!(
            PqcPolicy::from_values(None, None).unwrap(),
            PqcPolicy {
                required: PqcRequired::AllowInsecure,
                warnings: PqcWarnings::Default,
            }
        );
        assert_eq!(
            PqcPolicy::from_values(Some("ALLOW_ONLY_DECRYPT"), Some("VERBOSE")).unwrap(),
            PqcPolicy {
                required: PqcRequired::AllowOnlyDecrypt,
                warnings: PqcWarnings::Verbose,
            }
        );
        assert_eq!(
            PqcPolicy::from_values(Some("YES"), Some("SILENCE_I_KNOW_ITS_NOT_SAFE")).unwrap(),
            PqcPolicy {
                required: PqcRequired::Yes,
                warnings: PqcWarnings::Silence,
            }
        );
        assert!(PqcPolicy::from_values(Some("BOGUS"), None).is_err());
        assert!(PqcPolicy::from_values(None, Some("BOGUS")).is_err());
    }

    #[test]
    fn classify_recipient_identifies_pq_legacy_and_plugin_keys() {
        let pq_key = age::pq::Identity::generate().to_public().to_string();
        assert_eq!(classify_recipient(&pq_key), RecipientKind::Pq);
        assert_eq!(
            classify_recipient("age1tagpq1exampledata"),
            RecipientKind::TagPq
        );
        assert_eq!(
            classify_recipient("age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa"),
            RecipientKind::LegacyX25519
        );
        assert_eq!(
            classify_recipient(
                "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
            ),
            RecipientKind::LegacyTag
        );
        assert_eq!(
            classify_recipient(
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII5gspOWcPeO/Qol7NbmvKIN8iQtGBYqhtPWwJMLSpYo user@host"
            ),
            RecipientKind::LegacySsh
        );
        assert_eq!(
            classify_recipient("age1yubikey1qf39example"),
            RecipientKind::Plugin
        );
        assert_eq!(classify_recipient("not-a-key"), RecipientKind::Unknown);
    }

    #[test]
    fn file_pqc_status_detects_pq_legacy_and_mixed_sets() {
        let pq_key = age::pq::Identity::generate().to_public().to_string();
        let legacy_ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII5gspOWcPeO/Qol7NbmvKIN8iQtGBYqhtPWwJMLSpYo user@host";
        let legacy_age = "age1t7rxyev2z3rw82stdlrrepyc39nvn86l5078zqkf5uasdy86jp6svpy7pa";

        assert_eq!(
            FilePqcStatus::from_recipients([pq_key.as_str()]),
            FilePqcStatus::PostQuantum
        );
        assert_eq!(
            FilePqcStatus::from_recipients([legacy_ssh, legacy_age]),
            FilePqcStatus::Legacy
        );
        assert_eq!(
            FilePqcStatus::from_recipients([pq_key.as_str(), legacy_ssh]),
            FilePqcStatus::Mixed
        );
    }

    #[test]
    fn format_recipient_abbreviates_long_pq_keys_unless_full() {
        let pq_key = age::pq::Identity::generate().to_public().to_string();
        let short = format_recipient(&pq_key, false);
        assert!(short.starts_with("age1pq1"));
        assert!(short.contains("..."));
        assert!(short.len() < 40);
        assert_eq!(format_recipient(&pq_key, true), pq_key);

        let ssh_key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAII5gspOWcPeO/Qol7NbmvKIN8iQtGBYqhtPWwJMLSpYo";
        assert_eq!(format_recipient(ssh_key, false), ssh_key);
    }

    #[test]
    fn default_identity_candidates_prefer_age_and_arcanum_over_ssh() {
        let candidates = default_identity_candidates(
            Some(Path::new("/home/alice")),
            Some(Path::new("/xdg/config")),
            Some(Path::new("/home/alice/Library/Application Support")),
        );
        assert_eq!(
            candidates,
            vec![
                PathBuf::from("/xdg/config/age/keys.txt"),
                PathBuf::from("/xdg/config/arcanum/key.txt"),
                PathBuf::from("/home/alice/.config/age/keys.txt"),
                PathBuf::from("/home/alice/.config/arcanum/key.txt"),
                PathBuf::from("/home/alice/Library/Application Support/age/keys.txt"),
                PathBuf::from("/home/alice/Library/Application Support/arcanum/key.txt"),
                PathBuf::from("/home/alice/.ssh/id_ed25519"),
                PathBuf::from("/home/alice/.ssh/id_rsa"),
            ]
        );
    }

    #[test]
    fn default_identity_candidates_deduplicate_matching_config_dirs() {
        let candidates = default_identity_candidates(
            Some(Path::new("/home/alice")),
            Some(Path::new("/home/alice/.config")),
            Some(Path::new("/home/alice/.config")),
        );
        assert_eq!(
            candidates,
            vec![
                PathBuf::from("/home/alice/.config/age/keys.txt"),
                PathBuf::from("/home/alice/.config/arcanum/key.txt"),
                PathBuf::from("/home/alice/.ssh/id_ed25519"),
                PathBuf::from("/home/alice/.ssh/id_rsa"),
            ]
        );
    }

    // Model a plugin's independent stanza tags and label assertions. The optional
    // identity-backed stanza lets the edit tests exercise real age decryption.
    #[allow(deprecated)]
    struct TestRecipient {
        labels: Vec<&'static str>,
        tag: &'static str,
        inner: Option<age::x25519::Recipient>,
        on_wrap: Box<dyn Fn() + Send>,
    }

    impl Recipient for TestRecipient {
        fn wrap_file_key(
            &self,
            key: &age_core::format::FileKey,
        ) -> Result<
            (
                Vec<age_core::format::Stanza>,
                std::collections::HashSet<String>,
            ),
            EncryptError,
        > {
            (self.on_wrap)();
            let mut stanzas = match &self.inner {
                Some(inner) => inner.wrap_file_key(key)?.0,
                None => Vec::new(),
            };
            stanzas.push(age_core::format::Stanza {
                tag: self.tag.into(),
                args: vec![],
                body: vec![1],
            });
            Ok((stanzas, self.labels.iter().map(|s| s.to_string()).collect()))
        }
    }

    fn mock_recipients(mock: TestRecipient) -> ResolvedRecipients {
        ResolvedRecipients {
            raw: vec!["age1testplugin1example".into()],
            parsed: vec![Box::new(mock)],
        }
    }

    #[test]
    fn plugin_policy_uses_labels_during_the_only_wrap() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        for required in [
            PqcRequired::Yes,
            PqcRequired::AllowOnlyDecrypt,
            PqcRequired::AllowInsecure,
        ] {
            for (labels, tag, pq) in [
                (vec!["postquantum"], "custom", true),
                (vec!["private", "postquantum"], "custom", true),
                (vec![], "mlkem768x25519", false),
            ] {
                let calls = Arc::new(AtomicUsize::new(0));
                let count = calls.clone();
                let recipients = mock_recipients(TestRecipient {
                    labels,
                    tag,
                    inner: None,
                    on_wrap: Box::new(move || {
                        count.fetch_add(1, Ordering::Relaxed);
                    }),
                });
                let policy = PqcPolicy {
                    required,
                    warnings: PqcWarnings::Verbose,
                };
                let result = ciphertext_from_plaintext_buffer(b"sample", &recipients, policy);
                if pq || required == PqcRequired::AllowInsecure {
                    assert_eq!(result.unwrap().1.is_none(), pq);
                } else {
                    assert!(result.unwrap_err().contains("does not assert"));
                }
                assert_eq!(calls.load(Ordering::Relaxed), 1);
            }
        }
        for compatible in [true, false] {
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let mut recipients = mock_recipients(TestRecipient {
                labels: if compatible {
                    vec!["postquantum"]
                } else {
                    vec![]
                },
                tag: "custom",
                inner: None,
                on_wrap: Box::new(move || {
                    count.fetch_add(1, Ordering::Relaxed);
                }),
            });
            recipients
                .parsed
                .push(Box::new(age::pq::Identity::generate().to_public()));
            let result = ciphertext_from_plaintext_buffer(
                b"sample",
                &recipients,
                PqcPolicy {
                    required: PqcRequired::Yes,
                    warnings: PqcWarnings::Verbose,
                },
            );
            if compatible {
                assert!(result.unwrap().1.is_none());
            } else {
                assert!(result.unwrap_err().contains("incompatible"));
            }
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn edit_and_merge_unlink_plaintext_before_encryption_failure() {
        use std::sync::{Arc, Mutex};
        for merging in [false, true] {
            let paths = Arc::new(Mutex::new(Vec::<PathBuf>::new()));
            let observed = paths.clone();
            let source = temp_file::with_contents(b"original");
            let recipients = mock_recipients(TestRecipient {
                labels: vec![],
                tag: "custom",
                inner: None,
                on_wrap: Box::new(move || {
                    let paths = observed.lock().unwrap();
                    assert_eq!(paths.len(), if merging { 3 } else { 1 });
                    assert!(paths.iter().all(|p| !p.exists()));
                }),
            });
            let policy = PqcPolicy {
                required: PqcRequired::Yes,
                warnings: PqcWarnings::Default,
            };
            let result = if merging {
                merge_plaintexts(
                    source.path(),
                    b"ours",
                    b"theirs",
                    &recipients,
                    policy,
                    true,
                    |ours, theirs, merged| {
                        paths
                            .lock()
                            .unwrap()
                            .extend([ours, theirs, merged].map(Path::to_owned));
                        Command::new("cat").arg(theirs).output()
                    },
                )
            } else {
                edit_plaintext(
                    Path::new("."),
                    source.path(),
                    b"original",
                    &recipients,
                    &IdentitySources::default(),
                    policy,
                    |path| {
                        paths.lock().unwrap().push(path.to_owned());
                        std::fs::write(path, b"edited").map_err(|e| e.to_string())
                    },
                )
            };
            assert!(result.unwrap_err().contains("does not assert"));
            assert_eq!(std::fs::read(source.path()).unwrap(), b"original");
        }
    }

    #[test]
    fn edit_cleans_up_on_destination_update_failure() {
        // Isolate ARCANUM_EDIT_FILES from other tests in this process.
        const CHILD: &str = "ARCANUM_TEST_DESTINATION_UPDATE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "tests::edit_cleans_up_on_destination_update_failure",
                ])
                .env(CHILD, "1")
                .env("ARCANUM_EDIT_FILES", "invalid json")
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let id = age::pq::Identity::generate();
        let id_file = temp_file::with_contents(id.to_string().expose_secret().as_bytes());
        let ids = IdentitySources {
            explicit: vec![id_file.path().display().to_string()],
            defaults: vec![],
        };
        let policy = PqcPolicy {
            required: PqcRequired::Yes,
            warnings: PqcWarnings::Default,
        };
        let recipients = parse_recipients(&[id.to_public().to_string()], policy).unwrap();
        let source = temp_file::empty();
        let mut edited_path = None;
        let result = edit_plaintext(
            Path::new("."),
            source.path(),
            b"",
            &recipients,
            &ids,
            policy,
            |path| {
                edited_path = Some(path.to_owned());
                std::fs::write(path, b"edited").map_err(|e| e.to_string())
            },
        );
        assert!(result.unwrap_err().contains("Invalid ARCANUM_EDIT_FILES"));
        assert!(!edited_path.unwrap().exists());
    }

    #[test]
    #[allow(deprecated)]
    fn edit_verifies_identity_after_plugin_label_check() {
        let id = age::x25519::Identity::generate();
        let id_file = temp_file::with_contents(id.to_string().expose_secret().as_bytes());
        let recipients = mock_recipients(TestRecipient {
            labels: vec!["postquantum"],
            tag: "custom",
            inner: Some(id.to_public()),
            on_wrap: Box::new(|| {}),
        });
        let policy = PqcPolicy {
            required: PqcRequired::Yes,
            warnings: PqcWarnings::Verbose,
        };
        let source = temp_file::with_contents(b"original");
        let edit = |ids: &IdentitySources| {
            edit_plaintext(
                Path::new("."),
                source.path(),
                b"original",
                &recipients,
                ids,
                policy,
                |path| std::fs::write(path, b"edited").map_err(|e| e.to_string()),
            )
        };
        assert!(
            edit(&IdentitySources::default())
                .unwrap_err()
                .contains("identity")
        );
        assert_eq!(std::fs::read(source.path()).unwrap(), b"original");
        let ids = IdentitySources {
            explicit: vec![id_file.path().display().to_string()],
            defaults: vec![],
        };
        edit(&ids).unwrap();
        let encrypted = std::fs::read(source.path()).unwrap();
        assert!(decrypt_ciphertext_buffer(&encrypted, &ids, policy).is_err());
        assert_eq!(
            decrypt_ciphertext_buffer(
                &encrypted,
                &ids,
                PqcPolicy {
                    required: PqcRequired::AllowInsecure,
                    ..policy
                }
            )
            .unwrap()
            .0,
            b"edited"
        );
    }

    #[test]
    fn pq_round_trip_succeeds_under_strict_pqc_policy_without_warnings() {
        let identity = age::pq::Identity::generate();
        let recipient = identity.to_public().to_string();
        let id_file = temp_file::empty();
        std::fs::write(
            id_file.path(),
            format!("{}\n", identity.to_string().expose_secret()),
        )
        .unwrap();

        let strict = PqcPolicy {
            required: PqcRequired::Yes,
            warnings: PqcWarnings::Verbose,
        };
        let resolved = parse_recipients(&[recipient], strict).unwrap();
        let (ciphertext, enc_warning) =
            ciphertext_from_plaintext_buffer(b"pq secret payload", &resolved, strict).unwrap();
        assert!(enc_warning.is_none());

        let sources = IdentitySources {
            explicit: vec![id_file.path().display().to_string()],
            defaults: vec![],
        };
        let (plaintext, dec_warning) =
            decrypt_ciphertext_buffer(&ciphertext, &sources, strict).unwrap();
        assert!(dec_warning.is_none());
        assert_eq!(plaintext, b"pq secret payload");
    }

    #[test]
    #[allow(deprecated)]
    fn legacy_keys_respect_pqc_required_and_warnings() {
        let legacy_id = age::x25519::Identity::generate();
        let legacy_recipient = legacy_id.to_public().to_string();
        let id_file = temp_file::empty();
        std::fs::write(
            id_file.path(),
            format!("{}\n", legacy_id.to_string().expose_secret()),
        )
        .unwrap();
        let sources = IdentitySources {
            explicit: vec![id_file.path().display().to_string()],
            defaults: vec![],
        };

        // ALLOW_ONLY_DECRYPT blocks encrypting to legacy recipients.
        let allow_only_decrypt = PqcPolicy {
            required: PqcRequired::AllowOnlyDecrypt,
            warnings: PqcWarnings::Default,
        };
        assert!(
            parse_recipients(std::slice::from_ref(&legacy_recipient), allow_only_decrypt).is_err()
        );

        // Default policy allows encrypting with a warning.
        let default_policy = PqcPolicy {
            required: PqcRequired::AllowInsecure,
            warnings: PqcWarnings::Verbose,
        };
        let resolved =
            parse_recipients(std::slice::from_ref(&legacy_recipient), default_policy).unwrap();
        let (ciphertext, enc_warning) =
            ciphertext_from_plaintext_buffer(b"legacy secret", &resolved, default_policy).unwrap();
        let enc_warning = enc_warning.expect("expected PQC warning on legacy encrypt");
        assert!(enc_warning.contains(PQ_WARNING_URL));
        assert!(enc_warning.contains("X25519"));

        // ALLOW_ONLY_DECRYPT still allows decrypting legacy files with a warning.
        let (plaintext, dec_warning) =
            decrypt_ciphertext_buffer(&ciphertext, &sources, allow_only_decrypt).unwrap();
        assert_eq!(plaintext, b"legacy secret");
        assert!(
            dec_warning
                .expect("expected PQC warning")
                .contains(PQ_WARNING_URL)
        );

        // SILENCE_I_KNOW_ITS_NOT_SAFE suppresses warnings.
        let silent = PqcPolicy {
            required: PqcRequired::AllowInsecure,
            warnings: PqcWarnings::Silence,
        };
        let (_, silent_warning) = decrypt_ciphertext_buffer(&ciphertext, &sources, silent).unwrap();
        assert!(silent_warning.is_none());

        // YES blocks decrypting legacy files.
        let strict = PqcPolicy {
            required: PqcRequired::Yes,
            warnings: PqcWarnings::Default,
        };
        let err = decrypt_ciphertext_buffer(&ciphertext, &sources, strict).unwrap_err();
        assert!(err.contains("X25519"));
        assert!(err.contains("AGE_PQC_REQUIRED=YES"));
    }

    #[test]
    #[allow(deprecated)]
    fn mixed_pq_and_legacy_recipients_are_rejected() {
        let pq_recipient = age::pq::Identity::generate().to_public().to_string();
        let legacy_recipient = age::x25519::Identity::generate().to_public().to_string();
        let policy = PqcPolicy {
            required: PqcRequired::AllowInsecure,
            warnings: PqcWarnings::Default,
        };

        let err = parse_recipients(&[pq_recipient, legacy_recipient], policy)
            .err()
            .expect("mixed recipients should be rejected");
        assert!(err.contains("Cannot mix post-quantum and legacy"));
        assert!(err.contains(PQ_WARNING_URL));
    }

    #[test]
    fn keygen_writes_pq_identity_and_derives_public_key() {
        let dir = {
            let placeholder = temp_file::empty();
            let path = placeholder.path().to_path_buf();
            drop(placeholder);
            std::fs::create_dir(&path).unwrap();
            path
        };
        let key_path = dir.join("nested/key.txt");
        let pub_path = dir.join("key.pub");

        run_keygen(Some(&key_path), None, false).unwrap();
        assert!(key_path.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{:o}", mode);
            let dir_mode = std::fs::metadata(key_path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(dir_mode & 0o777, 0o700, "{:o}", dir_mode);
        }

        // Refuses to overwrite without --force.
        assert!(run_keygen(Some(&key_path), None, false).is_err());

        let contents = std::fs::read_to_string(&key_path).unwrap();
        assert!(contents.contains("# created: "));
        assert!(contents.contains("# public key: age1pq1"));
        assert!(contents.contains("AGE-SECRET-KEY-PQ-1"));

        // Derive public key with -y / --public-key.
        run_keygen(Some(&pub_path), Some(&key_path), false).unwrap();
        let pub_key = std::fs::read_to_string(&pub_path).unwrap();
        let pub_key = pub_key.trim();
        assert!(pub_key.starts_with("age1pq1"));
        assert!(contents.contains(&format!("# public key: {}", pub_key)));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn keygen_sets_0700_only_on_newly_created_leaf_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = {
            let placeholder = temp_file::empty();
            let path = placeholder.path().to_path_buf();
            drop(placeholder);
            std::fs::create_dir(&path).unwrap();
            path
        };

        // Pre-existing parent directory keeps its original permissions.
        let existing_dir = dir.join("existing");
        std::fs::create_dir(&existing_dir).unwrap();
        std::fs::set_permissions(&existing_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let existing_key = existing_dir.join("key.txt");
        run_keygen(Some(&existing_key), None, false).unwrap();
        let existing_mode = std::fs::metadata(&existing_dir)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(existing_mode & 0o777, 0o755, "{:o}", existing_mode);

        // Multi-level new path sets 0700 on leaf dir while leaving ancestor at default umask.
        let nested_key = dir.join("config/age/keys.txt");
        run_keygen(Some(&nested_key), None, false).unwrap();
        let leaf_mode = std::fs::metadata(dir.join("config/age"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(leaf_mode & 0o777, 0o700, "{:o}", leaf_mode);

        let probe_dir = dir.join("probe_umask");
        std::fs::create_dir(&probe_dir).unwrap();
        let expected_default = std::fs::metadata(&probe_dir).unwrap().permissions().mode() & 0o777;
        let ancestor_mode = std::fs::metadata(dir.join("config"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(ancestor_mode, expected_default);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cache_file_hash_is_eight_lowercase_hex_chars() {
        let hash = cache_file_hash(Path::new("/project/example"));
        assert_eq!(hash.len(), 8);
        assert!(
            hash.chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
    }

    #[test]
    fn format_utc_timestamp_formats_unix_epoch() {
        assert_eq!(format_utc_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn cache_file_deserializes_null_and_missing_optional_fields() {
        let json = r#"{
            "nixos": {
                "host1": {
                    "adminRecipients": ["age1pq1admin"],
                    "files": {
                        "secret-null": {
                            "dest": null,
                            "source": "secrets/null.age",
                            "directoryPermissions": null,
                            "makeDirectory": false,
                            "group": "root",
                            "owner": "root",
                            "permissions": "0400",
                            "recipients": ["age1pq1host"]
                        },
                        "secret-omitted": {
                            "source": "secrets/omitted.age",
                            "makeDirectory": true,
                            "group": "root",
                            "owner": "root",
                            "permissions": "0400",
                            "recipients": []
                        },
                        "secret-set": {
                            "dest": "/run/keys/token",
                            "source": "secrets/set.age",
                            "directoryPermissions": "0750",
                            "makeDirectory": true,
                            "group": "svc",
                            "owner": "svc",
                            "permissions": "0400",
                            "recipients": ["age1pq1host"]
                        }
                    }
                }
            },
            "darwin": {},
            "devShells": {},
            "homeManager": {},
            "flake": {
                "adminRecipients": [],
                "files": {}
            }
        }"#;

        let cache: CacheFile = serde_json::from_str(json).expect("CacheFile should deserialize");
        let files = &cache.nixos.as_ref().unwrap()["host1"].files;

        assert_eq!(files["secret-null"].dest, None);
        assert_eq!(files["secret-null"].directory_permissions, None);

        assert_eq!(files["secret-omitted"].dest, None);
        assert_eq!(files["secret-omitted"].directory_permissions, None);

        assert_eq!(
            files["secret-set"].dest.as_deref(),
            Some(Path::new("/run/keys/token"))
        );
        assert_eq!(
            files["secret-set"].directory_permissions.as_deref(),
            Some("0750")
        );
    }
}
