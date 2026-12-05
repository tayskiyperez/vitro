use anyhow::{Context, Result};
use base64::Engine;
use lru::LruCache;
use parking_lot::Mutex;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

const LEAF_CACHE_CAPACITY: usize = 512;

/// Pure-Rust local Certificate Authority with LRU-cached dynamic ECDSA P-256 leaf certs.
pub struct CertificateAuthority {
    ca_cert: Certificate,
    ca_key: KeyPair,
    ca_cert_pem: String,
    ca_cert_der: Vec<u8>,
    ca_cert_path: PathBuf,
    ca_key_path: PathBuf,
    spki_pin_b64: String,
    leaf_cache: Mutex<LruCache<String, Arc<ServerConfig>>>,
}

impl CertificateAuthority {
    pub fn default_dir() -> PathBuf {
        home_dir().join(".vitro")
    }

    pub fn load_or_create(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)
            .with_context(|| format!("failed to create CA directory {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }

        let ca_cert_path = dir.join("ca.pem");
        let ca_key_path = dir.join("ca-key.pem");

        let (ca_cert, ca_key, ca_cert_pem, ca_cert_der) =
            if ca_cert_path.exists() && ca_key_path.exists() {
                let cert_pem = fs::read_to_string(&ca_cert_path)
                    .with_context(|| format!("failed to read {}", ca_cert_path.display()))?;
                let key_pem = fs::read_to_string(&ca_key_path)
                    .with_context(|| format!("failed to read {}", ca_key_path.display()))?;
                let key_pair = KeyPair::from_pem(&key_pem)
                    .context("failed to parse existing Vitro CA private key")?;
                let params = CertificateParams::from_ca_cert_pem(&cert_pem)
                    .context("failed to parse existing Vitro CA certificate")?;
                let cert = params
                    .self_signed(&key_pair)
                    .context("failed to reconstruct CA signer")?;
                let der = pem_to_der(&cert_pem)?;
                (cert, key_pair, cert_pem, der)
            } else {
                let mut params = CertificateParams::default();
                let mut dn = DistinguishedName::new();
                dn.push(DnType::CommonName, "Vitro Local Debugging CA");
                dn.push(DnType::OrganizationName, "Vitro Proxy");
                params.distinguished_name = dn;
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.key_usages = vec![
                    KeyUsagePurpose::KeyCertSign,
                    KeyUsagePurpose::CrlSign,
                    KeyUsagePurpose::DigitalSignature,
                ];
                let now = OffsetDateTime::now_utc();
                params.not_before = now - Duration::days(1);
                params.not_after = now + Duration::days(3650);

                let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
                    .context("failed to generate ECDSA P-256 CA key")?;
                let cert = params
                    .self_signed(&key_pair)
                    .context("failed to self-sign Vitro CA certificate")?;
                let cert_pem = cert.pem();
                let key_pem = key_pair.serialize_pem();
                let der = cert.der().to_vec();

                fs::write(&ca_cert_path, &cert_pem)
                    .with_context(|| format!("failed to write {}", ca_cert_path.display()))?;
                write_owner_only(&ca_key_path, key_pem.as_bytes())
                    .with_context(|| format!("failed to write {}", ca_key_path.display()))?;

                (cert, key_pair, cert_pem, der)
            };

        let spki_pin_b64 = compute_spki_pin_from_key(&ca_key);

        Ok(Self {
            ca_cert,
            ca_key,
            ca_cert_pem,
            ca_cert_der,
            ca_cert_path,
            ca_key_path,
            spki_pin_b64,
            leaf_cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(LEAF_CACHE_CAPACITY).unwrap(),
            )),
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_cert_der(&self) -> &[u8] {
        &self.ca_cert_der
    }

    pub fn ca_cert_path(&self) -> &Path {
        &self.ca_cert_path
    }

    pub fn ca_key_path(&self) -> &Path {
        &self.ca_key_path
    }

    /// Base64-encoded SHA-256 of SubjectPublicKeyInfo, compatible with
    /// Chromium's `--ignore-certificate-errors-spki-list=<pin>`.
    pub fn spki_pin_base64(&self) -> &str {
        &self.spki_pin_b64
    }

    /// Returns a cached TLS `ServerConfig` for `host`, generating a leaf cert on miss.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        let trimmed = host.trim();
        let unbracketed = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(trimmed);
        let normalized = unbracketed.to_ascii_lowercase();
        {
            let mut cache = self.leaf_cache.lock();
            if let Some(cfg) = cache.get(&normalized) {
                return Ok(Arc::clone(cfg));
            }
        }

        let cfg = Arc::new(self.generate_server_config(&normalized)?);
        let mut cache = self.leaf_cache.lock();
        cache.put(normalized, Arc::clone(&cfg));
        Ok(cfg)
    }

    fn generate_server_config(&self, host: &str) -> Result<ServerConfig> {
        let mut params = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, host);
        params.distinguished_name = dn;
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(365);

        if let Ok(ip) = host.parse::<IpAddr>() {
            params.subject_alt_names = vec![SanType::IpAddress(ip)];
        } else {
            let ia5 = rcgen::Ia5String::try_from(host.to_string())
                .with_context(|| format!("invalid DNS SAN hostname: {host}"))?;
            params.subject_alt_names = vec![SanType::DnsName(ia5)];
        }

        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .context("failed to generate leaf ECDSA key")?;
        let leaf_cert = params
            .signed_by(&leaf_key, &self.ca_cert, &self.ca_key)
            .with_context(|| format!("failed to sign leaf cert for {host}"))?;

        let cert_chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(self.ca_cert_der.clone()),
        ];
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let mut config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert_chain, key_der)
            .context("failed to build rustls ServerConfig")?;

        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(config)
    }
}

fn pem_to_der(pem_str: &str) -> Result<Vec<u8>> {
    let mut reader = std::io::BufReader::new(pem_str.as_bytes());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .context("no CERTIFICATE block found in CA PEM")??;
    Ok(cert.to_vec())
}

fn compute_spki_pin_from_key(key: &KeyPair) -> String {
    let spki_der = key.public_key_der();
    let digest = Sha256::digest(&spki_der);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

fn home_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

/// Renders an ASCII QR code for mobile device certificate onboarding.
pub fn render_qr_terminal(url: &str) -> Option<String> {
    let code = qrcode::QrCode::new(url.as_bytes()).ok()?;
    let string = code
        .render::<char>()
        .quiet_zone(true)
        .module_dimensions(2, 1)
        .build();
    Some(string)
}

/// Install the local CA into the current user's trust store (explicit user command only).
pub fn install_ca_trust(ca_path: &Path) -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("certutil")
            .args(["-user", "-addstore", "Root", &ca_path.to_string_lossy()])
            .output()
            .context("failed to invoke certutil")?;
        if !out.status.success() {
            anyhow::bail!("certutil failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        Ok(format!(
            "Installed Vitro CA into Windows Current User Root store ({})",
            ca_path.display()
        ))
    }

    #[cfg(target_os = "macos")]
    {
        let home_keychain = home_dir().join("Library/Keychains/login.keychain-db");
        let out = std::process::Command::new("security")
            .args([
                "add-trusted-cert",
                "-r",
                "trustRoot",
                "-k",
                &home_keychain.to_string_lossy(),
                &ca_path.to_string_lossy(),
            ])
            .output()
            .context("failed to invoke macOS security tool")?;
        if !out.status.success() {
            anyhow::bail!(
                "security add-trusted-cert failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(format!(
            "Installed Vitro CA into macOS login keychain ({})",
            ca_path.display()
        ))
    }

    #[cfg(target_os = "linux")]
    {
        Ok(format!(
            "To trust Vitro CA system-wide on Linux, copy {} to /usr/local/share/ca-certificates/vitro.crt and run `sudo update-ca-certificates` (Debian/Ubuntu) or /etc/pki/ca-trust/source/anchors/ and `sudo update-ca-trust` (Fedora/RHEL). For zero-sudo per-process capture, use `vitro run -- <cmd>`.",
            ca_path.display()
        ))
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok(format!(
            "Import {} into your OS trust store manually, or use `vitro run -- <cmd>` for per-process trust.",
            ca_path.display()
        ))
    }
}

/// Remove the local CA from the current user's trust store.
pub fn uninstall_ca_trust() -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("certutil")
            .args(["-user", "-delstore", "Root", "Vitro Local Debugging CA"])
            .output()
            .context("failed to invoke certutil")?;
        if !out.status.success() {
            anyhow::bail!(
                "certutil -delstore failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok("Removed 'Vitro Local Debugging CA' from Windows Current User Root store.".into())
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("security")
            .args(["delete-certificate", "-c", "Vitro Local Debugging CA"])
            .output()
            .context("failed to invoke macOS security tool")?;
        if !out.status.success() {
            anyhow::bail!(
                "security delete-certificate failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok("Removed 'Vitro Local Debugging CA' from macOS keychain.".into())
    }

    #[cfg(target_os = "linux")]
    {
        Ok("Remove /usr/local/share/ca-certificates/vitro.crt and run `sudo update-ca-certificates --fresh`.".into())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok("Remove 'Vitro Local Debugging CA' from your OS trust store manually.".into())
    }
}

/// Write a secret file with `0600` atomically at creation time on Unix (no `0644` TOCTOU window).
pub fn write_owner_only(path: &Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)
    }
}
