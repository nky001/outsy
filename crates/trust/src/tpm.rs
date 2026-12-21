//! Keys that live in a TPM 2.0. A small client written here, with no C
//! library: it speaks the TPM command format to `/dev/tpmrm0` (the kernel's
//! resource manager) or, for tests, to `swtpm` on a Unix socket
//! (`unix:/path`).
//!
//! The device key is an ECDSA P-256 key made inside the TPM with `fixedTPM`
//! and `fixedParent`: its private part never leaves the chip. What is kept on
//! disk is that private part encrypted by the TPM's own storage key, so a copy
//! of the disk is useless without the same TPM. Secrets the TPM cannot use
//! itself (an operator's Ed25519 key, an ML-DSA seed) are sealed instead: an
//! AES key sealed to the TPM encrypts them, and only that TPM can unseal it.
//!
//! Every object is created under a storage primary key made from the owner
//! hierarchy's seed with a fixed template, so the same TPM always derives the
//! same primary key and nothing has to be stored in the TPM itself.

use crate::TrustError;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

type Result<T> = std::result::Result<T, TrustError>;

/// Where the TPM is when nothing else is said.
pub const DEFAULT_DEVICE: &str = "/dev/tpmrm0";
/// PEM label of a device key held in a TPM.
pub const KEY_PEM_LABEL: &str = "OUTSY TPM KEY";
/// PEM label of data sealed to a TPM.
pub const SEALED_PEM_LABEL: &str = "OUTSY TPM SEALED";
const FORMAT_VERSION: u8 = 1;

const ST_NO_SESSIONS: u16 = 0x8001;
const ST_SESSIONS: u16 = 0x8002;
const ST_HASHCHECK: u16 = 0x8024;
const RH_OWNER: u32 = 0x4000_0001;
const RH_NULL: u32 = 0x4000_0007;
const RS_PW: u32 = 0x4000_0009;

const CC_CREATE_PRIMARY: u32 = 0x131;
const CC_CREATE: u32 = 0x153;
const CC_LOAD: u32 = 0x157;
const CC_SIGN: u32 = 0x15D;
const CC_UNSEAL: u32 = 0x15E;
const CC_FLUSH_CONTEXT: u32 = 0x165;
const CC_GET_RANDOM: u32 = 0x17B;

const ALG_AES: u16 = 0x0006;
const ALG_KEYEDHASH: u16 = 0x0008;
const ALG_SHA256: u16 = 0x000B;
const ALG_NULL: u16 = 0x0010;
const ALG_ECDSA: u16 = 0x0018;
const ALG_ECC: u16 = 0x0023;
const ALG_CFB: u16 = 0x0043;
const ECC_NIST_P256: u16 = 0x0003;

const FIXED_TPM: u32 = 1 << 1;
const FIXED_PARENT: u32 = 1 << 4;
const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const USER_WITH_AUTH: u32 = 1 << 6;
const NO_DA: u32 = 1 << 10;
const RESTRICTED: u32 = 1 << 16;
const DECRYPT: u32 = 1 << 17;
const SIGN: u32 = 1 << 18;

/// Largest secret the TPM seals directly (`MAX_SYM_DATA`).
const MAX_SEALED: usize = 128;

fn tpm_err(what: impl std::fmt::Display) -> TrustError {
    TrustError::Tpm(what.to_string())
}

/// What a TPM response code means, in words, for the ones a user meets.
fn explain(rc: u32) -> String {
    // Format-1 codes carry the parameter/handle/session number in bits 8..11.
    let base = if rc & 0x80 != 0 { rc & 0xBF } else { rc };
    let what = match base {
        0x9F => "this key was made by another TPM (or the TPM was cleared): a copy of the key file cannot be used without the TPM that made it",
        0x8E | 0xA2 => "authorization failed: the owner hierarchy has a password",
        0x921 => "the TPM is in dictionary-attack lockout",
        0x100 => "the TPM was not started (TPM2_Startup)",
        0x902 | 0x903 => "the TPM is out of object memory",
        _ => "",
    };
    if what.is_empty() {
        format!("TPM error 0x{rc:03x}")
    } else {
        format!("TPM error 0x{rc:03x}: {what}")
    }
}

enum Io {
    Device(std::fs::File),
    #[cfg(unix)]
    Socket(std::os::unix::net::UnixStream),
}

/// One open connection to a TPM. Transient objects it loads are flushed
/// before it is dropped.
struct Tpm {
    io: Io,
    loaded: Vec<u32>,
}

impl Tpm {
    fn open(device: &str) -> Result<Self> {
        let io = match device.strip_prefix("unix:") {
            #[cfg(unix)]
            Some(path) => Io::Socket(
                std::os::unix::net::UnixStream::connect(path)
                    .map_err(|e| tpm_err(format!("{device}: {e}")))?,
            ),
            #[cfg(not(unix))]
            Some(_) => return Err(tpm_err("TPM sockets need a Unix system")),
            None => Io::Device(
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(device)
                    .map_err(|e| tpm_err(format!("{device}: {e}")))?,
            ),
        };
        Ok(Self { io, loaded: vec![] })
    }

    fn transmit(&mut self, cmd: &[u8]) -> Result<Vec<u8>> {
        let io_err = |e: std::io::Error| tpm_err(format!("TPM I/O: {e}"));
        match &mut self.io {
            // The resource manager answers a whole response to one read.
            Io::Device(f) => {
                f.write_all(cmd).map_err(io_err)?;
                let mut buf = vec![0u8; 4096];
                let n = f.read(&mut buf).map_err(io_err)?;
                buf.truncate(n);
                Ok(buf)
            }
            #[cfg(unix)]
            Io::Socket(s) => {
                s.write_all(cmd).map_err(io_err)?;
                let mut head = [0u8; 10];
                s.read_exact(&mut head).map_err(io_err)?;
                let size = u32::from_be_bytes([head[2], head[3], head[4], head[5]]) as usize;
                if !(10..=8192).contains(&size) {
                    return Err(tpm_err("malformed TPM response"));
                }
                let mut out = head.to_vec();
                out.resize(size, 0);
                s.read_exact(&mut out[10..]).map_err(io_err)?;
                Ok(out)
            }
        }
    }

    /// Run a command; the response after its 10-byte header.
    fn call(&mut self, code: u32, handles: &[u32], params: &[u8], auth: bool) -> Result<Vec<u8>> {
        let mut c = Vec::with_capacity(64 + params.len());
        c.extend_from_slice(&if auth { ST_SESSIONS } else { ST_NO_SESSIONS }.to_be_bytes());
        c.extend_from_slice(&[0; 4]);
        c.extend_from_slice(&code.to_be_bytes());
        for h in handles {
            c.extend_from_slice(&h.to_be_bytes());
        }
        if auth {
            // One password session with the empty password.
            let mut a = RS_PW.to_be_bytes().to_vec();
            a.extend_from_slice(&0u16.to_be_bytes());
            a.push(0x01);
            a.extend_from_slice(&0u16.to_be_bytes());
            c.extend_from_slice(&(a.len() as u32).to_be_bytes());
            c.extend_from_slice(&a);
        }
        c.extend_from_slice(params);
        let len = (c.len() as u32).to_be_bytes();
        c[2..6].copy_from_slice(&len);
        let r = self.transmit(&c)?;
        if r.len() < 10 {
            return Err(tpm_err("short TPM response"));
        }
        let rc = u32::from_be_bytes([r[6], r[7], r[8], r[9]]);
        if rc != 0 {
            return Err(tpm_err(explain(rc)));
        }
        Ok(r[10..].to_vec())
    }

    fn primary(&mut self) -> Result<u32> {
        let mut p = sensitive_create(&[]);
        p.extend(tpm2b(&storage_template()));
        p.extend_from_slice(&0u16.to_be_bytes()); // outsideInfo
        p.extend_from_slice(&0u32.to_be_bytes()); // creationPCR
        let r = self.call(CC_CREATE_PRIMARY, &[RH_OWNER], &p, true)?;
        let h = Reader::new(&r).u32()?;
        self.loaded.push(h);
        Ok(h)
    }

    /// Create an object under the storage primary key: (private, public), each
    /// a TPM2B with its size.
    fn create(&mut self, template: &[u8], data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        let parent = self.primary()?;
        let mut p = sensitive_create(data);
        p.extend(tpm2b(template));
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u32.to_be_bytes());
        let r = self.call(CC_CREATE, &[parent], &p, true)?;
        let mut rd = Reader::new(&r);
        rd.u32()?; // parameter size
        let private = rd.tpm2b_whole()?;
        let public = rd.tpm2b_whole()?;
        Ok((private, public))
    }

    fn load(&mut self, private: &[u8], public: &[u8]) -> Result<u32> {
        let parent = self.primary()?;
        let mut p = private.to_vec();
        p.extend_from_slice(public);
        let r = self.call(CC_LOAD, &[parent], &p, true)?;
        let h = Reader::new(&r).u32()?;
        self.loaded.push(h);
        Ok(h)
    }

    fn random(&mut self, n: u16) -> Result<Vec<u8>> {
        let r = self.call(CC_GET_RANDOM, &[], &n.to_be_bytes(), false)?;
        Reader::new(&r).tpm2b()
    }
}

impl Drop for Tpm {
    fn drop(&mut self) {
        // A socket TPM keeps transient objects after a disconnect; free them.
        for h in std::mem::take(&mut self.loaded).into_iter().rev() {
            let _ = self.call(CC_FLUSH_CONTEXT, &[], &h.to_be_bytes(), false);
        }
    }
}

fn tpm2b(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

fn sensitive_create(data: &[u8]) -> Vec<u8> {
    let mut inner = 0u16.to_be_bytes().to_vec(); // userAuth
    inner.extend(tpm2b(data));
    tpm2b(&inner)
}

fn ecc_template(attrs: u32, symmetric: &[u8], scheme: &[u8]) -> Vec<u8> {
    let mut t = ALG_ECC.to_be_bytes().to_vec();
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&attrs.to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    t.extend_from_slice(symmetric);
    t.extend_from_slice(scheme);
    t.extend_from_slice(&ECC_NIST_P256.to_be_bytes());
    t.extend_from_slice(&ALG_NULL.to_be_bytes()); // kdf
    t.extend_from_slice(&0u16.to_be_bytes()); // unique.x
    t.extend_from_slice(&0u16.to_be_bytes()); // unique.y
    t
}

fn storage_template() -> Vec<u8> {
    let mut sym = ALG_AES.to_be_bytes().to_vec();
    sym.extend_from_slice(&128u16.to_be_bytes());
    sym.extend_from_slice(&ALG_CFB.to_be_bytes());
    ecc_template(
        FIXED_TPM
            | FIXED_PARENT
            | SENSITIVE_DATA_ORIGIN
            | USER_WITH_AUTH
            | NO_DA
            | RESTRICTED
            | DECRYPT,
        &sym,
        &ALG_NULL.to_be_bytes(),
    )
}

fn signing_template() -> Vec<u8> {
    let mut scheme = ALG_ECDSA.to_be_bytes().to_vec();
    scheme.extend_from_slice(&ALG_SHA256.to_be_bytes());
    ecc_template(
        FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | SIGN,
        &ALG_NULL.to_be_bytes(),
        &scheme,
    )
}

fn sealed_template() -> Vec<u8> {
    let mut t = ALG_KEYEDHASH.to_be_bytes().to_vec();
    t.extend_from_slice(&ALG_SHA256.to_be_bytes());
    t.extend_from_slice(&(FIXED_TPM | FIXED_PARENT | USER_WITH_AUTH | NO_DA).to_be_bytes());
    t.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
    t.extend_from_slice(&ALG_NULL.to_be_bytes()); // keyedhash scheme
    t.extend_from_slice(&0u16.to_be_bytes()); // unique
    t
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|e| *e <= self.b.len());
        let end = end.ok_or_else(|| tpm_err("truncated TPM structure"))?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn tpm2b(&mut self) -> Result<Vec<u8>> {
        let n = self.u16()? as usize;
        Ok(self.take(n)?.to_vec())
    }
    /// A TPM2B with its size, as it goes back into a command.
    fn tpm2b_whole(&mut self) -> Result<Vec<u8>> {
        let start = self.at;
        let n = self.u16()? as usize;
        self.take(n)?;
        Ok(self.b[start..self.at].to_vec())
    }
}

/// The uncompressed point of an ECC public area (TPM2B_PUBLIC with its size).
fn ecc_point(public: &[u8]) -> Result<Vec<u8>> {
    let mut r = Reader::new(public);
    r.u16()?; // size
    if r.u16()? != ALG_ECC {
        return Err(tpm_err("not an ECC key"));
    }
    r.u16()?; // nameAlg
    r.u32()?; // attributes
    r.tpm2b()?; // authPolicy
    if r.u16()? != ALG_NULL {
        r.take(4)?;
    }
    if r.u16()? != ALG_NULL {
        r.take(2)?;
    }
    if r.u16()? != ECC_NIST_P256 {
        return Err(tpm_err("not a P-256 key"));
    }
    if r.u16()? != ALG_NULL {
        r.take(2)?;
    }
    let (x, y) = (r.tpm2b()?, r.tpm2b()?);
    if x.len() > 32 || y.len() > 32 {
        return Err(tpm_err("bad ECC point"));
    }
    let mut p = vec![0x04];
    p.extend(std::iter::repeat_n(0, 32 - x.len()));
    p.extend_from_slice(&x);
    p.extend(std::iter::repeat_n(0, 32 - y.len()));
    p.extend_from_slice(&y);
    Ok(p)
}

fn der_integer(v: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = v.iter().copied().skip_while(|b| *b == 0).collect();
    if v.first().is_none_or(|b| b & 0x80 != 0) {
        v.insert(0, 0);
    }
    let mut out = vec![0x02, v.len() as u8];
    out.extend(v);
    out
}

/// ECDSA (r, s) as the DER `Ecdsa-Sig-Value` X.509 and TLS use.
fn ecdsa_der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = der_integer(r);
    body.extend(der_integer(s));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn get_bytes(r: &mut Reader<'_>) -> Result<Vec<u8>> {
    let n = r.u32()? as usize;
    Ok(r.take(n)?.to_vec())
}

/// An ECDSA P-256 key held in a TPM.
pub struct TpmKey {
    device: String,
    private: Vec<u8>,
    public: Vec<u8>,
    point: Vec<u8>,
    /// One handshake at a time talks to the TPM.
    lock: std::sync::Mutex<()>,
}

impl std::fmt::Debug for TpmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TpmKey({})", self.device)
    }
}

impl TpmKey {
    /// Make a new key inside the TPM at `device`.
    pub fn generate(device: &str) -> Result<Self> {
        let mut t = Tpm::open(device)?;
        let (private, public) = t.create(&signing_template(), &[])?;
        drop(t);
        Self::from_parts(device, private, public)
    }

    fn from_parts(device: &str, private: Vec<u8>, public: Vec<u8>) -> Result<Self> {
        let point = ecc_point(&public)?;
        Ok(Self {
            device: device.to_string(),
            private,
            public,
            point,
            lock: std::sync::Mutex::new(()),
        })
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    /// The same key, looked for in another TPM.
    pub fn on_device(mut self, device: &str) -> Self {
        self.device = device.to_string();
        self
    }

    /// The uncompressed public point.
    pub fn public_point(&self) -> &[u8] {
        &self.point
    }

    /// The key file: which TPM, and the key as that TPM wrapped it.
    pub fn to_pem(&self) -> String {
        let mut b = vec![FORMAT_VERSION];
        put_bytes(&mut b, self.device.as_bytes());
        put_bytes(&mut b, &self.private);
        put_bytes(&mut b, &self.public);
        crate::der_to_pem(&b, KEY_PEM_LABEL)
    }

    /// Read a key file. `OUTSY_TPM`, when set, names the TPM instead of the
    /// one recorded (a device path can change between boots).
    pub fn from_pem(pem: &str) -> Result<Self> {
        let der = block(pem, KEY_PEM_LABEL)?.ok_or_else(|| tpm_err("no TPM key block"))?;
        let mut r = Reader::new(&der);
        if r.take(1)?[0] != FORMAT_VERSION {
            return Err(tpm_err("unknown TPM key format"));
        }
        let device = String::from_utf8(get_bytes(&mut r)?).map_err(tpm_err)?;
        let private = get_bytes(&mut r)?;
        let public = get_bytes(&mut r)?;
        let device = std::env::var("OUTSY_TPM").unwrap_or(device);
        Self::from_parts(&device, private, public)
    }

    /// Sign a SHA-256 digest; the signature is DER.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<Vec<u8>> {
        let _one = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut t = Tpm::open(&self.device)?;
        let key = t.load(&self.private, &self.public)?;
        let mut p = tpm2b(digest);
        p.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        p.extend_from_slice(&ALG_SHA256.to_be_bytes());
        p.extend_from_slice(&ST_HASHCHECK.to_be_bytes());
        p.extend_from_slice(&RH_NULL.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        let resp = t.call(CC_SIGN, &[key], &p, true)?;
        let mut rd = Reader::new(&resp);
        rd.u32()?; // parameter size
        if rd.u16()? != ALG_ECDSA {
            return Err(tpm_err("unexpected signature algorithm"));
        }
        rd.u16()?; // hash
        let (r, s) = (rd.tpm2b()?, rd.tpm2b()?);
        Ok(ecdsa_der(&r, &s))
    }

    /// Sign a message with ECDSA P-256 / SHA-256.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.sign_digest(&Sha256::digest(message).into())
    }
}

impl rcgen::PublicKeyData for TpmKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for TpmKey {
    fn sign(&self, msg: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        TpmKey::sign(self, msg).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// The contents of the first PEM block with this label, if there is one.
pub fn block(pem: &str, label: &str) -> Result<Option<Vec<u8>>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let Some(a) = pem.find(&begin) else {
        return Ok(None);
    };
    let b = pem[a..]
        .find(&end)
        .map(|i| a + i + end.len())
        .ok_or_else(|| tpm_err("unterminated PEM block"))?;
    crate::pem_to_der(&pem[a..b]).map(Some)
}

/// Whether a key file holds a TPM key.
pub fn is_tpm_key(pem: &str) -> bool {
    pem.contains(&format!("-----BEGIN {KEY_PEM_LABEL}-----"))
}

/// Whether a file is sealed to a TPM.
pub fn is_sealed(text: &str) -> bool {
    text.contains(&format!("-----BEGIN {SEALED_PEM_LABEL}-----"))
}

/// A secret file as text: unsealed first if it was sealed to a TPM.
pub fn read_secret(path: &std::path::Path) -> Result<String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| TrustError::Encoding(format!("{}: {e}", path.display())))?;
    open_secret(&text).map_err(|e| TrustError::Tpm(format!("{}: {e}", path.display())))
}

/// Text that may be sealed to a TPM, opened.
pub fn open_secret(text: &str) -> Result<String> {
    if !is_sealed(text) {
        return Ok(text.to_string());
    }
    String::from_utf8(unseal(text)?).map_err(|_| tpm_err("sealed text is not UTF-8"))
}

/// Encrypt `data` so only the TPM at `device` can recover it: a fresh AES-256
/// key is sealed to the TPM and encrypts the data with AES-GCM.
pub fn seal(device: &str, data: &[u8]) -> Result<String> {
    use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let mut t = Tpm::open(device)?;
    let mut key = t.random(32)?;
    if key.len() != 32 {
        return Err(tpm_err("short random"));
    }
    // Mixed with the host's own randomness, in case either source is weak.
    for (k, h) in key.iter_mut().zip(crate::random_bytes::<32>()) {
        *k ^= h;
    }
    if key.len() > MAX_SEALED {
        return Err(tpm_err("sealed key too long"));
    }
    let (private, public) = t.create(&sealed_template(), &key)?;
    drop(t);
    let nonce = crate::random_bytes::<12>();
    let aead =
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(|_| tpm_err("aes key"))?);
    let mut sealed = data.to_vec();
    aead.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(SEALED_PEM_LABEL.as_bytes()),
        &mut sealed,
    )
    .map_err(|_| tpm_err("encryption failed"))?;
    let mut b = vec![FORMAT_VERSION];
    put_bytes(&mut b, device.as_bytes());
    put_bytes(&mut b, &private);
    put_bytes(&mut b, &public);
    put_bytes(&mut b, &nonce);
    put_bytes(&mut b, &sealed);
    Ok(crate::der_to_pem(&b, SEALED_PEM_LABEL))
}

/// Recover what `seal` sealed. `OUTSY_TPM` overrides the recorded device.
pub fn unseal(text: &str) -> Result<Vec<u8>> {
    unseal_on(text, std::env::var("OUTSY_TPM").ok().as_deref())
}

/// `unseal`, from the TPM at `device` if one is named.
pub fn unseal_on(text: &str, device: Option<&str>) -> Result<Vec<u8>> {
    use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
    let der = block(text, SEALED_PEM_LABEL)?.ok_or_else(|| tpm_err("not sealed to a TPM"))?;
    let mut r = Reader::new(&der);
    if r.take(1)?[0] != FORMAT_VERSION {
        return Err(tpm_err("unknown sealed format"));
    }
    let recorded = String::from_utf8(get_bytes(&mut r)?).map_err(tpm_err)?;
    let device = device.map_or(recorded, str::to_string);
    let (private, public) = (get_bytes(&mut r)?, get_bytes(&mut r)?);
    let nonce: [u8; 12] = get_bytes(&mut r)?
        .try_into()
        .map_err(|_| tpm_err("bad nonce"))?;
    let mut sealed = get_bytes(&mut r)?;
    let mut t = Tpm::open(&device)?;
    let item = t.load(&private, &public)?;
    let resp = t.call(CC_UNSEAL, &[item], &[], true)?;
    drop(t);
    let mut rd = Reader::new(&resp);
    rd.u32()?;
    let key = rd.tpm2b()?;
    let aead =
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key).map_err(|_| tpm_err("aes key"))?);
    let plain = aead
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(SEALED_PEM_LABEL.as_bytes()),
            &mut sealed,
        )
        .map_err(|_| tpm_err("sealed data was altered"))?;
    Ok(plain.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_are_der_with_minimal_integers() {
        let r = [0u8, 0, 0x7f, 1];
        let s = [0x80u8, 2];
        assert_eq!(
            ecdsa_der(&r, &s),
            vec![0x30, 0x09, 0x02, 0x02, 0x7f, 0x01, 0x02, 0x03, 0x00, 0x80, 0x02]
        );
    }

    #[test]
    fn the_point_is_read_from_the_public_area() {
        let mut t = ALG_ECC.to_be_bytes().to_vec();
        t.extend_from_slice(&ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&0u32.to_be_bytes());
        t.extend_from_slice(&0u16.to_be_bytes());
        t.extend_from_slice(&ALG_NULL.to_be_bytes());
        t.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        t.extend_from_slice(&ALG_SHA256.to_be_bytes());
        t.extend_from_slice(&ECC_NIST_P256.to_be_bytes());
        t.extend_from_slice(&ALG_NULL.to_be_bytes());
        t.extend(tpm2b(&[1; 31]));
        t.extend(tpm2b(&[2; 32]));
        let p = ecc_point(&tpm2b(&t)).unwrap();
        assert_eq!(p.len(), 65);
        assert_eq!((p[0], p[1], p[2], p[33]), (4, 0, 1, 2));
    }

    #[test]
    fn a_key_from_another_tpm_is_named_as_such() {
        assert!(explain(0x19F).contains("another TPM"));
        assert!(explain(0x1C4).starts_with("TPM error 0x1c4"));
    }
}
