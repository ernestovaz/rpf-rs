use anyhow::{Context, Result, bail};
use sha1::{Digest, Sha1};
use std::{fs, path::Path};

/// GTA V cryptographic keys needed for RPF decryption.
pub struct GtaKeys {
    pub aes_key: [u8; 32],
    pub ng_keys: Vec<Vec<u8>>,
    pub ng_decrypt_tables: Box<[[[u32; 256]; 16]; 17]>,
    /// Optional GTA IV AES-256 key (used for RPF2/RPF3 encrypted TOC).
    pub iv_aes_key: Option<[u8; 32]>,
}

impl GtaKeys {
    /// Load pre-extracted keys from a directory.
    /// Expected files: gtav_aes_key.dat, gtav_ng_key.dat, gtav_ng_decrypt_tables.dat
    /// Optional: gtaiv_aes_key.dat (32 bytes, for GTA IV RPF2/RPF3 decryption)
    pub fn load_from_path(path: &Path) -> Result<Self> {
        // Try GTA IV key (standalone is valid — GTA V files are optional if only IV is needed)
        let iv_aes_key = match fs::read(path.join("gtaiv_aes_key.dat")) {
            Ok(bytes) if bytes.len() == 32 => {
                let mut key = [0u8; 32];
                key.copy_from_slice(&bytes);
                Some(key)
            }
            _ => None,
        };

        // Try GTA V keys
        let aes_bytes = fs::read(path.join("gtav_aes_key.dat"));
        let has_gtav = aes_bytes.is_ok();

        if !has_gtav && iv_aes_key.is_none() {
            bail!("No key files found in {} (expected gtav_aes_key.dat or gtaiv_aes_key.dat)", path.display());
        }

        // If no GTA V keys, return IV-only
        if !has_gtav {
            return Ok(Self {
                aes_key: [0u8; 32],
                ng_keys: Vec::new(),
                ng_decrypt_tables: Box::new([[[0u32; 256]; 16]; 17]),
                iv_aes_key,
            });
        }

        let aes_bytes = aes_bytes.unwrap();
        if aes_bytes.len() != 32 {
            bail!("gtav_aes_key.dat has wrong size (expected 32 bytes)");
        }
        let aes_key: [u8; 32] = aes_bytes.try_into().unwrap();

        let ng_key_bytes = fs::read(path.join("gtav_ng_key.dat"))
            .context("Missing gtav_ng_key.dat")?;
        let ng_keys = read_ng_keys(&ng_key_bytes)?;

        let ng_table_bytes = fs::read(path.join("gtav_ng_decrypt_tables.dat"))
            .context("Missing gtav_ng_decrypt_tables.dat")?;
        let ng_decrypt_tables = read_ng_tables(&ng_table_bytes)?;

        Ok(Self { aes_key, ng_keys, ng_decrypt_tables, iv_aes_key })
    }

    /// Extract keys from a game executable. Auto-detects GTA IV vs GTA V by
    /// filename and key search. Saves extracted keys to `save_to` if provided.
    pub fn extract_from_exe(exe_path: &Path, save_to: Option<&Path>) -> Result<Self> {
        let filename = exe_path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_lowercase();

        let exe_data = fs::read(exe_path)
            .with_context(|| format!("Failed to read {}", exe_path.display()))?;
        let exe_mb = exe_data.len() / 1024 / 1024;

        // Try GTA IV first if filename suggests it, otherwise try GTA V
        let is_iv_filename = filename.contains("gtaiv") || filename.contains("gta4") || filename.contains("eflc");

        if is_iv_filename {
            eprintln!("[Keys] Reading GTA IV exe ({} MB)...", exe_mb);
            return Self::extract_iv_from_data(&exe_data, save_to);
        }

        // Default: GTA V extraction
        eprintln!("[Keys] Reading GTA V exe ({} MB)...", exe_mb);
        Self::extract_v_from_data(&exe_data, save_to)
    }

    /// Extract GTA IV AES key from exe data.
    fn extract_iv_from_data(exe_data: &[u8], save_to: Option<&Path>) -> Result<Self> {
        eprintln!("[Keys] Searching for GTA IV AES key...");

        // Try known offsets first (fast path)
        let key = GTAIV_KEY_OFFSETS.iter()
            .find_map(|&offset| {
                if offset + 32 > exe_data.len() { return None; }
                let candidate = &exe_data[offset..offset + 32];
                let mut hasher = Sha1::new();
                hasher.update(candidate);
                let hash: [u8; 20] = hasher.finalize().into();
                if hash == GTAIV_AES_KEY_SHA1 { Some(candidate.to_vec()) } else { None }
            })
            .or_else(|| {
                // Fallback: brute-force search
                eprintln!("[Keys] Known offsets failed, scanning full exe...");
                search_hash(exe_data, &GTAIV_AES_KEY_SHA1, 32)
            })
            .context("GTA IV AES key not found in executable")?;

        let mut iv_key = [0u8; 32];
        iv_key.copy_from_slice(&key);
        eprintln!("[Keys] GTA IV AES key found and verified.");

        let keys = Self {
            aes_key: [0u8; 32],
            ng_keys: Vec::new(),
            ng_decrypt_tables: Box::new([[[0u32; 256]; 16]; 17]),
            iv_aes_key: Some(iv_key),
        };

        if let Some(out_path) = save_to {
            keys.save_to_path(out_path)?;
        }

        Ok(keys)
    }

    /// Extract GTA V keys from exe data.
    fn extract_v_from_data(exe_data: &[u8], save_to: Option<&Path>) -> Result<Self> {
        eprintln!("[Keys] Searching for AES key...");
        let aes_bytes = search_hash(exe_data, &PC_AES_KEY_HASH, 32)
            .context("AES key not found in GTA5.exe")?;
        let aes_key: [u8; 32] = aes_bytes.try_into().unwrap();

        eprintln!("[Keys] Searching for 101 NG keys...");
        let ng_key_bufs = search_hashes(exe_data, &PC_NG_KEY_HASHES, 0x110)?;
        let mut ng_keys_flat = Vec::with_capacity(101 * 272);
        for buf in &ng_key_bufs {
            ng_keys_flat.extend_from_slice(buf);
        }
        let ng_keys = read_ng_keys(&ng_keys_flat)?;

        eprintln!("[Keys] Searching for 272 NG decrypt tables...");
        let table_bufs = search_hashes(exe_data, &PC_NG_DECRYPT_TABLE_HASHES, 0x400)?;
        let mut tables_flat = Vec::with_capacity(272 * 0x400);
        for buf in &table_bufs {
            tables_flat.extend_from_slice(buf);
        }
        let ng_decrypt_tables = read_ng_tables(&tables_flat)?;

        let keys = Self { aes_key, ng_keys, ng_decrypt_tables, iv_aes_key: None };

        if let Some(out_path) = save_to {
            keys.save_to_path(out_path)?;
        }

        Ok(keys)
    }

    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        fs::create_dir_all(path)?;

        // Save GTA IV key if present
        if let Some(iv_key) = &self.iv_aes_key {
            fs::write(path.join("gtaiv_aes_key.dat"), iv_key)?;
            eprintln!("[Keys] Saved GTA IV key to {}", path.display());
        }

        // Save GTA V keys if present (aes_key non-zero)
        if self.aes_key != [0u8; 32] {
            fs::write(path.join("gtav_aes_key.dat"), &self.aes_key)?;
            fs::write(path.join("gtav_ng_key.dat"), write_ng_keys(&self.ng_keys))?;
            fs::write(path.join("gtav_ng_decrypt_tables.dat"), write_ng_tables(&self.ng_decrypt_tables))?;
            eprintln!("[Keys] Saved GTA V keys to {}", path.display());
        }

        Ok(())
    }
}

fn read_ng_keys(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    const KEY_SIZE: usize = 272;
    const KEY_COUNT: usize = 101;
    if data.len() < KEY_SIZE * KEY_COUNT {
        bail!("NG key data too small: {} bytes", data.len());
    }
    Ok((0..KEY_COUNT)
        .map(|i| data[i * KEY_SIZE..(i + 1) * KEY_SIZE].to_vec())
        .collect())
}

fn write_ng_keys(keys: &[Vec<u8>]) -> Vec<u8> {
    keys.iter().flat_map(|k| k.iter().cloned()).collect()
}

fn read_ng_tables(data: &[u8]) -> Result<Box<[[[u32; 256]; 16]; 17]>> {
    const EXPECTED: usize = 17 * 16 * 1024;
    if data.len() < EXPECTED {
        bail!("NG table data too small: {} bytes (expected {})", data.len(), EXPECTED);
    }
    let mut tables = vec![[[0u32; 256]; 16]; 17];
    let mut offset = 0;
    for i in 0..17 {
        for j in 0..16 {
            for k in 0..256 {
                tables[i][j][k] = u32::from_le_bytes([
                    data[offset],
                    data[offset + 1],
                    data[offset + 2],
                    data[offset + 3],
                ]);
                offset += 4;
            }
        }
    }
    let arr: [[[u32; 256]; 16]; 17] = tables
        .try_into()
        .map_err(|_| anyhow::anyhow!("Failed to convert ng tables to fixed array"))?;
    Ok(Box::new(arr))
}

fn write_ng_tables(tables: &[[[u32; 256]; 16]; 17]) -> Vec<u8> {
    let mut out = Vec::with_capacity(17 * 16 * 1024);
    for i in 0..17 {
        for j in 0..16 {
            for k in 0..256 {
                out.extend_from_slice(&tables[i][j][k].to_le_bytes());
            }
        }
    }
    out
}

fn search_hash(data: &[u8], expected_sha1: &[u8; 20], length: usize) -> Option<Vec<u8>> {
    if data.len() < length {
        return None;
    }
    for i in 0..=(data.len() - length) {
        let candidate = &data[i..i + length];
        let mut hasher = Sha1::new();
        hasher.update(candidate);
        let hash: [u8; 20] = hasher.finalize().into();
        if &hash == expected_sha1 {
            return Some(candidate.to_vec());
        }
    }
    None
}

fn search_hashes(data: &[u8], hashes: &[[u8; 20]], length: usize) -> Result<Vec<Vec<u8>>> {
    let mut results: Vec<Option<Vec<u8>>> = vec![None; hashes.len()];
    let mut found = 0usize;

    if data.len() >= length {
        for i in 0..=(data.len() - length) {
            if found == hashes.len() {
                break;
            }
            let candidate = &data[i..i + length];
            let mut hasher = Sha1::new();
            hasher.update(candidate);
            let hash: [u8; 20] = hasher.finalize().into();
            for (j, expected) in hashes.iter().enumerate() {
                if results[j].is_none() && &hash == expected {
                    results[j] = Some(candidate.to_vec());
                    found += 1;
                    break;
                }
            }
        }
    }

    results
        .into_iter()
        .enumerate()
        .map(|(i, r)| r.ok_or_else(|| anyhow::anyhow!("Hash {} not found in GTA5.exe", i)))
        .collect()
}

// ─── GTA IV key constants ─────────────────────────────────────────────────────

/// SHA1 hash of the GTA IV AES-256 key (same across all game versions/platforms).
static GTAIV_AES_KEY_SHA1: [u8; 20] = [
    0xDE, 0xA3, 0x75, 0xEF, 0x1E, 0x6E, 0xF2, 0x22, 0x3A, 0x12,
    0x21, 0xC2, 0xC5, 0x75, 0xC4, 0x7B, 0xF1, 0x7E, 0xFA, 0x5E,
];

/// Known offsets of the AES key in various GTAIV.exe versions.
static GTAIV_KEY_OFFSETS: &[usize] = &[
    0xA94204,  // 1.0 US
    0xB607C4,  // 1.0.1 US
    0xB56BC4,  // 1.0.2 US
    0xB75C9C,  // 1.0.3 US
    0xB7AEF4,  // 1.0.4 US
    0xBE1370,  // 1.0.4r2
    0xBE6540,  // 1.0.6 US
    0xBE7540,  // 1.0.7 US
    0xC95FD8,  // 1.0.8 US
    0xC5B33C,  // 1.2.0.32 / 1.2.0.43
    0xC5B73C,  // 1.2.0.59
];

// ─── GTA V key constants ──────────────────────────────────────────────────────

static PC_AES_KEY_HASH: [u8; 20] = [
    0xA0, 0x79, 0x61, 0x28, 0xA7, 0x75, 0x72, 0x0A, 0xC2, 0x04,
    0xD9, 0x81, 0x9F, 0x68, 0xC1, 0x72, 0xE3, 0x95, 0x2C, 0x6D,
];

static PC_NG_KEY_HASHES: [[u8; 20]; 101] =
    include!("ng_key_hashes.rs");

static PC_NG_DECRYPT_TABLE_HASHES: [[u8; 20]; 272] =
    include!("ng_table_hashes.rs");
