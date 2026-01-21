// PROVE_DONE_RUST_PATCH_UTC=20260120T160023Z
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Deserialize)]
struct Manifest {
    packet_id: String,
    created_utc: String,
    operations: Vec<Operation>,
}

#[derive(Deserialize)]
struct Preconditions {
    dst_parent_exists: Option<bool>,
    dst_writable: Option<bool>,
}

#[derive(Deserialize)]
struct Operation {
    op_id: String,
    #[serde(rename = "type")]
    op_type: String, // WRITE|REPLACE|PATCH
    src_rel: Option<String>,
    dst_abs: String,
    sha256_src: Option<String>,
    atomic: bool,
    preconditions: Option<Preconditions>,

    // PATCH-only (required for PATCH)
    sha256_before: Option<String>,
    sha256_after: Option<String>,
}

fn utc_compact() -> String {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    format!("EPOCH{}", now)
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn sha256_hex_file(p: &Path) -> io::Result<String> {
    let bytes = fs::read(p)?;
    Ok(sha256_hex_bytes(&bytes))
}

fn ensure_parent_exists(dst: &Path, required: bool) -> io::Result<()> {
    if required {
        if let Some(parent) = dst.parent() {
            if !parent.exists() {
                return Err(io::Error::new(io::ErrorKind::NotFound, format!("dst parent missing: {}", parent.display())));
            }
        }
    }
    Ok(())
}

fn ensure_writable(dst: &Path, required: bool) -> io::Result<()> {
    if required {
        let parent = dst.parent().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "dst has no parent"))?;
        let test = parent.join(format!(".qrelay_write_test_{}", utc_compact()));
        fs::write(&test, b"test")?;
        fs::remove_file(&test)?;
    }
    Ok(())
}

fn atomic_write(dst: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = dst.parent().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "dst has no parent"))?;
    let tmp = parent.join(format!(".qrelay_tmp_{}_{}", dst.file_name().unwrap().to_string_lossy(), utc_compact()));
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dst)?;
    Ok(())
}

/// Apply a unified diff patch to a temp copy using the system `patch` tool, then validate hashes.
/// This keeps v1 simple and boring; later versions can replace patch(1) with pure Rust if desired.
fn apply_patch_atomic(dst: &Path, patch_bytes: &[u8], sha_before: &str, sha_after: &str) -> io::Result<()> {
    // verify current dst hash
    let current = sha256_hex_file(dst)?;
    if current.to_lowercase() != sha_before.to_lowercase() {
        return Err(io::Error::new(io::ErrorKind::Other, format!("dst sha mismatch: current={} expected={}", current, sha_before)));
    }

    let parent = dst.parent().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "dst has no parent"))?;
    let workdir = parent.join(format!(".qrelay_patch_work_{}", utc_compact()));
    fs::create_dir_all(&workdir)?;

    // Copy dst into workdir as a stable filename
    let fname = dst.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "dst has no filename"))?;
    let workfile = workdir.join(fname);
    fs::copy(dst, &workfile)?;

    // Write patch into workdir
    let patch_path = workdir.join("patch.diff");
    fs::write(&patch_path, patch_bytes)?;

    // Run patch in workdir
    // We require the diff to be for the file name only (no paths). This keeps it deterministic.
    let status = Command::new("patch")
        .env("TMPDIR", &workdir)
        .current_dir(&workdir)
        .arg("--posix")
        .arg("-u")
        .arg(fname.to_string_lossy().to_string())
        .arg("-i")
        .arg("patch.diff")
        .status();

    match status {
        Ok(s) if s.success() => {}
        Ok(s) => {
            let _ = fs::remove_dir_all(&workdir);
            return Err(io::Error::new(io::ErrorKind::Other, format!("patch failed: status={}", s)));
        }
        Err(e) => {
            let _ = fs::remove_dir_all(&workdir);
            return Err(io::Error::new(io::ErrorKind::Other, format!("patch exec error: {}", e)));
        }
    }

    // Verify post hash
    let post = sha256_hex_file(&workfile)?;
    if post.to_lowercase() != sha_after.to_lowercase() {
        let _ = fs::remove_dir_all(&workdir);
        return Err(io::Error::new(io::ErrorKind::Other, format!("post sha mismatch: got={} expected={}", post, sha_after)));
    }

    // Atomic replace: write workfile bytes atomically to dst
    let bytes = fs::read(&workfile)?;
    atomic_write(dst, &bytes)?;

    let _ = fs::remove_dir_all(&workdir);
    Ok(())
}

fn usage() -> String {
    "Usage: qrelay-exec <version|verify|run> <packet_dir?>".to_string()
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("{}", usage());
        std::process::exit(2);
    }

    let cmd = args[1].as_str();
    if cmd == "version" {
        println!("PASS|QRELAY_EXEC|VERSION=0.2.0-PATCHV1");
        return;
    }

    if args.len() != 3 {
        eprintln!("{}", usage());
        std::process::exit(2);
    }

    let packet_dir = PathBuf::from(&args[2]);
    let manifest_path = packet_dir.join("manifest.json");

    if !manifest_path.exists() {
        println!("FAIL|QRELAY_EXEC|REASON=MANIFEST_MISSING|path={}", manifest_path.display());
        std::process::exit(10);
    }

    let manifest_bytes = match fs::read(&manifest_path) {
        Ok(b) => b,
        Err(e) => {
            println!("FAIL|QRELAY_EXEC|REASON=MANIFEST_READ_FAIL|err={}", e);
            std::process::exit(11);
        }
    };

    let manifest_sha = sha256_hex_bytes(&manifest_bytes);
    let manifest: Manifest = match serde_json::from_slice(&manifest_bytes) {
        Ok(m) => m,
        Err(e) => {
            println!("FAIL|QRELAY_EXEC|REASON=MANIFEST_PARSE_FAIL|err={}", e);
            std::process::exit(12);
        }
    };

    let utc = utc_compact();
    let proof_dir = PathBuf::from(env::var("HOME").unwrap())
        .join("Q_Local/QVerse/QRelay/Proof")
        .join(format!("QRELAY_EXEC_{}_{}", manifest.packet_id, utc));
    let _ = fs::create_dir_all(&proof_dir);

    let mut receipt = String::new();
    receipt.push_str("PASS|QRELAY_EXEC\n");
    receipt.push_str(&format!("UTC={}\n", utc));
    receipt.push_str(&format!("PACKET_DIR={}\n", packet_dir.display()));
    receipt.push_str(&format!("PACKET_ID={}\n", manifest.packet_id));
    receipt.push_str(&format!("MANIFEST_SHA256={}\n", manifest_sha));
    receipt.push_str(&format!("OP_COUNT={}\n", manifest.operations.len()));
    receipt.push_str(&format!("PROOF_DIR={}\n", proof_dir.display()));

    // v1 still single-op for run (boring)
    if cmd == "run" && manifest.operations.len() != 1 {
        println!("FAIL|QRELAY_EXEC|REASON=MULTIOP_UNSUPPORTED_V1|op_count={}", manifest.operations.len());
        receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=MULTIOP_UNSUPPORTED_V1\n");
        let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
        std::process::exit(30);
    }

    let op_iter: Box<dyn Iterator<Item=&Operation>> = if cmd == "verify" {
        Box::new(manifest.operations.iter())
    } else {
        Box::new(manifest.operations.iter().take(1))
    };

    for op in op_iter {
        if !op.atomic {
            println!("FAIL|QRELAY_EXEC|REASON=NON_ATOMIC_FORBIDDEN|op_id={}", op.op_id);
            receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=NON_ATOMIC_FORBIDDEN\n");
            let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
            std::process::exit(20);
        }

        let dst = PathBuf::from(&op.dst_abs);
        let pre = op.preconditions.as_ref();
        let parent_req = pre.and_then(|p| p.dst_parent_exists).unwrap_or(true);
        let writable_req = pre.and_then(|p| p.dst_writable).unwrap_or(true);

        if let Err(e) = ensure_parent_exists(&dst, parent_req) {
            println!("FAIL|QRELAY_EXEC|REASON=PRECONDITION_PARENT_MISSING|op_id={}|err={}", op.op_id, e);
            receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=PRECONDITION_PARENT_MISSING\n");
            let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
            std::process::exit(22);
        }
        if let Err(e) = ensure_writable(&dst, writable_req) {
            println!("FAIL|QRELAY_EXEC|REASON=PRECONDITION_NOT_WRITABLE|op_id={}|err={}", op.op_id, e);
            receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=PRECONDITION_NOT_WRITABLE\n");
            let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
            std::process::exit(23);
        }

        let src_rel = op.src_rel.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::Other, "src_rel missing")).unwrap();
        let src = packet_dir.join(src_rel);
        if !src.exists() {
            println!("FAIL|QRELAY_EXEC|REASON=SRC_MISSING|op_id={}|src={}", op.op_id, src.display());
            receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=SRC_MISSING\n");
            let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
            std::process::exit(24);
        }

        let src_bytes = fs::read(&src).unwrap();

        if let Some(expect) = &op.sha256_src {
            let h = sha256_hex_bytes(&src_bytes);
            if h.to_lowercase() != expect.to_lowercase() {
                println!("FAIL|QRELAY_EXEC|REASON=SRC_SHA_MISMATCH|op_id={}|src_sha={}|expect={}", op.op_id, h, expect);
                receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=SRC_SHA_MISMATCH\n");
                let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
                std::process::exit(25);
            }
        }

        if cmd == "verify" {
            if op.op_type == "PATCH" {
                if op.sha256_before.is_none() || op.sha256_after.is_none() {
                    println!("FAIL|QRELAY_EXEC|REASON=PATCH_MISSING_SHA_BEFORE_AFTER|op_id={}", op.op_id);
                    receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=PATCH_MISSING_SHA_BEFORE_AFTER\n");
                    let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
                    std::process::exit(27);
                }
            }
            continue;
        }

        // RUN
        match op.op_type.as_str() {
            "WRITE" | "REPLACE" => {
                atomic_write(&dst, &src_bytes).unwrap();
                let out_sha = sha256_hex_file(&dst).unwrap_or_else(|_| "NONE".to_string());
                receipt.push_str("RESULT=PASS\n");
                receipt.push_str(&format!("OUTPUTS_SHA256={}\n", out_sha));
                let r_path = proof_dir.join("RECEIPT.txt");
                let _ = fs::write(&r_path, &receipt);
                let r_sha = sha256_hex_file(&r_path).unwrap_or_else(|_| "NONE".to_string());
                println!("PASS|QRELAY_EXEC|RESULT=PASS|OUTPUTS_SHA256={}|RECEIPT_SHA256={}|PROOF_DIR={}", out_sha, r_sha, proof_dir.display());
                return;
            }
            "PATCH" => {
                let sha_before = op.sha256_before.as_ref().expect("sha256_before missing");
                let sha_after = op.sha256_after.as_ref().expect("sha256_after missing");
                if let Err(e) = apply_patch_atomic(&dst, &src_bytes, sha_before, sha_after) {
                    println!("FAIL|QRELAY_EXEC|REASON=PATCH_APPLY_FAIL|op_id={}|err={}", op.op_id, e);
                    receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=PATCH_APPLY_FAIL\n");
                    let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
                    std::process::exit(40);
                }
                let out_sha = sha256_hex_file(&dst).unwrap_or_else(|_| "NONE".to_string());
                receipt.push_str("RESULT=PASS\n");
                receipt.push_str(&format!("OUTPUTS_SHA256={}\n", out_sha));
                let r_path = proof_dir.join("RECEIPT.txt");
                let _ = fs::write(&r_path, &receipt);
                let r_sha = sha256_hex_file(&r_path).unwrap_or_else(|_| "NONE".to_string());
                println!("PASS|QRELAY_EXEC|RESULT=PASS|OUTPUTS_SHA256={}|RECEIPT_SHA256={}|PROOF_DIR={}", out_sha, r_sha, proof_dir.display());
                return;
            }
            other => {
                println!("FAIL|QRELAY_EXEC|REASON=OP_UNSUPPORTED|op_type={}", other);
                receipt.push_str("RESULT=FAIL\nFAIL_REASON_CODE=OP_UNSUPPORTED\n");
                let _ = fs::write(proof_dir.join("RECEIPT.txt"), &receipt);
                std::process::exit(32);
            }
        }
    }

    if cmd == "verify" {
        receipt.push_str("RESULT=PASS\n");
        let r_path = proof_dir.join("RECEIPT.txt");
        let _ = fs::write(&r_path, &receipt);
        let r_sha = sha256_hex_file(&r_path).unwrap_or_else(|_| "NONE".to_string());
        println!("PASS|QRELAY_EXEC|RESULT=PASS|RECEIPT_SHA256={}|PROOF_DIR={}", r_sha, proof_dir.display());
        return;
    }
    println!("FAIL|QRELAY_EXEC|REASON=NO_OPS");
    std::process::exit(2);
}

