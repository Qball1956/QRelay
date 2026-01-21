use clap::{Parser, Subcommand};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(name="qrelay-packet-builder")]
#[command(about="QRelay Packet Builder (Rust) — STN Booking Desk", long_about=None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Build a PATCH packet that inserts one line at top of a file (deterministic).
    MkpatchInsertTop {
        /// Absolute destination file path to be patched
        #[arg(long)]
        dst: String,
        /// Line to insert at the top (no newline)
        #[arg(long)]
        text: String,
    },
    /// Build a PATCH packet that inserts one line after the first exact-matching line.
    MkpatchInsertAfterLine {
        /// Absolute destination file path to be patched
        #[arg(long)]
        dst: String,
        /// Exact line to match (must match a full line in the file)
        #[arg(long)]
        after: String,
        /// Line to insert immediately after the matched line (no newline)
        #[arg(long)]
        text: String,
    },
    /// Print version
    Version,
}

#[derive(Serialize)]
struct Manifest {
    packet_id: String,
    created_utc: String,
    operations: Vec<Op>,
}

#[derive(Serialize)]
struct Preconditions {
    dst_parent_exists: bool,
    dst_writable: bool,
}

#[derive(Serialize)]
struct Op {
    op_id: String,
    #[serde(rename = "type")]
    op_type: String, // PATCH
    src_rel: String,
    dst_abs: String,
    sha256_src: String,
    sha256_before: String,
    sha256_after: String,
    atomic: bool,
    preconditions: Preconditions,
}

fn utc_stamp() -> String {
    // Prefer macOS date for your ecosystem; fallback to epoch.
    let out = std::process::Command::new("date")
        .arg("-u")
        .arg("+%Y%m%dT%H%M%SZ")
        .output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    format!("EPOCH{}", secs)
}

fn sha256_bytes(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

fn sha256_file(p: &Path) -> io::Result<String> {
    let b = fs::read(p)?;
    Ok(sha256_bytes(&b))
}

fn ensure_abs(p: &str) -> io::Result<PathBuf> {
    let pb = PathBuf::from(p);
    if !pb.is_absolute() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "dst must be absolute"));
    }
    Ok(pb)
}

// Create a unified diff that inserts one line at the top.
// We keep headers filename-only to satisfy qrelay-exec patch constraints.
fn build_insert_top_diff(dst_filename: &str, line: &str) -> String {
    // Minimal context: show first few lines as @@ -1,3 +1,4 @@ style
    // We don’t need exact original lines here because we will compute after_sha by patch preview using system patch on a temp copy.
    // However, patch(1) needs a hunk that matches, so we include the original first line as context later by using diff -u on temp files.
    // For v0 we’ll generate diff via diff -u for correctness.
    // This function kept for future; v0 uses diff -u.
    format!("--- {0}\n+++ {0}\n@@ -1,1 +1,2 @@\n+{1}\n", dst_filename, line)
}

fn run() -> io::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Version => {
            println!("PASS|QRELAY_PACKET_BUILDER|VERSION=0.1.0");
            return Ok(());
        }
        Cmd::MkpatchInsertAfterLine { dst, after, text } => {
            let dst_pb = ensure_abs(&dst)?;
            if !dst_pb.exists() {
                println!("FAIL|QRELAY_PACKET_BUILDER|REASON=DST_MISSING|dst={}", dst_pb.display());
                return Ok(());
            }

            let ts = utc_stamp();
            let packets_root = PathBuf::from("/Users/thomasroush/Q_Local/QVerse/QRelay/Packets");
            let proof_root = PathBuf::from("/Users/thomasroush/Q_Local/QVerse/QRelay/Proof");
            let packet_id = format!("QRELAY_PATCH_{}", ts);
            let pkt_dir = packets_root.join(&packet_id);
            let payload_dir = pkt_dir.join("payload");
            fs::create_dir_all(&payload_dir)?;

            let mut inserted = false;
            let mut out_lines: Vec<String> = Vec::new();
            for l in fs::read_to_string(&dst_pb)?.lines() {
                out_lines.push(l.to_string());
                if !inserted && l == after {
                    out_lines.push(text.clone());
                    inserted = true;
                }
            }
            if !inserted {
                println!("FAIL|QRELAY_PACKET_BUILDER|REASON=AFTER_LINE_NOT_FOUND|after={}", after);
                return Ok(());
            }

            let tmpdir = std::env::temp_dir().join(format!("qrelay_packet_builder_{}", ts));
            let _ = fs::create_dir_all(&tmpdir);
            let orig = tmpdir.join("main.rs.orig");
            let newf = tmpdir.join("main.rs.new");
            fs::copy(&dst_pb, &orig)?;
            fs::write(&newf, out_lines.join("\n") + "\n")?;

            let diff_out = std::process::Command::new("diff")
                .arg("-u")
                .arg(&orig)
                .arg(&newf)
                .output()?;
            let mut diff_txt = String::from_utf8_lossy(&diff_out.stdout).to_string();
            diff_txt = diff_txt
                .lines()
                .enumerate()
                .map(|(i, line)| {
                    if i == 0 && line.starts_with("--- ") { "--- main.rs".to_string() }
                    else if i == 1 && line.starts_with("+++ ") { "+++ main.rs".to_string() }
                    else { line.to_string() }
                })
                .collect::<Vec<_>>()
                .join("\n") + "\n";

            let patch_path = payload_dir.join("patch.diff");
            fs::write(&patch_path, diff_txt.as_bytes())?;

            let before_sha = sha256_file(&dst_pb)?;
            let patch_sha = sha256_file(&patch_path)?;
            let after_sha = sha256_file(&newf)?;

            let man = Manifest {
                packet_id: packet_id.clone(),
                created_utc: ts.clone(),
                operations: vec![Op {
                    op_id: "001".to_string(),
                    op_type: "PATCH".to_string(),
                    src_rel: "payload/patch.diff".to_string(),
                    dst_abs: dst_pb.display().to_string(),
                    sha256_src: patch_sha.clone(),
                    sha256_before: before_sha.clone(),
                    sha256_after: after_sha.clone(),
                    atomic: true,
                    preconditions: Preconditions { dst_parent_exists: true, dst_writable: true },
                }],
            };
            let man_path = pkt_dir.join("manifest.json");
            fs::write(&man_path, serde_json::to_string_pretty(&man).unwrap())?;

            let proof_dir = proof_root.join(format!("QRELAY_PACKET_BUILDER_{}", ts));
            fs::create_dir_all(&proof_dir)?;
            let receipt_path = proof_dir.join("RECEIPT.txt");
            let body = format!(
                "PASS|QRELAY_PACKET_BUILDER_DONE\\nUTC={}\\nPACKET_DIR={}\\nDST={}\\nBEFORE_SHA256={}\\nAFTER_SHA256={}\\nPATCH_SHA256={}\\nMANIFEST={}\\n",
                ts, pkt_dir.display(), dst_pb.display(), before_sha, after_sha, patch_sha, man_path.display()
            );
            fs::write(&receipt_path, body.as_bytes())?;
            let rec_sha = sha256_file(&receipt_path).unwrap_or_else(|_| "NONE".to_string());
            let mut f = fs::OpenOptions::new().append(true).open(&receipt_path)?;
            writeln!(f, "RECEIPT_SHA256={}", rec_sha)?;

            println!(
                "PASS|QRELAY_PACKET_BUILDER_DONE|pkt={}|dst={}|before={}|after={}|patch_sha={}|receipt_sha={}",
                pkt_dir.display(), dst_pb.display(), before_sha, after_sha, patch_sha, rec_sha
            );
            return Ok(());
        }
Cmd::MkpatchInsertTop { dst, text } => {
            let dst_pb = ensure_abs(&dst)?;
            if !dst_pb.exists() {
                println!("FAIL|QRELAY_PACKET_BUILDER|REASON=DST_MISSING|dst={}", dst_pb.display());
                return Ok(());
            }

            let ts = utc_stamp();
            let packets_root = PathBuf::from("/Users/thomasroush/Q_Local/QVerse/QRelay/Packets");
            let proof_root = PathBuf::from("/Users/thomasroush/Q_Local/QVerse/QRelay/Proof");
            let packet_id = format!("QRELAY_PATCH_{}", ts);
            let pkt_dir = packets_root.join(&packet_id);
            let payload_dir = pkt_dir.join("payload");
            fs::create_dir_all(&payload_dir)?;

            // Prepare temp files for diff -u (correct patch with context)
            let tmpdir = std::env::temp_dir().join(format!("qrelay_packet_builder_{}", ts));
            let _ = fs::create_dir_all(&tmpdir);
            let orig = tmpdir.join("main.rs.orig");
            let newf = tmpdir.join("main.rs.new");
            fs::copy(&dst_pb, &orig)?;
            fs::copy(&dst_pb, &newf)?;

            // Insert line at top in newf
            {
                let mut orig_bytes = fs::read(&newf)?;
                let mut out = Vec::new();
                out.extend_from_slice(text.as_bytes());
                out.push(b'\n');
                out.append(&mut orig_bytes);
                fs::write(&newf, out)?;
            }

            // Generate diff -u
            let diff_out = std::process::Command::new("diff")
                .arg("-u")
                .arg(&orig)
                .arg(&newf)
                .output()?;
            let mut diff_txt = String::from_utf8_lossy(&diff_out.stdout).to_string();
            // Normalize headers to filename-only "main.rs"
            // qrelay-exec applies patch to a copied file named by header; we want deterministic basename.
            diff_txt = diff_txt
                .lines()
                .enumerate()
                .map(|(i, line)| {
                    if i == 0 && line.starts_with("--- ") {
                        "--- main.rs".to_string()
                    } else if i == 1 && line.starts_with("+++ ") {
                        "+++ main.rs".to_string()
                    } else {
                        line.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n") + "\n";

            let patch_path = payload_dir.join("patch.diff");
            fs::write(&patch_path, diff_txt.as_bytes())?;

            // Compute hashes
            let before_sha = sha256_file(&dst_pb)?;
            let patch_sha = sha256_file(&patch_path)?;
            let after_sha = sha256_file(&newf)?;

            // Write manifest
            let man = Manifest {
                packet_id: packet_id.clone(),
                created_utc: ts.clone(),
                operations: vec![Op {
                    op_id: "001".to_string(),
                    op_type: "PATCH".to_string(),
                    src_rel: "payload/patch.diff".to_string(),
                    dst_abs: dst_pb.display().to_string(),
                    sha256_src: patch_sha.clone(),
                    sha256_before: before_sha.clone(),
                    sha256_after: after_sha.clone(),
                    atomic: true,
                    preconditions: Preconditions {
                        dst_parent_exists: true,
                        dst_writable: true,
                    },
                }],
            };
            let man_path = pkt_dir.join("manifest.json");
            fs::write(&man_path, serde_json::to_string_pretty(&man).unwrap())?;

            // Proof receipt for builder itself
            let proof_dir = proof_root.join(format!("QRELAY_PACKET_BUILDER_{}", ts));
            fs::create_dir_all(&proof_dir)?;
            let receipt_path = proof_dir.join("RECEIPT.txt");
            let body = format!(
                "PASS|QRELAY_PACKET_BUILDER_DONE\nUTC={}\nPACKET_DIR={}\nDST={}\nBEFORE_SHA256={}\nAFTER_SHA256={}\nPATCH_SHA256={}\nMANIFEST={}\n",
                ts,
                pkt_dir.display(),
                dst_pb.display(),
                before_sha,
                after_sha,
                patch_sha,
                man_path.display(),
            );
            fs::write(&receipt_path, body.as_bytes())?;
            let rec_sha = sha256_file(&receipt_path).unwrap_or_else(|_| "NONE".to_string());
            let mut f = fs::OpenOptions::new().append(true).open(&receipt_path)?;
            writeln!(f, "RECEIPT_SHA256={}", rec_sha)?;

            println!(
                "PASS|QRELAY_PACKET_BUILDER_DONE|pkt={}|dst={}|before={}|after={}|patch_sha={}|receipt_sha={}",
                pkt_dir.display(),
                dst_pb.display(),
                before_sha,
                after_sha,
                patch_sha,
                rec_sha
            );
            return Ok(());
        }
    }
}

fn main() {
    if let Err(e) = run() {
        println!("FAIL|QRELAY_PACKET_BUILDER|REASON=IO_ERROR|err={}", e);
    }
}
