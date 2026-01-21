use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn fail(code: &str, detail: &str) -> ! {
    println!("FAIL|QRELAY_MKREPLACE|REASON={}|DETAIL={}", code, detail);
    std::process::exit(0);
}

fn utc_stamp() -> String {
    // UTC like 20260121T151702Z
    if let Ok(out) = Command::new("date").arg("-u").arg("+%Y%m%dT%H%M%SZ").output() {
        let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !s.is_empty() { return s; }
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    format!("EPOCH{}", secs)
}

fn sha256_hex_file(p: &Path) -> String {
    use sha2::{Digest, Sha256};
    let bytes = fs::read(p).unwrap_or_else(|e| fail("SRC_READ_FAIL", &format!("{e}")));
    let mut h = Sha256::new();
    h.update(&bytes);
    hex::encode(h.finalize())
}

fn main() {
    // Args:
    //   --src-file <path> --dst-abs <abs> [--packet-id <id>]
    let mut src_file: Option<String> = None;
    let mut dst_abs: Option<String> = None;
    let mut packet_id: Option<String> = None;

    let mut it = env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--src-file" => src_file = it.next(),
            "--dst-abs" => dst_abs = it.next(),
            "--packet-id" => packet_id = it.next(),
            _ => {}
        }
    }

    let src_file = src_file.unwrap_or_else(|| fail("ARG_MISSING", "need --src-file <path>"));
    let dst_abs = dst_abs.unwrap_or_else(|| fail("ARG_MISSING", "need --dst-abs <absolute path>"));

    let dst_pb = PathBuf::from(&dst_abs);
    if !dst_pb.is_absolute() {
        fail("DST_NOT_ABSOLUTE", &dst_abs);
    }

    let src_pb = PathBuf::from(&src_file);
    if !src_pb.exists() {
        fail("SRC_MISSING", &src_file);
    }

    let ts = utc_stamp();
    let packet_id = packet_id.unwrap_or_else(|| atomic_packet_id(&ts));

    let home = env::var("HOME").unwrap_or_else(|_| "/Users/thomasroush".to_string());
    let packets_root = PathBuf::from(home.clone()).join("Q_Local/QVerse/QRelay/Packets");
    let pkt_dir = packets_root.join(&packet_id);
    let payload_dir = pkt_dir.join("payload");
    fs::create_dir_all(&payload_dir).unwrap_or_else(|e| fail("PKT_DIR_CREATE_FAIL", &format!("{e}")));

    // payload filename derived from dst filename (stable)
    let dst_name = dst_pb.file_name().and_then(|s| s.to_str()).unwrap_or("body.txt");
    let payload_name = format!("{}.payload", dst_name);
    let payload_path = payload_dir.join(&payload_name);

    fs::copy(&src_pb, &payload_path).unwrap_or_else(|e| fail("PAYLOAD_COPY_FAIL", &format!("{e}")));

    let sha_src = sha256_hex_file(&payload_path);
    let src_rel = format!("payload/{}", payload_name);

    // Write manifest.json (exact schema expected by qrelay-exec)
    let manifest_path = pkt_dir.join("manifest.json");
    let manifest = serde_json::json!({
        "packet_id": packet_id,
        "created_utc": ts,
        "operations": [{
            "op_id": "OP1",
            "type": "REPLACE",
            "src_rel": src_rel,
            "dst_abs": dst_abs,
            "sha256_src": sha_src,
            "atomic": true,
            "preconditions": { "dst_parent_exists": true, "dst_writable": true }
        }]
    });

    fs::write(&manifest_path, serde_json::to_string_pretty(&manifest).unwrap() + "\n")
        .unwrap_or_else(|e| fail("MANIFEST_WRITE_FAIL", &format!("{e}")));

    // Invoke qrelay-exec verify/run
    let qrelay_exec = PathBuf::from(home).join("Q_Rust_Belt/target/debug/qrelay-exec");
    if !qrelay_exec.exists() {
        fail("QRELAY_EXEC_MISSING", &format!("{}", qrelay_exec.display()));
    }

    let v = Command::new(&qrelay_exec).arg("verify").arg(&pkt_dir).output();
    match v {
        Ok(o) if o.status.success() => {}
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout);
            let e = String::from_utf8_lossy(&o.stderr);
            fail("VERIFY_FAIL", &format!("stdout={}|stderr={}", s.trim(), e.trim()));
        }
        Err(e) => fail("VERIFY_EXEC_FAIL", &format!("{e}")),
    }

    let r = Command::new(&qrelay_exec).arg("run").arg(&pkt_dir).output();
    match r {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            println!("PASS|QRELAY_MKREPLACE|PACKET_DIR={}|DST={}|QRELAY_OUT={}", pkt_dir.display(), dst_pb.display(), s);
        }
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout);
            let e = String::from_utf8_lossy(&o.stderr);
            fail("RUN_FAIL", &format!("stdout={}|stderr={}", s.trim(), e.trim()));
        }
        Err(e) => fail("RUN_EXEC_FAIL", &format!("{e}")),
    }
}

// --- QRELAY ATOMIC PACKET ID (v0) ---
fn rand_hex_12() -> String {
    let out = Command::new("bash")
        .arg("-lc")
        .arg("LC_ALL=C tr -dc a-f0-9 < /dev/urandom | head -c 12")
        .output();
    if let Ok(o) = out {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if s.len() == 12 {
            return s;
        }
    }
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format!("{:012x}", secs)
}

fn atomic_packet_id(utc: &str) -> String {
    format!("AP_{}_{}", utc, rand_hex_12())
}
// --- end atomic packet id ---
