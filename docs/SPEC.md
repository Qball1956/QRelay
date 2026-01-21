# QRELAY SPEC v0

## Terminology
- Artifact: Any digital content outside custody.
- Ingress: The act of entering custody.
- AtomicPacketId (APID): Immutable machine identity assigned at ingress.
- Proof Bundle: Directory containing execution receipts.

## Ingress
Ingress occurs only via QRELAY execution.

Inputs:
- src-file (trusted file path)
- dst-abs (absolute destination path)

Outputs:
- AtomicPacketId
- Custodied artifact
- Proof bundle

## AtomicPacketId
Format:
AP_<UTC>_<12hex>

Properties:
- Globally unique
- Immutable
- Non-semantic
- Machine-generated

## Packet Directory
Created per ingress:
<PACKETS_ROOT>/<APID>/

Contains:
- manifest.json
- atomic_packet_header.json
- payload/

## manifest.json (v0)
Fields:
- packet_id
- created_utc
- operations[]

Operation (REPLACE):
- op_id
- type = "REPLACE"
- src_rel
- dst_abs
- sha256_src
- atomic = true
- preconditions

## atomic_packet_header.json (v0)
Fields:
- schema = "AtomicPacketHeader"
- schema_version = "v0"
- atomic_packet_id
- created_utc
- token_level (1|2|3|4)
- intent_code
- packet_family
- payload_sha256
- dst_abs
- rails = ["QRELAY","QTIG"]
- authority = "HUMAN_ONLY"

## Execution
QRELAY MUST:
1. Verify preconditions
2. Verify source hash
3. Write atomically
4. Emit proof bundle

## Proof Bundle
Location:
<QRELAY_ROOT>/Proof/<EXEC_ID>/

Contains:
- RECEIPT.txt
- RECEIPT.txt.sha256

Receipt includes:
- UTC
- PACKET_DIR
- RESULT
- OUTPUTS_SHA256
- RECEIPT_SHA256

## Fail-Closed Rules
- Any missing prerequisite => FAIL
- No partial writes
- No custody without proof

## Ingress Modes
- Real-time intent (tokens 1/2/3/4)
- Legacy ingest (metadata marks LEGACY)

All modes share the same rail.

## Stability
v0 formats are frozen once declared and locked.
