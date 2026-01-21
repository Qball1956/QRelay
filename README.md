# QRELAY

QRELAY is a custody substrate for digital artifacts.

It provides a single, deterministic ingress rail that:
- assigns atomic identity
- executes writes atomically
- emits proof receipts
- fails closed

QRELAY does not define products, workflows, or UI.
It defines custody.

## What QRELAY Is
- An execution rail for artifact ingress
- A protocol + executor + proof format
- A substrate that outlives applications

## What QRELAY Is Not
- Not an application
- Not a document system
- Not a policy engine
- Not an AI model

## Core Invariant
All artifacts enter custody through QRELAY. There are no side doors.

## Atomic Identity
Every ingress creates an immutable AtomicPacketId:
AP_<UTC>_<12hex>

Identity is machine-produced, never human-typed.

## Proof
Every successful execution emits:
- a proof directory
- a receipt
- receipt SHA256

If proof cannot be emitted, execution fails.

## Fail-Closed
If prerequisites are not met, QRELAY fails closed.
No partial custody. No pretending.

## Embedding
QRELAY is designed to be embedded into other systems.
Applications may depend on QRELAY.
QRELAY never depends on applications.

## Longevity
QRELAY is designed to be snapshot-able and auditable decades later.
Formats are intentionally boring and stable.
