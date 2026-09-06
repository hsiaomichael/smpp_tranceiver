# Test harness spec — SMPP transceiver

## Goal

Give `smpp_tranceiver.py` an automated regression suite that exercises real SMPP
framing over a real TCP socket, with no external SMSC and no network access, so
it can run in CI on every push.

## Approach

An in-process **stub SMSC** (`tests/stub_smsc.py`) listens on an ephemeral
localhost port and speaks enough SMPP v3.4 to drive the client:

- responds to `bind_transceiver`, `submit_sm`, `enquire_link` and `unbind`;
- records every PDU it receives, decoded into fields, for assertions;
- can push arbitrary `deliver_sm` PDUs (DLR, MO, deliberately malformed) at the
  client on demand.

Tests drive the real `SMPPClient` against it: `connect` → `bind_transceiver` →
`read_until_bound` → `serve_forever` on a background thread, exactly as `main()`
does.

## Scope of coverage

| Area | What is asserted |
| --- | --- |
| Bind | `bind_transceiver` body/interface version; `read_until_bound` returns True |
| Segmentation (GSM-7) | 1000 chars → 7 parts of 153/153/…/82; shared SAR ref; part *n* of 7; `esm_class == 0x00`; concatenated payload byte-identical to the input |
| Segmentation (UCS-2) | 300 chars → 5 parts of 67 chars (134 bytes); each part ≤ 254 bytes; reassembly byte-identical |
| Single part | text at/below the single-message limit produces exactly one `submit_sm`, no SAR TLVs |
| `submit_sm` guard | a segment encoding to > 254 bytes raises `ValueError`, not `struct.error` |
| deliver_sm decode | DLR TLVs (`receipted_message_id`, `message_state`), MO text, UCS-2 MO |
| Malformed deliver_sm | truncated body, unterminated mandatory C-string, short TLV header, over-declared TLV length → `GENERIC_NACK` with `ESME_RINVMSGLEN`, session survives |
| Concurrency | keepalive `enquire_link`s interleaved with submits produce no interleaved/corrupted bytes on the wire (stub parses every PDU cleanly) |
| Unbind | `unbind()` while `serve_forever` runs does not race for the socket; `UNBIND_RESP` is handled by the loop |

## Non-goals

- Real GSM 03.38 7-bit packing (the client approximates with ASCII today).
- SMSC-side reassembly or delivery semantics.
- Load/performance testing.

## CI

`.github/workflows/ci.yml` runs the suite on push and pull request against
Python 3.9–3.12. The suite is hermetic (localhost sockets only) and takes a few
seconds; each test uses a short `enquire_interval` and bounded waits so a hung
socket fails fast rather than hanging the job.
