# SMPP transceiver — design document

Scope: the ESME client in `smpp_tranceiver.py`. Companion documents: `docs/test-harness-spec.md`
(test strategy), and the pull request descriptions (change rationale).

## 1. Goals and non-goals

Goals

- Maintain a single SMPP v3.4 transceiver session against one SMSC: bind, keepalive, submit, receive, unbind.
- Never corrupt the byte stream, regardless of which thread writes.
- Never let a peer-supplied PDU tear down the session.
- Submit long text as concatenated segments that map 1:1 to on-air SMS messages.

Non-goals

- True GSM 03.38 7-bit packing (ASCII is used as an approximation for DCS 0).
- UDH-based concatenation (`esm_class` UDHI bit); concatenation is signalled with SAR TLVs.
- Multiple simultaneous sessions, reconnect/rebind, persistence, or windowing/throttling.
- Response correlation: `submit_sm_resp` is logged, not matched back to a request future.

## 2. Component model

```
                       ┌───────────────────────────────┐
   caller thread ─────►│ submit_text_segmented         │
                       │   └─ submit_sm ──┐            │
                       └──────────────────┼────────────┘
   keepalive thread ──► send_enquire_link ┤
                                          ▼
                                   send_pdu ── send_lock ──► socket.sendall
                                          ▲
   receive loop ──► read_one_pdu ──► _handle_pdu ─┘ (responses)
```

- `SeqGen` — thread-safe monotonic sequence numbers, wrapping at `0x7fffffff`.
- `read_exact` / `read_one_pdu` — TCP framing: 16-byte header, then `command_length - 16` body bytes.
  Short reads are looped; `command_length < 16` is rejected.
- `send_pdu` — the only writer; builds the header and writes header+body as one locked `sendall`.
- `_handle_pdu` — dispatch on `command_id`.
- `_decode_deliver_sm` — mandatory-field + TLV parser for inbound messages.

## 3. Concurrency model

Two threads touch the socket:

| Thread | Reads | Writes |
| --- | --- | --- |
| Main / caller (`submit_*`, `unbind`) | only before `serve_forever` starts | yes |
| Keepalive (`_keepalive_loop`) | no | yes |
| Receive loop (`serve_forever`) | yes | yes (responses) |

Invariants:

1. **One writer at a time.** `send_lock` wraps the whole `sendall(header + body)`. Without it a
   keepalive `enquire_link` can be emitted between a submit's header and body, and every subsequent
   PDU on the connection is misframed. This is the highest-severity issue the design addresses.
2. **One reader at a time.** `serve_forever` sets `self.serving` for its lifetime. `unbind()`
   sends `UNBIND` and then returns without reading when `serving` is set; the receive loop owns the
   response and logs it via the `UNBIND_RESP` branch. Only when nothing is serving (e.g. unbind
   after the loop exits) does `unbind()` do its own best-effort read.
3. `SeqGen.next()` is lock-protected, so the two writer threads never share a sequence number.

## 4. Message submission and segmentation

`submit_sm` encodes per DCS: `8` → UTF-16-BE, `3` → Latin-1, otherwise ASCII. `sm_length` is a
single byte, so encoded content above 254 bytes raises a descriptive `ValueError` before
`struct.pack` would fail with an opaque `struct.error`.

`submit_text_segmented` chooses character budgets:

| DCS | single part | per concatenated part |
| --- | --- | --- |
| 8 (UCS-2) | 70 | 67 |
| other | 160 | 153 |

Concatenated parts use the UDH-reduced limits even though the client sends no UDH: the on-air SMS
is still capped at 140 octets, and the SMSC prepends a 6-byte UDH when it fans the SAR-flagged
parts out to the handset. Submitting 160-char parts would force the SMSC to re-split (or reject
them), breaking the 1:1 part→SMS mapping. UCS-2 at 67 chars is 134 bytes, comfortably inside the
254-byte guard.

Each part carries `sar_msg_ref_num` (one random 16-bit ref shared by the message),
`sar_total_segments` and `sar_segment_seqnum`, with `esm_class = 0x00`.

## 5. Inbound handling and failure policy

`_decode_deliver_sm` validates before every positional read: length checks before each TON/NPI and
flag block, `decode_cstring_strict` for every mandatory C-Octet field (a missing terminator is an
error, not an empty string that silently reinterprets later fields), `sm_length` checked against the
remaining body, and a TLV loop that requires a complete 4-byte header plus the declared value bytes.
All failures are `ValueError`.

Policy in `_handle_pdu`:

| Condition | Response | Session |
| --- | --- | --- |
| Valid `deliver_sm` | `deliver_sm_resp` (`ESME_ROK`) | continues |
| Malformed `deliver_sm` | `generic_nack` with `ESME_RINVMSGLEN`, logged as `deliver_sm_decode_error` | continues |
| `enquire_link` | `enquire_link_resp` | continues |
| Peer `unbind` | `unbind_resp`, then close | ends |
| Unknown command id | logged as `unknown_pdu` | continues |

Transport-level errors (closed socket, `command_length < 16`) are deliberately *not* swallowed:
they propagate out of `serve_forever` because the stream can no longer be framed.

All observable behaviour is emitted through `log_line(event, **fields)` as a single-line key=value
record with newlines stripped, so logs stay greppable and machine-parsable.

## 6. Requirements traceability

| # | Requirement | Implementation | Test |
| --- | --- | --- | --- |
| R1 | Concurrent writes never interleave mid-PDU | `send_lock` in `send_pdu` | `test_keepalive_does_not_corrupt_concurrent_writes` |
| R2 | Oversized encoded segment fails clearly | 254-byte guard in `submit_sm` | `test_submit_sm_rejects_oversized_segment` |
| R3 | Truncated `deliver_sm` never raises `IndexError` | length guards in `_decode_deliver_sm` | `test_malformed_deliver_sm_raises_value_error`, `test_sm_length_beyond_body_raises` |
| R4 | Malformed delivery is nacked, session survives | try/except in the `DELIVER_SM` branch | `test_malformed_deliver_sm_nacks_and_session_survives` |
| R5 | Concatenated parts map 1:1 to on-air SMS | 153/67 budgets + SAR TLVs | `test_long_gsm7_segmentation`, `test_long_ucs2_segmentation` |
| R6 | Short messages carry no SAR TLVs | single-part path | `test_single_part_has_no_sar_tlvs` |
| R7 | Unmanaged C-Octet fields cannot be reinterpreted | `decode_cstring_strict` | `test_malformed_deliver_sm_raises_value_error` |
| R8 | `unbind` does not steal reads from the receive loop | `serving` event + `UNBIND_RESP` branch | `test_unbind_does_not_race_with_receive_loop` |
| R9 | Inbound DLR/MO decoded and acknowledged | `_decode_deliver_sm`, `deliver_sm_resp` | `test_decode_dlr_tlvs`, `test_decode_ucs2_mo`, `test_deliver_sm_is_acknowledged` |
| R10 | Keepalive answers/issues `enquire_link` | `_keepalive_loop`, `_handle_enquire_link` | `test_enquire_link_from_smsc_is_answered` |

## 7. Known gaps / future work

- GSM 03.38 packing: DCS 0 currently ASCII-encodes, so `€`, `^`, `{`, `}` and other extension-table
  characters are replaced rather than escaped, and the 160-char budget is not septet-accurate.
- UDH concatenation as an alternative to SAR, for SMSCs that ignore SAR TLVs.
- Reconnect/rebind with backoff, and a bounded submit window with `submit_sm_resp` correlation.
- `time.sleep(0.5)` between segments is a fixed pacing hack; a rate limiter would be better.
