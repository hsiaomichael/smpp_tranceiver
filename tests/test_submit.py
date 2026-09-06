import pytest

import smpp_tranceiver as m
from stub_smsc import reassemble

GSM_LONG = ''.join(chr(65 + (i % 26)) for i in range(1000))
UCS2_LONG = ''.join(chr(0x4E00 + (i % 200)) for i in range(300))


def test_bind_succeeds(stub, client):
    assert stub.wait_for(m.BIND_TRANSCEIVER, 1)
    body = stub.pdus(m.BIND_TRANSCEIVER)[0].body
    assert body.startswith(b'user\x00pass\x00\x00')
    assert body[-4:-3] == b'\x34'  # interface_version 3.4


def test_single_part_has_no_sar_tlvs(stub, client):
    client.submit_text_segmented('12345', '67890', 'short message')
    assert stub.wait_for(m.SUBMIT_SM, 1)
    [submit] = stub.submits()
    assert submit.sar_ref is None
    assert submit.sm_bytes == b'short message'
    assert submit.esm_class == 0x00


def test_long_gsm7_segmentation(stub, client):
    seqs = client.submit_text_segmented('12345', '67890', GSM_LONG, data_coding_val=0)
    assert len(seqs) == 7
    assert stub.wait_for(m.SUBMIT_SM, 7)
    parts = stub.submits()

    assert [p.sm_length for p in parts] == [153] * 6 + [82]
    assert all(p.sm_length <= 254 for p in parts)
    assert len({p.sar_ref for p in parts}) == 1
    assert [p.sar_part for p in parts] == list(range(1, 8))
    assert all(p.sar_total == 7 for p in parts)
    # SAR TLVs are used instead of a UDH, so UDHI must stay clear
    assert all(p.esm_class == 0x00 for p in parts)
    assert reassemble(parts, 0) == GSM_LONG


def test_long_ucs2_segmentation(stub, client):
    seqs = client.submit_text_segmented('12345', '67890', UCS2_LONG, data_coding_val=8)
    assert len(seqs) == 5
    assert stub.wait_for(m.SUBMIT_SM, 5)
    parts = stub.submits()

    assert [p.sm_length for p in parts] == [134] * 4 + [64]  # 67 chars x 2 bytes
    assert all(p.data_coding == 8 for p in parts)
    assert all(p.sar_total == 5 for p in parts)
    assert reassemble(parts, 8) == UCS2_LONG


def test_submit_sm_rejects_oversized_segment(client):
    with pytest.raises(ValueError, match="sm_length"):
        client.submit_sm('12345', '67890', 'B' * 300)


def test_keepalive_does_not_corrupt_concurrent_writes(stub, client):
    """enquire_link from the keepalive thread must not interleave mid-PDU."""
    for _ in range(3):
        client.submit_text_segmented('12345', '67890', GSM_LONG)
    assert stub.wait_for(m.SUBMIT_SM, 21, timeout=15)
    assert stub.wait_for(m.ENQUIRE_LINK, 1, timeout=15)
    assert stub.parse_error is None
    assert all(p.sar_total == 7 for p in stub.submits())
