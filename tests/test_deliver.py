import pytest

import smpp_tranceiver as m
from stub_smsc import build_deliver_sm, pack_pdu

DLR_TEXT = b'id:msgid-2 stat:DELIVRD err:000'
DLR_TLVS = (m._pack_tlv(m.TLV_RECEIPTED_MESSAGE_ID, b'msgid-2\x00') +
            m._pack_tlv(m.TLV_MESSAGE_STATE, b'\x02'))


def decode(pdu: bytes) -> dict:
    return m.SMPPClient.__new__(m.SMPPClient)._decode_deliver_sm(pdu)


def test_decode_dlr_tlvs():
    info = decode(build_deliver_sm(1000, DLR_TEXT, esm_class=0x04, tlvs=DLR_TLVS))
    assert info['esm_class'] & 0x04
    assert info['short_message'] == DLR_TEXT.decode()
    assert info['tlv_receipted_message_id'].startswith('msgid-2')
    assert info['tlv_message_state'] == 2


def test_decode_ucs2_mo():
    text = ''.join(chr(0x4E00 + i) for i in range(60))
    info = decode(build_deliver_sm(1001, text.encode('utf-16-be'), data_coding=8))
    assert info['short_message'] == text
    assert info['data_coding'] == 8


@pytest.mark.parametrize("pdu, match", [
    (pack_pdu(m.DELIVER_SM, 0, 1, b'\x00\x01'), "truncated"),
    (pack_pdu(m.DELIVER_SM, 0, 2, b'\x00\x01\x01' + b'no-terminator'), "unterminated"),
    (build_deliver_sm(3, b'x', tlvs=b'\x00\x1e\x00\x05ab'), "declares 5 bytes"),
    (build_deliver_sm(4, b'x', tlvs=b'\x00\x1e'), "truncated TLV header"),
])
def test_malformed_deliver_sm_raises_value_error(pdu, match):
    with pytest.raises(ValueError, match=match):
        decode(pdu)


def test_sm_length_beyond_body_raises():
    good = build_deliver_sm(5, b'hello')
    with pytest.raises(ValueError, match="exceeds remaining body"):
        decode(good[:-2])


def test_deliver_sm_is_acknowledged(stub, client):
    stub.send_deliver_sm(1000, DLR_TEXT, esm_class=0x04, tlvs=DLR_TLVS)
    stub.send_deliver_sm(1001, b'hello from mobile')
    assert stub.wait_for(m.DELIVER_SM_RESP, 2)
    assert [p.sequence_number for p in stub.pdus(m.DELIVER_SM_RESP)] == [1000, 1001]


def test_malformed_deliver_sm_nacks_and_session_survives(stub, client):
    stub.send_deliver_sm(2000, b'x', tlvs=b'\x00\x1e\x00\x05ab')   # over-declared TLV
    stub.send_raw(pack_pdu(m.DELIVER_SM, 0, 2001, b'\x00\x01'))    # truncated body
    assert stub.wait_for(m.GENERIC_NACK, 2)

    nacks = stub.pdus(m.GENERIC_NACK)
    assert [n.sequence_number for n in nacks] == [2000, 2001]
    assert all(n.command_status == m.ESME_RINVMSGLEN for n in nacks)

    # session still usable afterwards
    stub.send_deliver_sm(2002, b'still alive')
    assert stub.wait_for(m.DELIVER_SM_RESP, 1)


def test_enquire_link_from_smsc_is_answered(stub, client):
    stub.send_enquire_link(4242)
    assert stub.wait_for(m.ENQUIRE_LINK_RESP, 1)
    assert stub.pdus(m.ENQUIRE_LINK_RESP)[0].sequence_number == 4242


def test_unbind_does_not_race_with_receive_loop(stub, client):
    client.stop_keepalive()
    client.unbind()
    assert stub.wait_for(m.UNBIND, 1)
    # unbind() must not consume the response itself while serve_forever owns the socket
    assert client.serving.is_set()
    assert stub.pdus(m.UNBIND)[0].body == b''
