use ironrdp_core::{decode, encode_vec};
use ironrdp_pdu::rdp::conctrl::{ConctrlCapabilities, ConctrlPdu, pdu_type};

// oracle: FreeRDP's conctrl client (u16 pduType, u16 reserved; "CAPS", u32 id 1, u32 length 16,
// u16 level, u16 flags), the level 0x2A the Windows client advertises
const CAPS_ADVERTISE: [u8; 20] = [
    0x01, 0x00, 0x00, 0x00, // Caps Advertise, reserved
    b'C', b'A', b'P', b'S', // magic
    0x01, 0x00, 0x00, 0x00, // id
    0x10, 0x00, 0x00, 0x00, // length
    0x2A, 0x00, // level
    0x00, 0x00, // flags
];

#[test]
fn caps_advertise_of_the_windows_client() {
    let pdu = decode::<ConctrlPdu<'_>>(&CAPS_ADVERTISE).unwrap();
    assert_eq!(
        pdu,
        ConctrlPdu::CapsAdvertise(ConctrlCapabilities { level: 0x2A, flags: 0 })
    );
    assert_eq!(encode_vec(&pdu).unwrap(), CAPS_ADVERTISE);
}

// oracle: FreeRDP's conctrl client (Caps Confirm 0x02, the same CAPS item)
#[test]
fn caps_confirm() {
    let mut bytes = CAPS_ADVERTISE;
    bytes[0] = 0x02;
    bytes[16] = 0x18;
    assert_eq!(
        decode::<ConctrlPdu<'_>>(&bytes).unwrap(),
        ConctrlPdu::CapsConfirm(ConctrlCapabilities { level: 0x18, flags: 0 })
    );
}

// oracle: FreeRDP's conctrl client (it refuses a CAPS item of another id or length)
#[test]
fn a_caps_item_of_another_id_or_length_is_refused() {
    let mut other_id = CAPS_ADVERTISE;
    other_id[8] = 2;
    assert!(decode::<ConctrlPdu<'_>>(&other_id).is_err());
    let mut other_length = CAPS_ADVERTISE;
    other_length[12] = 0x14;
    assert!(decode::<ConctrlPdu<'_>>(&other_length).is_err());
}

// oracle: FreeRDP's conctrl client (Heartbeat 0x06 of an AVD host: the MS-RDPBCGR 2.2.16.1 fields)
#[test]
fn other_pdus_are_kept_as_they_are() {
    let heartbeat = [0x06, 0x00, 0x00, 0x00, 0x00, 0x05, 0x01, 0x02];
    let pdu = decode::<ConctrlPdu<'_>>(&heartbeat).unwrap();
    assert_eq!(
        pdu,
        ConctrlPdu::Other {
            pdu_type: pdu_type::HEARTBEAT,
            payload: &heartbeat[4..]
        }
    );
    assert_eq!(encode_vec(&pdu).unwrap(), heartbeat);
}
