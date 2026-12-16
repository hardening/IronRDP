//! PDUs of the Connection Control (`conctrl`) static virtual channel, not in [MS-RDPBCGR].
//!
//! The Windows clients and Azure Virtual Desktop hosts carry parts of the connection sequence
//! and the ICE (RDP Shortpath) signalling over it. A server starts it during the connection
//! sequence with its `SC_CONCTRL` GCC block ([`crate::gcc::ServerConctrlData`]). Layouts from the
//! Windows client: FreeRDP's client, and the receive dispatch and senders of rdclientax.dll
//! 1.2.7547 (Windows App 2.0.1750, `ConnectionControlClientChannelBase`), read in a disassembler,
//! with the names of an older macOS Windows App build, which has the types up to 0x17, 0x29 and
//! 0x2A.
//!
//! Every PDU is `u16 pduType`, `u16 reserved`, then the payload. Caps Advertise (0x01, client)
//! and Caps Confirm (0x02, server) carry one CAPS item: `"CAPS"`, `u32 id = 1`, `u32 length = 16`,
//! `u16 level`, `u16 flags`.
//!
//! The negotiated level is the lower of both, and is the highest PDU type a side handles: the
//! Windows client advertises 0x2A (Windows App 2.0.1750: 0x2B, its last type, flags 1). An AVD
//! host confirmed 0x18 and then sent heartbeats, the logon info and the auto-reconnect cookie over
//! the channel. FreeRDP's client advertises flags 0: AVD hosts stopped answering it otherwise. A
//! higher level moves more of the connection to the channel: the Client Info, the Demand and
//! Confirm Active, even the authentication (`AuthOverConnectionControl`).
//!
//! # PDU types
//!
//! Server to client, as the Windows client dispatches them (payload offsets from the PDU start):
//!
//! | Type | PDU | Payload |
//! |------|-----|---------|
//! | 0x02 | Caps Confirm | CAPS item |
//! | 0x03 | Shutdown Main Channel Request | `u32 flags`, see below |
//! | 0x05 | Raw Data Redirect | the bytes of the main transport, see below |
//! | 0x06 | Heartbeat | the [MS-RDPBCGR] 2.2.16.1 fields |
//! | 0x07 | Disconnect Provider Ultimatum | |
//! | 0x0A | Shutdown Denied | answers a disconnect request (0x08) |
//! | 0x0B | Set Error Info | `u32 errorInfo` ([MS-RDPBCGR] 2.2.5.1.1) |
//! | 0x0C | Status Info | |
//! | 0x0D | Set Keyboard Indicators | |
//! | 0x10 | Logon Info | `TS_LOGON_INFO_VERSION_2` without its pad, then the names |
//! | 0x11 | Logon Notification | |
//! | 0x12 | Auto-reconnect Cookie | `ARC_SC_PRIVATE_PACKET` |
//! | 0x13 | Logon Error | |
//! | 0x15 | ICE Info | `u32 requestId`, `u16 version = 1`, `u16 length`, the candidates |
//! | 0x16 | Side Transport Config | `u32`, `u16 version = 1`, `u16 count`, `count * u32`, the first the ICE port range |
//! | 0x17 | Multitransport Initiate Request | the [MS-RDPBCGR] 2.2.15.1 body |
//! | 0x19 | Virtual Channel Create Request | |
//! | 0x1B | Virtual Channel Close Request | |
//! | 0x1D | Virtual Channel Transfer Request | `u16`, `u16 count`, then `count` times `u16 tunnelType`, `u16 n`, `n * u32` channel ids |
//! | 0x20 | Demand Active | |
//! | 0x22 | Monitor Layout | |
//! | 0x23 | Deactivate All | |
//! | 0x25 | Connect Provider Confirm | |
//! | 0x26 | RDS AAD Server Nonce | |
//! | 0x28 | RDS AAD Request Result | |
//! | 0x29 | Session State Change | session locked, desktop ready |
//! | 0x2A | Logon Redirect | `version`, `redirectType` |
//! | 0x2B | Auto-detect Results | `u16 present` (1 bandwidth, 2 RTT, 4 average RTT), `u16`, `u32 bandwidth`, `u32`, `u32 RTT`, `u32 average RTT`, 24 bytes at least |
//!
//! Client to server, as the Windows client builds them:
//!
//! | Type | PDU | Payload |
//! |------|-----|---------|
//! | 0x01 | Caps Advertise | CAPS item |
//! | 0x04 | Shutdown Main Channel Response | `u32` HRESULT |
//! | 0x05 | Raw Data Redirect | as the server's |
//! | 0x08 | Disconnect request ("DPI") | `u32` reason |
//! | 0x15 | ICE Info | as the server's |
//! | 0x18 | Multitransport Initiate Response | `u32 requestId`, `u32` HRESULT |
//! | 0x1E | Virtual Channel Transfer Response | `u16 0`, `u16 count`, `count * u16` tunnel types |
//! | 0x1F | Client Info | |
//! | 0x21 | Confirm Active | |
//!
//! The types left are not seen in either direction: 0x1A and 0x1C (the create and close
//! responses), 0x24 (a connect provider request) and 0x27 (the RDS AAD request) are guesses.
//!
//! # The main channel over the UDP transport
//!
//! A server can close the TCP connection and keep the session on the UDP transport alone, the
//! client's handlers give the sequence:
//!
//! 1. The UDP transport is up (Initiate Multitransport Request and Response).
//! 2. The server moves the channels to it with a Virtual Channel Transfer Request (0x1D), a
//!    Soft-Sync Request ([MS-RDPEDYC] 2.2.5.1) of its own that also takes static channels. The
//!    client switches each channel listed to its tunnel, answers with a Virtual Channel Transfer
//!    Response (0x1E), and moves `conctrl` too when it is in the list.
//! 3. The server sends a Shutdown Main Channel Request (0x03): the client stops ending the
//!    session when the main transport closes (`IgnoreMainTransportClose`) and, with flag 0x1,
//!    redirects the main channel's data (`MainTransportRedirectData`). It answers with a
//!    Shutdown Main Channel Response (0x04).
//! 4. The server closes the TCP connection. With the redirection, the bytes of the main
//!    transport (the TPKT and fast-path PDUs the TCP connection carried) travel in Raw Data
//!    Redirect PDUs (0x05) over `conctrl`, on the UDP transport, both ways: the client's
//!    `CTSRawDataRedirectAdapter` stands in for its TCP transport, and refuses those PDUs while
//!    the redirection is not on.

use ironrdp_core::{
    Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, ensure_fixed_part_size, ensure_size,
    invalid_field_err,
};

/// The name of the static virtual channel.
pub const CHANNEL_NAME: &str = "conctrl";

/// The PDU types seen in the Windows client, see the [module](self) for their direction and
/// payload.
pub mod pdu_type {
    pub const CAPS_ADVERTISE: u16 = 0x01;
    pub const CAPS_CONFIRM: u16 = 0x02;
    pub const SHUTDOWN_MAIN_CHANNEL: u16 = 0x03;
    pub const SHUTDOWN_MAIN_CHANNEL_RESPONSE: u16 = 0x04;
    pub const RAW_DATA_REDIRECT: u16 = 0x05;
    pub const HEARTBEAT: u16 = 0x06;
    pub const DISCONNECT_PROVIDER_ULTIMATUM: u16 = 0x07;
    pub const DISCONNECT_REQUEST: u16 = 0x08;
    pub const SHUTDOWN_DENIED: u16 = 0x0A;
    pub const SET_ERROR_INFO: u16 = 0x0B;
    pub const STATUS_INFO: u16 = 0x0C;
    pub const SET_KEYBOARD_INDICATORS: u16 = 0x0D;
    pub const LOGON_INFO: u16 = 0x10;
    pub const LOGON_NOTIFICATION: u16 = 0x11;
    pub const AUTORECONNECT_COOKIE: u16 = 0x12;
    pub const LOGON_ERROR: u16 = 0x13;
    pub const ICE_INFO: u16 = 0x15;
    pub const SIDE_TRANSPORT_CONFIG: u16 = 0x16;
    pub const MULTITRANSPORT_REQUEST: u16 = 0x17;
    pub const MULTITRANSPORT_RESPONSE: u16 = 0x18;
    pub const CHANNEL_CREATE_REQUEST: u16 = 0x19;
    pub const CHANNEL_CLOSE_REQUEST: u16 = 0x1B;
    pub const CHANNEL_TRANSFER_REQUEST: u16 = 0x1D;
    pub const CHANNEL_TRANSFER_RESPONSE: u16 = 0x1E;
    pub const CLIENT_INFO: u16 = 0x1F;
    pub const DEMAND_ACTIVE: u16 = 0x20;
    pub const CONFIRM_ACTIVE: u16 = 0x21;
    pub const MONITOR_LAYOUT: u16 = 0x22;
    pub const DEACTIVATE_ALL: u16 = 0x23;
    pub const CONNECT_PROVIDER_CONFIRM: u16 = 0x25;
    pub const RDS_AAD_SERVER_NONCE: u16 = 0x26;
    pub const RDS_AAD_REQUEST_RESULT: u16 = 0x28;
    pub const SESSION_STATE_CHANGE: u16 = 0x29;
    pub const LOGON_REDIRECT: u16 = 0x2A;
    pub const AUTODETECT_RESULTS: u16 = 0x2B;
}

/// The CAPS item of the Caps Advertise and Caps Confirm PDUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ConctrlCapabilities {
    /// The highest PDU type the side handles, it seems
    pub level: u16,
    /// 0, or 1 from Windows App 2.0.1750
    pub flags: u16,
}

impl ConctrlCapabilities {
    const NAME: &'static str = "ConctrlCapabilities";

    const MAGIC: [u8; 4] = *b"CAPS";
    const ID: u32 = 1;
    const FIXED_PART_SIZE: usize = 4 /* magic */ + 4 /* id */ + 4 /* length */ + 2 /* level */ + 2 /* flags */;
}

impl Encode for ConctrlCapabilities {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_array(Self::MAGIC);
        dst.write_u32(Self::ID);
        dst.write_u32(u32::try_from(Self::FIXED_PART_SIZE).expect("16 fits"));
        dst.write_u16(self.level);
        dst.write_u16(self.flags);

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for ConctrlCapabilities {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let magic = src.read_array::<4>();
        let id = src.read_u32();
        let length = src.read_u32();
        if magic != Self::MAGIC || id != Self::ID || usize::try_from(length).ok() != Some(Self::FIXED_PART_SIZE) {
            return Err(invalid_field_err!("caps", "not a CAPS item of id 1 and length 16"));
        }

        Ok(Self {
            level: src.read_u16(),
            flags: src.read_u16(),
        })
    }
}

/// A PDU of the channel, once reassembled from its channel chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConctrlPdu<'a> {
    CapsAdvertise(ConctrlCapabilities),
    CapsConfirm(ConctrlCapabilities),
    /// The other types, kept as they are
    Other {
        pdu_type: u16,
        payload: &'a [u8],
    },
}

impl ConctrlPdu<'_> {
    const NAME: &'static str = "ConctrlPdu";

    const HEADER_SIZE: usize = 2 /* pduType */ + 2 /* reserved */;

    pub fn pdu_type(&self) -> u16 {
        match self {
            Self::CapsAdvertise(_) => pdu_type::CAPS_ADVERTISE,
            Self::CapsConfirm(_) => pdu_type::CAPS_CONFIRM,
            Self::Other { pdu_type, .. } => *pdu_type,
        }
    }
}

impl Encode for ConctrlPdu<'_> {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_size!(in: dst, size: self.size());

        dst.write_u16(self.pdu_type());
        dst.write_u16(0); // reserved
        match self {
            Self::CapsAdvertise(caps) | Self::CapsConfirm(caps) => caps.encode(dst),
            Self::Other { payload, .. } => {
                dst.write_slice(payload);
                Ok(())
            }
        }
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::HEADER_SIZE
            + match self {
                Self::CapsAdvertise(caps) | Self::CapsConfirm(caps) => caps.size(),
                Self::Other { payload, .. } => payload.len(),
            }
    }
}

impl<'de> Decode<'de> for ConctrlPdu<'de> {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_size!(in: src, size: Self::HEADER_SIZE);

        let pdu_type = src.read_u16();
        let _reserved = src.read_u16();

        Ok(match pdu_type {
            pdu_type::CAPS_ADVERTISE => Self::CapsAdvertise(ConctrlCapabilities::decode(src)?),
            pdu_type::CAPS_CONFIRM => Self::CapsConfirm(ConctrlCapabilities::decode(src)?),
            pdu_type => Self::Other {
                pdu_type,
                payload: src.read_slice(src.len()),
            },
        })
    }
}
