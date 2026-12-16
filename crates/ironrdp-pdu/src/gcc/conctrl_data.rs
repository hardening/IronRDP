//! GCC blocks of the Connection Control (`conctrl`) static channel, not in [MS-RDPBCGR].
//!
//! Microsoft clients send `CS_CONCTRL` (0xC00C) with the value 1. [MS-RDPBCGR] 2.2.1.3.9 gives
//! that type to `TS_UD_CS_UNUSED1`, 2 bytes of padding the server ignores: such a block does not
//! decode as [`ClientConctrlData`] and is skipped.
//!
//! An Azure Virtual Desktop or Windows 365 host that starts the `conctrl` channel during the
//! connection sequence answers with `SC_CONCTRL` (0x0C09): a version and the id of the channel. It
//! then sends the ICE candidates and the Initiate Multitransport Request on that channel instead of
//! the message channel.

use ironrdp_core::{Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, ensure_fixed_part_size};

/// `CS_CONCTRL` (0xC00C): the client supports the `conctrl` channel.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ClientConctrlData {
    /// 1 in the Microsoft clients
    pub support: u32,
}

impl ClientConctrlData {
    const NAME: &'static str = "ClientConctrlData";

    const FIXED_PART_SIZE: usize = 4 /* support */;
}

impl Encode for ClientConctrlData {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_u32(self.support);

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for ClientConctrlData {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        Ok(Self {
            support: src.read_u32(),
        })
    }
}

/// `SC_CONCTRL` (0x0C09): the server starts the `conctrl` channel early, during the connection
/// sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ServerConctrlData {
    /// 1 so far
    pub version: u16,
    /// the MCS channel id of `conctrl`
    pub channel_id: u16,
}

impl ServerConctrlData {
    const NAME: &'static str = "ServerConctrlData";

    const FIXED_PART_SIZE: usize = 2 /* version */ + 2 /* channelId */;
}

impl Encode for ServerConctrlData {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_u16(self.version);
        dst.write_u16(self.channel_id);

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for ServerConctrlData {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        Ok(Self {
            version: src.read_u16(),
            channel_id: src.read_u16(),
        })
    }
}
