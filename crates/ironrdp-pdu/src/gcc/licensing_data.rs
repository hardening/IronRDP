//! GCC blocks of the licensing mode, not in [MS-RDPBCGR].
//!
//! Microsoft clients send `CS_LICENSING` (0xC00D) with version 1 and [`LicensingMode::SKIPPED`]:
//! they can do without licensing. A server may answer with `SC_LICENSING` (0x0C0A); when its mode
//! has [`LicensingMode::SKIPPED`], no licensing PDU follows the Client Info PDU: the connection
//! goes on with the multitransport requests, if any, and the Demand Active.
//!
//! The Windows client honours it only when the server also starts the `conctrl` channel
//! ([`super::ServerConctrlData`]): it marks the licensing done from the completion of its Client
//! Info send, which only its conctrl path has. Without `SC_CONCTRL` it still waits for a
//! licensing PDU, and a Demand Active in its place is a fatal error.

use bitflags::bitflags;
use ironrdp_core::{Decode, DecodeResult, Encode, EncodeResult, ReadCursor, WriteCursor, ensure_fixed_part_size};

/// `CS_LICENSING` (0xC00D).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ClientLicensingData {
    /// 1 in the Microsoft clients
    pub version: u16,
    /// [`LicensingMode::SKIPPED`] in the Microsoft clients
    pub mode: LicensingMode,
}

impl ClientLicensingData {
    const NAME: &'static str = "ClientLicensingData";

    const FIXED_PART_SIZE: usize = 2 /* version */ + 2 /* mode */;

    /// The client can do without licensing.
    pub fn skips_licensing(&self) -> bool {
        self.version == 1 && self.mode.contains(LicensingMode::SKIPPED)
    }
}

impl Encode for ClientLicensingData {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_u16(self.version);
        dst.write_u16(self.mode.bits());

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE
    }
}

impl<'de> Decode<'de> for ClientLicensingData {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        Ok(Self {
            version: src.read_u16(),
            mode: LicensingMode::from_bits_retain(src.read_u16()),
        })
    }
}

/// `SC_LICENSING` (0x0C0A).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
pub struct ServerLicensingData {
    /// 1 so far
    pub version: u16,
    pub mode: LicensingMode,
    /// what follows (4 bytes from Azure Virtual Desktop hosts), not read by the Windows client
    pub unknown: Vec<u8>,
}

impl ServerLicensingData {
    const NAME: &'static str = "ServerLicensingData";

    const FIXED_PART_SIZE: usize = 2 /* version */ + 2 /* mode */;

    /// The answer of a server that skips the licensing, with the 4 bytes that follow in Azure
    /// Virtual Desktop's (zeroes: the Windows client does not read them).
    pub fn skipped() -> Self {
        Self {
            version: 1,
            mode: LicensingMode::SKIPPED,
            unknown: vec![0; 4],
        }
    }

    /// The server sends no licensing PDU.
    pub fn skips_licensing(&self) -> bool {
        self.version == 1 && self.mode.contains(LicensingMode::SKIPPED)
    }
}

impl Encode for ServerLicensingData {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ensure_fixed_part_size!(in: dst);

        dst.write_u16(self.version);
        dst.write_u16(self.mode.bits());
        dst.write_slice(&self.unknown);

        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }

    fn size(&self) -> usize {
        Self::FIXED_PART_SIZE + self.unknown.len()
    }
}

impl<'de> Decode<'de> for ServerLicensingData {
    fn decode(src: &mut ReadCursor<'de>) -> DecodeResult<Self> {
        ensure_fixed_part_size!(in: src);

        let version = src.read_u16();
        let mode = LicensingMode::from_bits_retain(src.read_u16());
        let unknown = src.read_remaining().to_vec();

        Ok(Self { version, mode, unknown })
    }
}

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
    #[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
    pub struct LicensingMode: u16 {
        /// no licensing PDU: the Demand Active comes in its place (the client: it can do
        /// without one)
        const SKIPPED = 0x0001;
    }
}
