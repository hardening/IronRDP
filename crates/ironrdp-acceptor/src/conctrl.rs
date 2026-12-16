//! The Connection Control (`conctrl`) static virtual channel, server side, during the connection
//! sequence (see [`ironrdp_pdu::rdp::conctrl`]).
//!
//! Started with the `SC_CONCTRL` GCC block, it is what makes the Windows clients honour a
//! `SC_LICENSING` that skips the licensing: they mark it done from the completion of their Client
//! Info send, which only their conctrl path has. The client sends its Caps Advertise once the
//! channels are joined, before the Client Info PDU, and waits for it up to 100 ms before sending
//! that PDU. Only the capability exchange is implemented: the server confirms a level that keeps
//! the client from moving anything to the channel.

use ironrdp_connector::{ConnectorError, ConnectorErrorExt as _, ConnectorResult, Written};
use ironrdp_core::{Encode, EncodeResult, ReadCursor, WriteBuf, WriteCursor, decode, decode_cursor};
use ironrdp_pdu::mcs;
use ironrdp_pdu::rdp::conctrl::{ConctrlCapabilities, ConctrlPdu};
use ironrdp_pdu::rdp::vc::{ChannelControlFlags, ChannelPduHeader};
use tracing::{debug, warn};

use crate::util;

/// The level the server confirms: the capability exchange alone, the Caps Confirm (0x02) being
/// the highest PDU type it handles.
const SERVER_LEVEL: u16 = 0x02;

/// A PDU reassembled from channel chunks is never larger than that.
const MAX_PDU_LENGTH: usize = 1024 * 1024;

/// The channel, once started.
#[derive(Debug, Clone)]
pub(crate) struct ConctrlChannel {
    channel_id: u16,
    /// The PDU being reassembled from channel chunks
    pdu: Vec<u8>,
    /// The level negotiated, once the client advertised its own
    level: Option<u16>,
}

impl ConctrlChannel {
    pub(crate) fn new(channel_id: u16) -> Self {
        Self {
            channel_id,
            pdu: Vec::new(),
            level: None,
        }
    }

    pub(crate) fn channel_id(&self) -> u16 {
        self.channel_id
    }

    /// The level negotiated, once the client advertised its own.
    pub(crate) fn level(&self) -> Option<u16> {
        self.level
    }

    /// Handles `data`, a Send Data Request on the channel: a chunk of a PDU of the channel.
    pub(crate) fn receive(
        &mut self,
        data: &mcs::SendDataRequest<'_>,
        user_channel_id: u16,
        output: &mut WriteBuf,
    ) -> ConnectorResult<Written> {
        debug_assert_eq!(data.channel_id, self.channel_id);

        let mut src = ReadCursor::new(data.user_data.as_ref());
        let header: ChannelPduHeader = decode_cursor(&mut src).map_err(ConnectorError::decode)?;
        if header.flags.contains(ChannelControlFlags::FLAG_FIRST) {
            self.pdu.clear();
        }
        let total = usize::try_from(header.length).unwrap_or(usize::MAX);
        if total > MAX_PDU_LENGTH || self.pdu.len().saturating_add(src.len()) > total {
            self.pdu.clear();
            return Err(ConnectorError::general(
                "conctrl PDU larger than announced or too large",
            ));
        }
        self.pdu.extend_from_slice(src.remaining());
        if !header.flags.contains(ChannelControlFlags::FLAG_LAST) {
            return Ok(Written::Nothing);
        }

        let pdu = core::mem::take(&mut self.pdu);
        match decode::<ConctrlPdu<'_>>(&pdu).map_err(ConnectorError::decode)? {
            ConctrlPdu::CapsAdvertise(caps) => {
                let level = caps.level.min(SERVER_LEVEL);
                debug!(
                    client_level = caps.level,
                    client_flags = caps.flags,
                    level,
                    "conctrl: capabilities"
                );
                self.level = Some(level);
                let confirm = ConctrlPdu::CapsConfirm(ConctrlCapabilities {
                    level: SERVER_LEVEL,
                    flags: 0,
                });
                let written = util::encode_send_data_indication(
                    user_channel_id,
                    self.channel_id,
                    &ChannelChunk { pdu: &confirm },
                    output,
                )?;
                Written::from_size(written)
            }
            pdu => {
                warn!(pdu_type = pdu.pdu_type(), "conctrl: PDU not handled, ignored");
                Ok(Written::Nothing)
            }
        }
    }
}

/// A PDU of the channel in one chunk: its channel PDU header, then the PDU.
struct ChannelChunk<'a, T> {
    pdu: &'a T,
}

impl<T: Encode> Encode for ChannelChunk<'_, T> {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        ChannelPduHeader {
            length: u32::try_from(self.pdu.size()).expect("a conctrl PDU of the server is small"),
            flags: ChannelControlFlags::FLAG_FIRST | ChannelControlFlags::FLAG_LAST,
        }
        .encode(dst)?;
        self.pdu.encode(dst)
    }

    fn name(&self) -> &'static str {
        "ConctrlChannelChunk"
    }

    fn size(&self) -> usize {
        8 /* CHANNEL_PDU_HEADER */ + self.pdu.size()
    }
}
