//! Server processor for the MS-RDPECI core input channel.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use ironrdp_core::impl_as_any;
use ironrdp_dvc::{DvcMessage, DvcProcessor, DvcServerProcessor};
use ironrdp_pdu::PduResult;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use tracing::{debug, warn};

use crate::CHANNEL_NAME;
use crate::pdu::{CoreInputPdu, InitResponsePdu, ProtocolVersion, decode_received};

/// Server processor for `Microsoft::Windows::RDS::CoreInput`.
///
/// The client opens the exchange with an init request; the server answers with the version it
/// selected ([MS-RDPECI] 3.2.5.1). From then on the client may send its keyboard and mouse input
/// on the channel instead of fast-path or slow-path input PDUs: [`CoreInputServer::take_events`]
/// gives the events received, in the fast-path form both paths share.
///
/// [MS-RDPECI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpeci/
#[derive(Debug, Default)]
pub struct CoreInputServer {
    ready: bool,
    events: Vec<FastPathInputEvent>,
}

impl CoreInputServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a version was selected, so that the client may send input on the channel.
    pub fn is_ready(&self) -> bool {
        self.ready
    }

    /// The input events received since the last call, in order.
    pub fn take_events(&mut self) -> Vec<FastPathInputEvent> {
        core::mem::take(&mut self.events)
    }
}

impl_as_any!(CoreInputServer);

impl DvcProcessor for CoreInputServer {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        // The client speaks first, with its init request.
        self.ready = false;
        self.events.clear();
        debug!(channel_id, "Core input channel started");
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let Some(pdu) = decode_received(payload) else {
            return Ok(Vec::new());
        };
        match pdu {
            CoreInputPdu::InitRequest(request) => {
                let (min, max) = (request.protocol_version_min, request.protocol_version_max);
                if min <= ProtocolVersion::V1_0 && ProtocolVersion::V1_0 <= max {
                    debug!(?min, ?max, "Core input channel ready");
                    self.ready = true;
                    return Ok(vec![Box::new(CoreInputPdu::InitResponse(InitResponsePdu {
                        selected_protocol_version: ProtocolVersion::V1_0,
                        protocol_version_max: ProtocolVersion::V1_0,
                    }))]);
                }
                // No version in common: no response, the client keeps its input on fast-path.
                warn!(
                    ?min,
                    ?max,
                    "Core input versions not supported, input stays on fast-path"
                );
            }
            CoreInputPdu::Input(input) if self.ready => self.events.extend(input.into_events()),
            CoreInputPdu::Input(_) => warn!("Ignoring core input received before the init request"),
            CoreInputPdu::InitResponse(_) => warn!("Ignoring server-originated core input PDU received from client"),
        }
        Ok(Vec::new())
    }

    fn close(&mut self, _channel_id: u32) {
        self.ready = false;
        self.events.clear();
        debug!("Core input channel closed");
    }
}

impl DvcServerProcessor for CoreInputServer {}
