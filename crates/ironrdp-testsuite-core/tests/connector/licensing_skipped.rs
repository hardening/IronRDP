use std::borrow::Cow;

use ironrdp_connector::{ClientConnector, ClientConnectorState, Sequence as _};
use ironrdp_core::{WriteBuf, encode_vec};
use ironrdp_pdu::gcc::{ConferenceCreateResponse, LicensingMode, ServerLicensingData};
use ironrdp_pdu::mcs::ConnectResponse;
use ironrdp_pdu::nego::SecurityProtocol;
use ironrdp_pdu::x224::{X224, X224Data};
use ironrdp_testsuite_core::gcc::SERVER_GCC_WITHOUT_OPTIONAL_FIELDS;
use ironrdp_testsuite_core::mcs::CONNECT_RESPONSE;
use ironrdp_testsuite_core::security_data::SERVER_SECURITY_DATA_WITHOUT_OPTIONAL_FIELDS;

/// The connector once it has the server's Connect Response, with `licensing` as its
/// `SC_LICENSING` block.
fn connector_with(licensing: Option<ServerLicensingData>) -> ClientConnector {
    let mut connector = ClientConnector::new(super::test_config(), "127.0.0.1:3389".parse().unwrap());
    connector.state = ClientConnectorState::BasicSettingsExchangeSendInitial {
        selected_protocol: SecurityProtocol::SSL,
    };
    let mut output = WriteBuf::new();
    connector.step(&[], None, &mut output).unwrap();

    let mut gcc_blocks = SERVER_GCC_WITHOUT_OPTIONAL_FIELDS.clone();
    gcc_blocks.security = SERVER_SECURITY_DATA_WITHOUT_OPTIONAL_FIELDS.clone();
    gcc_blocks.licensing = licensing;
    let response = ConnectResponse {
        conference_create_response: ConferenceCreateResponse::new(0x79f3, gcc_blocks).unwrap(),
        ..CONNECT_RESPONSE.clone()
    };
    let connect_response = encode_vec(&X224(X224Data {
        data: Cow::Owned(encode_vec(&response).unwrap()),
    }))
    .unwrap();
    connector.step(&connect_response, None, &mut output).unwrap();
    connector
}

/// The state after the Client Info PDU.
fn after_client_info(mut connector: ClientConnector) -> ClientConnectorState {
    connector.state = ClientConnectorState::SecureSettingsExchange {
        io_channel_id: 1003,
        user_channel_id: 1002,
    };
    let mut output = WriteBuf::new();
    connector.step_no_input(&mut output).unwrap();
    assert!(!output.filled().is_empty());
    connector.state
}

fn skipped(mode: u16) -> Option<ServerLicensingData> {
    Some(ServerLicensingData {
        version: 1,
        mode: LicensingMode::from_bits_retain(mode),
        unknown: vec![0; 4],
    })
}

// oracle: Wireshark's RDP dissector (no licensing PDU follows SC_LICENSING with
// SERVER_LICENSING_MODE_SKIPPED, the Demand Active comes in its place) and FreeRDP's client
#[test]
fn a_server_skipping_the_licensing_goes_to_multitransport_bootstrapping() {
    let connector = connector_with(skipped(0x0003));
    assert!(connector.licensing_skipped);

    assert!(matches!(
        after_client_info(connector),
        ClientConnectorState::MultitransportBootstrapping { requests_seen: 0, .. }
    ));
}

// oracle: spec MS-RDPBCGR 1.3.1.1 (the licensing follows the Client Info PDU)
#[test]
fn otherwise_the_licensing_follows_the_client_info() {
    for licensing in [None, skipped(0x0002)] {
        let connector = connector_with(licensing);
        assert!(!connector.licensing_skipped);

        assert!(matches!(
            after_client_info(connector),
            ClientConnectorState::ConnectTimeAutoDetection { .. }
        ));
    }
}
