//! `bt-classic-core` — a sans-IO Bluetooth Classic (BR/EDR) host core.
//!
//! The stack owns protocol state and bounded buffers, but never performs I/O
//! and never reads a clock. The caller drives it with HCI events, HCI ACL data,
//! time, and application requests. In return it produces typed HCI commands,
//! ACL fragments, application events, and timer deadlines.
//!
//! # Driving the host
//!
//! ```
//! use bt_classic_core::{DefaultHost, Event, Instant, HostConfig};
//!
//! let now = Instant::from_micros(0);
//! let mut host = DefaultHost::new(HostConfig::default());
//! host.init(now);
//!
//! // Deliver every command the host wants to send.
//! while let Some(command) = host.poll_command() {
//!     let mut packet = [0u8; 259];
//!     let len = command.encode(&mut packet).unwrap();
//!     // Send `packet[..len]` over the HCI transport.
//!     let _ = (command, len);
//! }
//!
//! // Deliver application events.
//! while let Some(event) = host.poll_event() {
//!     match event {
//!         Event::Ready { bd_addr, acl_mtu } => {
//!             let _ = (bd_addr, acl_mtu);
//!         }
//!         _ => {}
//!     }
//! }
//!
//! // Feed controller input or call `handle_timeout` at `next_deadline()`.
//! ```
//!
//! # Layers
//!
//! - [`hci`] — HCI command encoding, event parsing, and ACL header helpers.
//! - [`action`] — the shared SDP/L2CAP action type and its `apply` helper.
//! - [`ops`] — the [`HostOps`] and [`Profile`] traits that let facades drive a
//!   host generically instead of hard-coding [`DefaultHost`].
//! - [`mod@host`] — the sans-IO state machine, command scheduler, and
//!   queues. The crate root also exports the [`host!`] macro.
//! - [`gap`] — GAP local configuration, discovery, EIR parsing and
//!   construction, connection management, and link information.
//! - [`l2cap`] — L2CAP basic mode, ERTM and Streaming negotiation/reliability,
//!   and multiple independent channels per PSM.
//! - [`sco`] — SCO/eSCO synchronous audio parameters, bounded link state, and
//!   packet buffers.
//! - [`security`] — the application-facing link-security manager that answers
//!   pairing prompts and drives authentication and encryption.
//! - [`sdp`] — SDP data elements, PDUs, the static server, the client, profile
//!   UUID constants, and the [`Service`]/[`ServiceSet`] registry with
//!   `sdp_services!` composition.
//! - [`wire`] — the bounded, fallible byte cursors shared by the protocol
//!   decoders and slice encoders.
//! - [`pcm`] — caller-provided PCM ring storage shared by the audio profiles.
//! - `owned_event` — `alloc`-backed owned snapshots of application events
//!   (available with the `alloc` feature).
//! - `Host::queue_acl` — the low-level raw ACL send path (available with the
//!   `raw-acl` feature).
//! - `log` — the opt-in logging module, compiled with the `log` or `defmt`
//!   feature (see the module documentation for the backend features).
//!
//! The core is `no_std`, allocation-free by default, and denies `unsafe_code`.
//!
//! # See also
//!
//! `doc/ARCHITECTURE.md` for the repository-level contract and `doc/API.md` for
//! the facade map. The protocol documents are `doc/HCI.md`, `doc/L2CAP.md`,
//! `doc/GAP.md`, and `doc/SDP.md`; they also carry the layer-specific pitfalls
//! and interoperability notes.

#![no_std]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod action;
pub mod addr;
pub mod collections;
pub mod driver;
mod error;
pub mod event;
pub mod gap;
pub mod hci;
pub mod host;
pub mod l2cap;
pub mod ops;
#[cfg(feature = "alloc")]
pub mod owned_event;
pub mod pcm;
pub mod pending;
pub mod sco;
pub mod sdp;
pub mod security;
pub mod time;
pub mod wire;
// The `log` module is always available; the level macros are feature-gated
// internally so call sites stay unconditional. With `log` or `defmt` the macros
// render records, otherwise they expand to nothing.
pub mod log;
#[cfg(not(any(feature = "log", feature = "defmt")))]
mod log_noop;

pub use action::{ActionSource, L2capAction, ProfileAction, drive, drive_for};
pub use addr::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, LinkKey,
    LinkKeyType, MajorDeviceClass, OobDataPresent, Passkey, PinCode, Role, ServiceClass,
};
pub use driver::Driver;
pub use error::Error;
pub use event::{Event, L2capEvent, LinkEvent, RoutedEvent, SdpEvent};
pub use gap::{
    AssociationModel, BR_EDR_ACL_PACKET_TYPES, ConnectionInfo, DeviceInfo, Eir, EirAdvertisement,
    EirRecord, EirRecords, InquiryAccessCode, InquiryParams, MAX_OOB_DATA, NameKind, OobData,
    PairingAuthorization, PeerOobData, RemoteFeatures, RemoteVersion, SecurityConfig,
    SecurityLevel, SecurityRequestKind, SecurityRequirements, SecurityState, Uuids16, Uuids32,
    Uuids128, association_model, link_key_meets_level,
};
pub use hci::{
    AclHeader, AclPacket, BroadcastFlag, Command, EncryptionEnabled, FlowControlEnable, HciEvent,
    InquiryMode, PacketStatusFlag, PbFlag, Reason, ScanActivity, ScanEnable, ScanType, ScoHeader,
    ScoPacket, ScoPcmIntParams, Status,
};
#[cfg(feature = "alloc")]
pub use host::HeapHost;
pub use host::{AclTx, ConfigKind, DefaultHost, Host, HostConfig, InitStage, LocalVersion};
pub use l2cap::{
    ChannelDirection, ChannelId, ChannelInfo, ChannelState, ConnectionResult, DEFAULT_MPS,
    DEFAULT_MTU, ERTM_ACL_U_MIN_MONITOR_TIMEOUT, ERTM_ACL_U_MIN_RETRANSMISSION_TIMEOUT,
    ERTM_DEFAULT_MAX_TRANSMIT, ERTM_DEFAULT_MONITOR_TIMEOUT, ERTM_DEFAULT_RETRANSMISSION_TIMEOUT,
    ERTM_DEFAULT_TX_WINDOW, ERTM_INFINITE_MAX_TRANSMIT, ERTM_MAX_MONITOR_TIMEOUT,
    ERTM_MAX_RETRANSMISSION_TIMEOUT, ERTM_MAX_TX_WINDOW, ERTM_MIN_MONITOR_TIMEOUT,
    ERTM_MIN_RETRANSMISSION_TIMEOUT, ERTM_MIN_TX_WINDOW, ErtmParams, L2capChannelParams, L2capMode,
    L2capModeMask, MIN_DYNAMIC_CID, MIN_MTU, OwnerId, Psm, PsmPolicy, RX_OVERRUN_LIMIT,
    ReliabilityCounters, SIGNALING_CID, SegmentedParams,
};
pub use ops::{
    ActionProfile, CoreEventHandler, DynCoreEventHandler, HostOps, Listening, ListeningProfile,
    Profile, Registrar, RoutedHandler, Timeline, assign_owner, dispatch,
};
#[cfg(feature = "alloc")]
pub use owned_event::{OwnedDeviceInfo, OwnedEvent};
pub use pending::{PendingActions, PendingL2cap, PendingSco, PendingSdp};
pub use sco::{
    CodingFormat, DataPath, EscoParams, RetransmissionEffort, ScoInfo, ScoLinkType, ScoParams,
    ScoTx, VoiceSetting,
};
pub use sdp::{
    A2DP_HANDLE_RANGE, AVRCP_HANDLE_RANGE, Attribute, AttributeList, AttributeLists,
    AttributeRange, Element, ElementIter, ElementType, HFP_HANDLE_RANGE, HID_HANDLE_RANGE,
    HSP_HANDLE_RANGE, MAP_HANDLE_RANGE, OBEX_HANDLE_RANGE, OBEX_PSM, PAN_HANDLE_RANGE,
    PBAP_HANDLE_RANGE, RFCOMM_HANDLE_RANGE, RecordView, SdpConfig, SdpError, SdpRecordError,
    Service, ServiceRecord, ServiceSet, Uuid, Value, well_known,
};
pub use security::{
    MAX_STORED_LINK_KEYS, PasskeyPolicy, SecurityAction, SecurityManager, SecurityNotice,
    SecurityPolicy, SecurityStage, StoredLinkKey, UserConfirmationPolicy,
};
pub use time::{Duration, Instant, earliest};
