//! AVRCP Controller (CT) facade.

use bt_classic_core::{
    CoreEventHandler, Event, HostOps, L2capAction, OwnerId, Psm, Registrar, Timeline,
};
use bt_core::wire::Writer;
use bt_core::{BdAddr, ConnHandle, Error as CoreError, Instant};

use crate::error::Error;
use crate::pdu::{
    AttributeIds, BrowsingCommand, CapabilityId, Command, NotificationEvent, SCOPE_MEDIA_PLAYER,
};
use crate::profile::{AvrcpConfig, AvrcpEvent, AvrcpRole, AvrcpState, PassthroughOperation};
use crate::session::Engine;

/// Maximum number of attribute identifiers accepted by one request.
pub const MAX_ATTRIBUTE_IDS: usize = 16;

/// An AVRCP Controller.
///
/// The const parameters bound the AVCTP message reassembly/framing buffers,
/// the metadata blocks retained for borrowed events, and the application event
/// queue. See [`crate::DefaultBufferProfile`] and [`crate::SmallBufferProfile`].
pub struct AvrcpController<
    const CONTROL_MESSAGE: usize = { crate::profile::DefaultBufferProfile::CONTROL_MESSAGE },
    const BROWSING_MESSAGE: usize = { crate::profile::DefaultBufferProfile::BROWSING_MESSAGE },
    const PACKET: usize = { crate::profile::DefaultBufferProfile::PACKET },
    const METADATA: usize = { crate::profile::DefaultBufferProfile::METADATA },
    const EVENTS: usize = { crate::profile::DefaultBufferProfile::EVENTS },
> {
    engine: Engine<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS>,
}

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
> AvrcpController<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS>
{
    /// Creates a controller.
    pub fn new(config: AvrcpConfig) -> Result<Self, Error> {
        Ok(Self {
            engine: Engine::new(AvrcpRole::Controller, config)?,
        })
    }

    /// Returns the controller role.
    #[must_use]
    pub const fn role(&self) -> AvrcpRole {
        AvrcpRole::Controller
    }

    /// Returns the configuration.
    #[must_use]
    pub const fn config(&self) -> AvrcpConfig {
        self.engine.config()
    }

    /// Registers the AVCTP control PSM with the controller's channel policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(Psm::AVCTP, owner, self.config().control_psm_policy())
    }

    /// Returns the profile state.
    #[must_use]
    pub const fn state(&self) -> AvrcpState {
        self.engine.state()
    }

    /// Returns the ACL handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.engine.handle()
    }

    /// Returns whether the control channel is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.engine.is_connected()
    }

    /// Returns whether the browsing channel is open.
    #[must_use]
    pub fn is_browsing(&self) -> bool {
        self.engine.is_browsing()
    }

    /// Returns the cover-art OBEX PSM advertised by the target's AVRCP record.
    ///
    /// Pass this to [`crate::AvrcpCoverArt::connect`]. A target that publishes
    /// the cover-art transport only in its AVRCP additional protocol descriptor
    /// list (Zephyr, for example) is reachable without a separate BIP search,
    /// which also avoids contending for the one SDP client the core runs per
    /// link.
    #[must_use]
    pub const fn peer_cover_art_psm(&self) -> Option<u16> {
        self.engine.peer_cover_art_psm()
    }

    /// Returns the target's `SupportedFeatures` mask.
    #[must_use]
    pub const fn peer_features(&self) -> u32 {
        self.engine.peer_features()
    }

    /// Returns the target's advertised AVRCP version.
    #[must_use]
    pub const fn peer_version(&self) -> u16 {
        self.engine.peer_version()
    }

    /// Returns the number of dropped application events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.engine.events_dropped()
    }

    /// Returns the number of malformed or timed-out protocol exchanges.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.engine.protocol_errors()
    }

    /// Connects to a target, starting with SDP discovery once the ACL link
    /// exists.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.engine.connect(now, addr)
    }

    /// Connects on an existing ACL link without SDP discovery.
    pub fn connect_direct(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.engine.connect_direct(now, handle)
    }

    /// Opens the browsing channel.
    pub fn connect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.connect_browsing(now)
    }

    /// Closes the browsing channel.
    pub fn disconnect_browsing(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.disconnect_browsing(now)
    }

    /// Closes the AVRCP channels.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.disconnect(now)
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.engine.poll_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<AvrcpEvent<'_>> {
        self.engine.poll_event()
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.engine.handle_core_event(now, event)
    }

    /// Expires timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.engine.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.engine.next_deadline()
    }

    /// Sends a passthrough operation.
    pub fn passthrough(
        &mut self,
        now: Instant,
        operation: PassthroughOperation,
        pressed: bool,
    ) -> Result<(), Error> {
        self.engine.passthrough(now, operation, pressed)
    }

    /// Reads the target's unit information.
    pub fn unit_info(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.unit_info(now)
    }

    /// Reads the target's subunit information.
    pub fn subunit_info(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.subunit_info(now)
    }

    /// Reads a target capability class.
    pub fn get_capabilities(
        &mut self,
        now: Instant,
        capability: CapabilityId,
    ) -> Result<(), Error> {
        self.engine
            .send_command(now, Command::GetCapabilities { capability })
    }

    /// Sets the absolute volume, 0 through 127.
    pub fn set_absolute_volume(&mut self, now: Instant, volume: u8) -> Result<(), Error> {
        self.engine
            .send_command(now, Command::SetAbsoluteVolume { volume })
    }

    /// Reads the currently playing item attributes.
    pub fn get_element_attributes(
        &mut self,
        now: Instant,
        identifier: u64,
        attributes: &[u32],
    ) -> Result<(), Error> {
        let mut encoded = [0u8; MAX_ATTRIBUTE_IDS * 4];
        let len = encode_attributes(attributes, &mut encoded)?;
        self.engine.send_command(
            now,
            Command::GetElementAttributes {
                identifier,
                attributes: AttributeIds::new(&encoded[..len]),
            },
        )
    }

    /// Reads the target's play status.
    pub fn get_play_status(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.send_command(now, Command::GetPlayStatus)
    }

    /// Registers for a notification.
    pub fn register_notification(
        &mut self,
        now: Instant,
        event: NotificationEvent,
        interval: u32,
    ) -> Result<(), Error> {
        self.engine
            .send_command(now, Command::RegisterNotification { event, interval })
    }

    /// Lists the target's player application setting attributes.
    pub fn list_player_application_setting_attributes(
        &mut self,
        now: Instant,
    ) -> Result<(), Error> {
        self.engine
            .send_command(now, Command::ListPlayerApplicationSettingAttributes)
    }

    /// Lists the values of a player application setting.
    pub fn list_player_application_setting_values(
        &mut self,
        now: Instant,
        attribute: u8,
    ) -> Result<(), Error> {
        self.engine.send_command(
            now,
            Command::ListPlayerApplicationSettingValues { attribute },
        )
    }

    /// Reads the current player application settings.
    pub fn get_current_player_application_settings(
        &mut self,
        now: Instant,
        attributes: &[u8],
    ) -> Result<(), Error> {
        if attributes.len() > usize::from(u8::MAX) {
            return Err(Error::InvalidParameter);
        }
        let mut encoded = [0u8; 256];
        encoded[0] = attributes.len() as u8;
        encoded[1..1 + attributes.len()].copy_from_slice(attributes);
        let len = 1 + attributes.len();
        self.engine.send_command(
            now,
            Command::GetCurrentPlayerApplicationSettingValue {
                attributes: AttributeIds::new(&encoded[1..len]),
            },
        )
    }

    /// Writes player application settings.
    pub fn set_player_application_settings(
        &mut self,
        now: Instant,
        values: &[(u8, u8)],
    ) -> Result<(), Error> {
        if values.len() > usize::from(u8::MAX) {
            return Err(Error::InvalidParameter);
        }
        let mut encoded = [0u8; 512];
        encoded[0] = values.len() as u8;
        for (index, (attribute, value)) in values.iter().enumerate() {
            encoded[1 + index * 2] = *attribute;
            encoded[2 + index * 2] = *value;
        }
        let len = 1 + values.len() * 2;
        self.engine.send_command(
            now,
            Command::SetPlayerApplicationSettingValue {
                values: &encoded[..len],
            },
        )
    }

    /// Selects the addressed player.
    pub fn set_addressed_player(&mut self, now: Instant, player_id: u16) -> Result<(), Error> {
        self.engine
            .send_command(now, Command::SetAddressedPlayer { player_id })
    }

    /// Selects the browsed player.
    pub fn set_browsed_player(&mut self, now: Instant, player_id: u16) -> Result<(), Error> {
        self.send_browsing(now, BrowsingCommand::SetBrowsedPlayer { player_id })
    }

    /// Lists the items in a folder.
    pub fn get_folder_items(
        &mut self,
        now: Instant,
        scope: u8,
        start: u32,
        end: u32,
        attributes: &[u32],
    ) -> Result<(), Error> {
        let mut encoded = [0u8; MAX_ATTRIBUTE_IDS * 4];
        let len = encode_attributes(attributes, &mut encoded)?;
        self.send_browsing(
            now,
            BrowsingCommand::GetFolderItems {
                scope,
                start,
                end,
                attributes: AttributeIds::new(&encoded[..len]),
            },
        )
    }

    /// Changes the browsed folder.
    pub fn change_path(
        &mut self,
        now: Instant,
        uid_counter: u16,
        direction: u8,
        folder_uid: [u8; 8],
    ) -> Result<(), Error> {
        self.send_browsing(
            now,
            BrowsingCommand::ChangePath {
                uid_counter,
                direction,
                folder_uid,
            },
        )
    }

    /// Reads item attributes during browsing.
    pub fn get_item_attributes(
        &mut self,
        now: Instant,
        scope: u8,
        uid: [u8; 8],
        uid_counter: u16,
        attributes: &[u32],
    ) -> Result<(), Error> {
        let mut encoded = [0u8; MAX_ATTRIBUTE_IDS * 4];
        let len = encode_attributes(attributes, &mut encoded)?;
        self.send_browsing(
            now,
            BrowsingCommand::GetItemAttributes {
                scope,
                uid,
                uid_counter,
                attributes: AttributeIds::new(&encoded[..len]),
            },
        )
    }

    /// Reads the number of items in a scope.
    pub fn get_total_number_of_items(&mut self, now: Instant, scope: u8) -> Result<(), Error> {
        self.send_browsing(now, BrowsingCommand::GetTotalNumberOfItems { scope })
    }

    /// Searches the browsed player.
    pub fn search(&mut self, now: Instant, text: &[u8]) -> Result<(), Error> {
        self.send_browsing(
            now,
            BrowsingCommand::Search {
                character_set: 0x006a,
                text,
            },
        )
    }

    fn send_browsing(&mut self, now: Instant, command: BrowsingCommand<'_>) -> Result<(), Error> {
        self.engine.send_browsing_command(now, command)
    }

    /// Convenience wrapper for media-player-scope browsing.
    pub fn browse_media_player(&mut self, now: Instant) -> Result<(), Error> {
        self.get_total_number_of_items(now, SCOPE_MEDIA_PLAYER)
    }
}

fn encode_attributes(attributes: &[u32], out: &mut [u8]) -> Result<usize, Error> {
    if attributes.len() > MAX_ATTRIBUTE_IDS {
        return Err(Error::InvalidParameter);
    }
    let mut writer = Writer::new(out);
    for attribute in attributes {
        writer.be_u32(*attribute).map_err(|_| Error::NoResources)?;
    }
    Ok(writer.written())
}

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
> bt_classic_core::ActionSource
    for AvrcpController<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        AvrcpController::poll_action(self)
    }

    fn action_applied(&mut self) {
        self.engine.action_applied();
    }
}

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
> CoreEventHandler
    for AvrcpController<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        AvrcpController::handle_core_event(self, now, event)
    }
}

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
> Registrar for AvrcpController<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<
    const CONTROL_MESSAGE: usize,
    const BROWSING_MESSAGE: usize,
    const PACKET: usize,
    const METADATA: usize,
    const EVENTS: usize,
> Timeline for AvrcpController<CONTROL_MESSAGE, BROWSING_MESSAGE, PACKET, METADATA, EVENTS>
{
    fn handle_timeout(&mut self, now: Instant) {
        AvrcpController::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        AvrcpController::next_deadline(self)
    }
}
