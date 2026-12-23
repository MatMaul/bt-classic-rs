use super::*;
use crate::sdp::PreparedSdpRequest;

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Host<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Opens the SDP L2CAP channel to `handle` as an unowned transaction.
    ///
    /// The channel is reported as [`Event::L2capChannelOpened`] and SDP
    /// requests may be issued once it is open. Use [`Self::sdp_connect_for`]
    /// when the transaction belongs to a profile facade.
    pub fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.sdp_connect_for(now, handle, OwnerId::UNOWNED)
    }

    /// Opens the SDP L2CAP channel to `handle` on behalf of `owner`.
    ///
    /// The SDP client and its L2CAP channel are stamped with `owner`, so the
    /// channel and transaction events are routed only to that facade. The
    /// core still allows one SDP client per link: a connect while another
    /// client exists reports [`Error::WouldBlock`], and the caller can queue
    /// it in [`crate::PendingSdp`].
    pub fn sdp_connect_for(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        if self.sdp.has_client(handle) {
            return Err(Error::WouldBlock);
        }
        let cid = self.l2cap.connect(handle, SDP_PSM, now)?;
        if owner != OwnerId::UNOWNED
            && let Err(error) = self.l2cap.set_channel_owner(cid, owner)
        {
            if let Ok(effects) = self.l2cap.disconnect(cid, now) {
                self.push_l2cap_effects(effects);
            }
            return Err(error);
        }
        if let Err(error) = self.sdp.start_connect(handle, cid, owner) {
            if let Ok(effects) = self.l2cap.disconnect(cid, now) {
                self.push_l2cap_effects(effects);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Sends a prepared request, advancing the SDP client state only once
    /// L2CAP accepts the PDU.
    ///
    /// A transient `WouldBlock` leaves the client in its previous state so the
    /// same operation can be retried; any other error aborts the prepared
    /// transaction.
    fn send_prepared_sdp(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        prepared: PreparedSdpRequest<L2CAP_MTU>,
    ) -> Result<(), Error> {
        let length = self.sdp.tx_scratch().len();
        match self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]) {
            Ok(()) => {
                self.sdp.commit_prepared(prepared);
                Ok(())
            }
            Err(Error::WouldBlock) => Err(Error::WouldBlock),
            Err(error) => {
                self.sdp.abort_request(handle);
                Err(error)
            }
        }
    }

    /// Issues a service search request as an unowned transaction.
    pub fn sdp_search(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        max_records: u16,
    ) -> Result<(), Error> {
        self.sdp_search_for(handle, pattern, max_records, OwnerId::UNOWNED)
    }

    /// Issues a service search request on behalf of `owner`.
    pub fn sdp_search_for(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        max_records: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.sdp.authorize_client(handle, owner)?;
        let (cid, prepared) = self
            .sdp
            .prepare_search(handle, pattern, max_records, self.now)?;
        self.send_prepared_sdp(handle, cid, prepared)
    }

    /// Issues a service attribute request as an unowned transaction.
    pub fn sdp_get_attributes(
        &mut self,
        handle: ConnHandle,
        record_handle: u32,
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.sdp_get_attributes_for(
            handle,
            record_handle,
            attributes,
            max_bytes,
            OwnerId::UNOWNED,
        )
    }

    /// Issues a service attribute request on behalf of `owner`.
    pub fn sdp_get_attributes_for(
        &mut self,
        handle: ConnHandle,
        record_handle: u32,
        attributes: &[AttributeRange],
        max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.sdp.authorize_client(handle, owner)?;
        let (cid, prepared) = self.sdp.prepare_get_attributes(
            handle,
            record_handle,
            attributes,
            max_bytes,
            self.now,
        )?;
        self.send_prepared_sdp(handle, cid, prepared)
    }

    /// Issues a combined service search and attribute request as an unowned
    /// transaction.
    pub fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.sdp_search_attributes_for(handle, pattern, attributes, max_bytes, OwnerId::UNOWNED)
    }

    /// Issues a combined service search and attribute request on behalf of
    /// `owner`.
    pub fn sdp_search_attributes_for(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.sdp.authorize_client(handle, owner)?;
        let (cid, prepared) = self
            .sdp
            .prepare_search_attributes(handle, pattern, attributes, max_bytes, self.now)?;
        self.send_prepared_sdp(handle, cid, prepared)
    }

    /// Continues an SDP transaction as an unowned caller.
    pub fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.sdp_continue_for(handle, OwnerId::UNOWNED)
    }

    /// Continues an SDP transaction after [`Event::SdpMore`] on behalf of
    /// `owner`.
    pub fn sdp_continue_for(&mut self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        self.require_ready()?;
        self.sdp.authorize_client(handle, owner)?;
        let (cid, prepared) = match self.sdp.prepare_continue(handle, self.now) {
            Ok(prepared) => prepared,
            Err(Error::Timeout) => {
                self.push_event(EventMeta::SdpError {
                    handle,
                    owner,
                    error: SdpError::Timeout,
                });
                return Err(Error::Timeout);
            }
            Err(error) => return Err(error),
        };
        self.send_prepared_sdp(handle, cid, prepared)
    }

    /// Closes the SDP channel for `handle` as an unowned caller.
    pub fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.sdp_disconnect_for(handle, OwnerId::UNOWNED)
    }

    /// Closes the SDP channel for `handle` on behalf of `owner`.
    pub fn sdp_disconnect_for(&mut self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        self.require_ready()?;
        self.sdp.authorize_client(handle, owner)?;
        let cid = self.sdp.client_cid(handle).ok_or(Error::NotFound)?;
        let effects = self.l2cap.disconnect(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Sends a raw SDP PDU as an unowned transaction and reports the response
    /// with [`Event::SdpRawResponse`].
    pub fn sdp_send_raw_pdu(&mut self, handle: ConnHandle, pdu: &[u8]) -> Result<(), Error> {
        self.sdp_send_raw_pdu_for(handle, pdu, OwnerId::UNOWNED)
    }

    /// Sends a raw SDP PDU on behalf of `owner` and reports the response with
    /// [`Event::SdpRawResponse`].
    pub fn sdp_send_raw_pdu_for(
        &mut self,
        handle: ConnHandle,
        pdu: &[u8],
        owner: OwnerId,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.sdp.authorize_client(handle, owner)?;
        let (cid, prepared) = self.sdp.prepare_raw(handle, pdu, self.now)?;
        self.send_prepared_sdp(handle, cid, prepared)
    }

    /// Returns the facade that owns the SDP client transaction on `handle`, or
    /// `None` when the connection has no SDP client.
    #[must_use]
    pub fn sdp_owner(&self, handle: ConnHandle) -> Option<OwnerId> {
        self.sdp.client_owner(handle)
    }

    /// Returns the number of malformed SDP requests observed by the server.
    #[must_use]
    pub const fn sdp_protocol_errors(&self) -> u32 {
        self.sdp.protocol_errors()
    }

    /// Returns the most recent raw SDP response PDU received for `handle`.
    ///
    /// The bytes include a response that failed to parse, which makes this a
    /// diagnostic aid when a peer sends an unexpected encoding. When an
    /// attribute list spans continuation responses and fits the client's
    /// reassembly buffer, the slice is the reassembled PDU; a streamed
    /// multi-record Service Search Attribute response retains the current
    /// record region instead. The slice is cleared when the next response
    /// arrives or the SDP channel closes, and it is `None` when the connection
    /// has no SDP client.
    pub fn sdp_last_response(&self, handle: ConnHandle) -> Option<&[u8]> {
        self.sdp.client_response(handle)
    }

    /// Returns the SDP server configuration error, if the service registry is
    /// invalid.
    pub const fn sdp_config_error(&self) -> Option<SdpError> {
        self.sdp.config_error()
    }
}
