use super::*;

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
    /// Opens the SDP L2CAP channel to `handle`.
    ///
    /// The channel is reported as [`Event::L2capChannelOpened`] and SDP
    /// requests may be issued once it is open.
    pub fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        if self.sdp.has_client(handle) {
            return Err(Error::WouldBlock);
        }
        let cid = self.l2cap.connect(handle, SDP_PSM, now)?;
        if let Err(error) = self.sdp.start_connect(handle, cid) {
            if let Ok(effects) = self.l2cap.disconnect(cid, now) {
                self.push_l2cap_effects(effects);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Issues a service search request.
    pub fn sdp_search(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        max_records: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self
            .sdp
            .prepare_search(handle, pattern, max_records, self.now)?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Issues a service attribute request.
    pub fn sdp_get_attributes(
        &mut self,
        handle: ConnHandle,
        record_handle: u32,
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self.sdp.prepare_get_attributes(
            handle,
            record_handle,
            attributes,
            max_bytes,
            self.now,
        )?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Issues a combined service search and attribute request.
    pub fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self
            .sdp
            .prepare_search_attributes(handle, pattern, attributes, max_bytes, self.now)?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Continues an SDP transaction after [`Event::SdpMore`].
    pub fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.require_ready()?;
        let cid = match self.sdp.prepare_continue(handle, self.now) {
            Ok(cid) => cid,
            Err(Error::Timeout) => {
                self.push_event(EventMeta::SdpError {
                    handle,
                    error: SdpError::Timeout,
                });
                return Err(Error::Timeout);
            }
            Err(error) => return Err(error),
        };
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Closes the SDP channel for `handle`.
    pub fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self.sdp.client_cid(handle).ok_or(Error::NotFound)?;
        let effects = self.l2cap.disconnect(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Sends a raw SDP PDU and reports the response with
    /// [`Event::SdpRawResponse`].
    pub fn sdp_send_raw_pdu(&mut self, handle: ConnHandle, pdu: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self.sdp.prepare_raw(handle, pdu, self.now)?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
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
    /// attribute list spans continuation responses, the slice is the
    /// reassembled PDU rather than the last fragment. The slice is cleared
    /// when the next response arrives or the SDP channel closes, and it is
    /// `None` when the connection has no SDP client.
    pub fn sdp_last_response(&self, handle: ConnHandle) -> Option<&[u8]> {
        self.sdp.client_response(handle)
    }

    /// Returns the SDP server configuration error, if the service registry is
    /// invalid.
    pub const fn sdp_config_error(&self) -> Option<SdpError> {
        self.sdp.config_error()
    }
}
