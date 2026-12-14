//! Capture-aware L2CAP action application for two-stack harnesses.
//!
//! The HID and OBEX tests record PDUs before they reach the simulated ACL link,
//! so they cannot use [`bt_classic_core::PendingActions`]. This queue applies
//! one facade action immediately, remembers sends that returned
//! [`Error::WouldBlock`], and retries connect attempts.
#![allow(dead_code)]

use std::collections::VecDeque;

use bt_classic_core::{ChannelId, DefaultHost, L2capAction, L2capChannelParams, Psm};
use bt_core::{ConnHandle, Error, Instant};

/// Deferred L2CAP sends and connect attempts for one side of a harness.
#[derive(Default)]
pub struct ActionQueue {
    sends: VecDeque<(ChannelId, Vec<u8>)>,
    connects: VecDeque<(ConnHandle, Psm, L2capChannelParams)>,
}

impl ActionQueue {
    /// Applies one facade action. Returns whether the facade produced work.
    pub fn apply(
        &mut self,
        stack: &mut DefaultHost,
        now: Instant,
        action: L2capAction<'_>,
    ) -> bool {
        match action {
            L2capAction::SdpConnect { handle } => {
                stack.sdp_connect(now, handle).unwrap();
            }
            L2capAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => {
                stack
                    .sdp_search_attributes(handle, pattern, attributes, max_bytes)
                    .unwrap();
            }
            L2capAction::SdpContinue { handle } => {
                stack.sdp_continue(handle).unwrap();
            }
            L2capAction::SdpDisconnect { handle } => {
                let _ = stack.sdp_disconnect(handle);
            }
            L2capAction::Connect {
                handle,
                psm,
                params,
            } => {
                let psm = Psm::new(psm).expect("facade emitted an invalid PSM");
                if stack.l2cap_connect_with_params(now, handle, psm, params)
                    == Err(Error::WouldBlock)
                {
                    self.connects.push_back((handle, psm, params));
                }
            }
            L2capAction::Accept { cid, params } => {
                stack.l2cap_accept_with_params(cid, params).unwrap();
            }
            L2capAction::Reject { cid, result } => {
                stack.l2cap_reject(cid, result).unwrap();
            }
            L2capAction::Send { cid, data } => {
                self.sends.push_back((cid, data.to_vec()));
            }
            L2capAction::Disconnect { cid } => {
                let _ = stack.l2cap_disconnect(cid);
            }
        }
        true
    }

    /// Retries every deferred connect that can make progress.
    pub fn retry_connects(&mut self, stack: &mut DefaultHost, now: Instant) {
        self.connects.retain(|(handle, psm, params)| {
            matches!(
                stack.l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(Error::WouldBlock)
            )
        });
    }

    /// Flushes queued sends to the stack. Returns whether anything was sent.
    ///
    /// `label` names the harness side in the panic message when the stack
    /// rejects a send for a reason other than `WouldBlock` or `NotFound`.
    pub fn flush(&mut self, stack: &mut DefaultHost, label: &str) -> bool {
        let mut progress = false;
        while let Some((cid, data)) = self.sends.front().cloned() {
            match stack.l2cap_send(cid, &data) {
                Ok(()) => {
                    self.sends.pop_front();
                    progress = true;
                }
                Err(Error::WouldBlock) => break,
                Err(Error::NotFound) => {
                    self.sends.pop_front();
                    progress = true;
                }
                Err(error) => panic!("{label} l2cap_send failed: {error:?}"),
            }
        }
        progress
    }
}
