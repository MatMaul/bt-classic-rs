//! Bounded parsing of the MAP event-report XML document.
//!
//! An MNS event report is an XML document whose `<event>` element carries the
//! event type and optional handle, folder, subject, and participant fields.
//! The parser is a bounded tag walker and never allocates.

use crate::xml;

/// A borrowed MAP event-report document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventReport<'a> {
    data: &'a [u8],
}

impl<'a> EventReport<'a> {
    /// Wraps an event-report body.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Returns the first `<event>` element, if present.
    #[must_use]
    pub fn event(self) -> Option<Event<'a>> {
        let start = xml::find_start_tag(self.data, b"<event")?;
        let after = &self.data[start + b"<event".len()..];
        let end = xml::attribute_end(after)?;
        Some(Event {
            attributes: &after[..end],
        })
    }
}

/// One `<event>` element in an event report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event<'a> {
    attributes: &'a [u8],
}

impl<'a> Event<'a> {
    /// Returns the value of one attribute, or an empty slice when absent.
    #[must_use]
    pub fn attribute(&self, name: &[u8]) -> &'a [u8] {
        xml::attribute(self.attributes, name).unwrap_or(&[])
    }

    /// Returns the raw event type.
    #[must_use]
    pub fn event_type(&self) -> &'a [u8] {
        self.attribute(b"type")
    }

    /// Returns the decoded event type, when recognized.
    #[must_use]
    pub fn kind(&self) -> Option<EventType> {
        EventType::from_bytes(self.event_type())
    }

    /// Returns the message handle.
    #[must_use]
    pub fn handle(&self) -> &'a [u8] {
        self.attribute(b"handle")
    }

    /// Returns the containing folder.
    #[must_use]
    pub fn folder(&self) -> &'a [u8] {
        self.attribute(b"folder")
    }

    /// Returns the previous folder for a `MessageShift` event.
    #[must_use]
    pub fn old_folder(&self) -> &'a [u8] {
        self.attribute(b"old_folder")
    }

    /// Returns the message type.
    #[must_use]
    pub fn message_type(&self) -> &'a [u8] {
        self.attribute(b"msg_type")
    }

    /// Returns the timestamp.
    #[must_use]
    pub fn datetime(&self) -> &'a [u8] {
        self.attribute(b"datetime")
    }

    /// Returns the subject.
    #[must_use]
    pub fn subject(&self) -> &'a [u8] {
        self.attribute(b"subject")
    }

    /// Returns the sender name.
    #[must_use]
    pub fn sender_name(&self) -> &'a [u8] {
        self.attribute(b"sender_name")
    }

    /// Returns the priority.
    #[must_use]
    pub fn priority(&self) -> &'a [u8] {
        self.attribute(b"priority")
    }

    /// Returns the conversation identifier.
    #[must_use]
    pub fn conversation_id(&self) -> &'a [u8] {
        self.attribute(b"conversation_id")
    }

    /// Returns the conversation name.
    #[must_use]
    pub fn conversation_name(&self) -> &'a [u8] {
        self.attribute(b"conversation_name")
    }

    /// Returns the presence availability.
    #[must_use]
    pub fn presence_availability(&self) -> &'a [u8] {
        self.attribute(b"presence_availability")
    }

    /// Returns the chat state.
    #[must_use]
    pub fn chat_state(&self) -> &'a [u8] {
        self.attribute(b"chat_state")
    }
}

/// A MAP event-report type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum EventType {
    /// A new message arrived.
    NewMessage,
    /// A message was delivered successfully.
    DeliverySuccess,
    /// A message was sent successfully.
    SendingSuccess,
    /// Message delivery failed.
    DeliveryFailure,
    /// Sending a message failed.
    SendingFailure,
    /// The mailbox is full.
    MemoryFull,
    /// The mailbox has free space again.
    MemoryAvailable,
    /// A message was deleted.
    MessageDeleted,
    /// A message moved between folders.
    MessageShift,
    /// A message's read status changed.
    ReadStatusChanged,
    /// A conversation changed.
    ConversationChanged,
    /// A participant's presence changed.
    ParticipantPresenceChanged,
    /// A participant's chat state changed.
    ParticipantChatStateChanged,
    /// A message's extended data changed.
    MessageExtendedDataChanged,
    /// A message was removed.
    MessageRemoved,
}

impl EventType {
    /// Decodes an event type name, ignoring ASCII case.
    #[must_use]
    pub fn from_bytes(value: &[u8]) -> Option<Self> {
        let matches = |name: &[u8]| xml::eq_ignore_ascii_case(value, name);
        if matches(b"NewMessage") {
            Some(Self::NewMessage)
        } else if matches(b"DeliverySuccess") {
            Some(Self::DeliverySuccess)
        } else if matches(b"SendingSuccess") {
            Some(Self::SendingSuccess)
        } else if matches(b"DeliveryFailure") {
            Some(Self::DeliveryFailure)
        } else if matches(b"SendingFailure") {
            Some(Self::SendingFailure)
        } else if matches(b"MemoryFull") {
            Some(Self::MemoryFull)
        } else if matches(b"MemoryAvailable") {
            Some(Self::MemoryAvailable)
        } else if matches(b"MessageDeleted") {
            Some(Self::MessageDeleted)
        } else if matches(b"MessageShift") {
            Some(Self::MessageShift)
        } else if matches(b"ReadStatusChanged") {
            Some(Self::ReadStatusChanged)
        } else if matches(b"ConversationChanged") {
            Some(Self::ConversationChanged)
        } else if matches(b"ParticipantPresenceChanged") {
            Some(Self::ParticipantPresenceChanged)
        } else if matches(b"ParticipantChatStateChanged") {
            Some(Self::ParticipantChatStateChanged)
        } else if matches(b"MessageExtendedDataChanged") {
            Some(Self::MessageExtendedDataChanged)
        } else if matches(b"MessageRemoved") {
            Some(Self::MessageRemoved)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_event_report() {
        let document = br#"<?xml version="1.0"?>
<MAP-event-report version="1.0">
<event type="NewMessage" handle="42" folder="telecom/msg/inbox" subject="Hello" sender_name="Alice"/>
</MAP-event-report>"#;
        let event = EventReport::new(document).event().unwrap();
        assert_eq!(event.kind(), Some(EventType::NewMessage));
        assert_eq!(event.event_type(), b"NewMessage");
        assert_eq!(event.handle(), b"42");
        assert_eq!(event.folder(), b"telecom/msg/inbox");
        assert_eq!(event.subject(), b"Hello");
    }

    #[test]
    fn parses_message_shift() {
        let document = b"<event type='MessageShift' old_folder='inbox' folder='sent' handle='7'/>";
        let event = EventReport::new(document).event().unwrap();
        assert_eq!(event.kind(), Some(EventType::MessageShift));
        assert_eq!(event.old_folder(), b"inbox");
        assert_eq!(event.folder(), b"sent");
    }

    #[test]
    fn malformed_input_yields_no_panic() {
        for document in [&b""[..], b"<event", b"<event type=", b"<event type=\"x"] {
            assert!(EventReport::new(document).event().is_none());
        }
    }
}
