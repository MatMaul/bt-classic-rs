//! Bounded access to the MAP bMessage envelope.
//!
//! MAP transfers a message as a bMessage document containing an envelope,
//! an optional vCard, and the message body between `BEGIN:MSG` and `END:MSG`.
//! This module provides borrowed accessors for the envelope fields and the
//! body sections. It never allocates and never panics on malformed input.

use crate::xml;

/// A borrowed bMessage document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BMessage<'a> {
    data: &'a [u8],
}

impl<'a> BMessage<'a> {
    /// Wraps a bMessage body.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Returns the bMessage version.
    #[must_use]
    pub fn version(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"VERSION")
    }

    /// Returns the message status, for example `READ` or `UNREAD`.
    #[must_use]
    pub fn status(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"STATUS")
    }

    /// Returns the message type, for example `SMS_GSM`.
    #[must_use]
    pub fn message_type(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"TYPE")
    }

    /// Returns the folder name.
    #[must_use]
    pub fn folder(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"FOLDER")
    }

    /// Returns the originator address.
    #[must_use]
    pub fn originator(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"ORIGINATOR")
    }

    /// Returns the recipient address.
    #[must_use]
    pub fn recipient(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"RECIPIENT")
    }

    /// Returns the subject.
    #[must_use]
    pub fn subject(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"SUBJECT")
    }

    /// Returns the timestamp.
    #[must_use]
    pub fn datetime(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"DATETIME")
    }

    /// Returns the priority.
    #[must_use]
    pub fn priority(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"PRIORITY")
    }

    /// Returns the read flag.
    #[must_use]
    pub fn read(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"READ")
    }

    /// Returns the sent flag.
    #[must_use]
    pub fn sent(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"SENT")
    }

    /// Returns the protected flag.
    #[must_use]
    pub fn protected(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"PROTECTED")
    }

    /// Returns the reply-to address.
    #[must_use]
    pub fn reply_to(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"REPLYTO")
    }

    /// Returns the conversation identifier.
    #[must_use]
    pub fn conversation_id(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"CONVERSATION_ID")
    }

    /// Returns the conversation name.
    #[must_use]
    pub fn conversation_name(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"CONVERSATION_NAME")
    }

    /// Returns the direction.
    #[must_use]
    pub fn direction(&self) -> Option<&'a [u8]> {
        xml::line_value(self.data, b"DIRECTION")
    }

    /// Returns the vCard section, including its `BEGIN:VCARD` and `END:VCARD`
    /// markers.
    #[must_use]
    pub fn vcard(&self) -> Option<&'a [u8]> {
        let start = xml::find(self.data, b"BEGIN:VCARD")?;
        let end = xml::find(&self.data[start..], b"END:VCARD")?;
        Some(&self.data[start..start + end + b"END:VCARD".len()])
    }

    /// Returns the message body between `BEGIN:MSG` and `END:MSG`, excluding
    /// the markers themselves.
    #[must_use]
    pub fn message(&self) -> Option<&'a [u8]> {
        xml::section(self.data, b"MSG")
    }

    /// Returns whether the document starts with `BEGIN:BMSG`.
    #[must_use]
    pub fn is_bmessage(&self) -> bool {
        self.data
            .split(|byte| *byte == b'\n')
            .next()
            .is_some_and(|line| {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                xml::eq_ignore_ascii_case(line, b"BEGIN:BMSG")
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"BEGIN:BMSG\r\n\
VERSION:1.0\r\n\
STATUS:UNREAD\r\n\
TYPE:SMS_GSM\r\n\
FOLDER:telecom/msg/inbox\r\n\
ORIGINATOR:12345\r\n\
RECIPIENT:67890\r\n\
SUBJECT:Hello\r\n\
DATETIME:20260101T120000\r\n\
PRIORITY:no\r\n\
READ:no\r\n\
SENT:no\r\n\
PROTECTED:no\r\n\
BEGIN:VCARD\r\n\
VERSION:2.1\r\n\
N:Alice\r\n\
TEL:12345\r\n\
END:VCARD\r\n\
BEGIN:MSG\r\n\
Hello from MAP\r\n\
END:MSG\r\n\
END:BMSG\r\n";

    #[test]
    fn parses_envelope_and_body() {
        let message = BMessage::new(MESSAGE);
        assert!(message.is_bmessage());
        assert_eq!(message.version(), Some(&b"1.0"[..]));
        assert_eq!(message.status(), Some(&b"UNREAD"[..]));
        assert_eq!(message.message_type(), Some(&b"SMS_GSM"[..]));
        assert_eq!(message.folder(), Some(&b"telecom/msg/inbox"[..]));
        assert_eq!(message.originator(), Some(&b"12345"[..]));
        assert_eq!(message.recipient(), Some(&b"67890"[..]));
        assert_eq!(message.subject(), Some(&b"Hello"[..]));
        assert_eq!(message.message(), Some(&b"Hello from MAP\r\n"[..]));
        let vcard = message.vcard().unwrap();
        assert!(vcard.starts_with(b"BEGIN:VCARD"));
        assert!(vcard.ends_with(b"END:VCARD"));
    }

    #[test]
    fn malformed_input_yields_none() {
        for document in [&b""[..], b"BEGIN:BMSG", b"BEGIN:MSG\r\n", b"garbage"] {
            let message = BMessage::new(document);
            assert!(message.message().is_none());
            assert!(message.version().is_none());
        }
    }
}
