//! Bounded parsers for MAP message and folder listings.
//!
//! A message listing is an XML document whose `<msg>` elements carry the
//! attributes selected by the request's `ParameterMask`. A folder listing uses
//! `<folder>` elements. Both parsers are bounded tag walkers: they never
//! allocate and never panic on malformed input.

use crate::xml;

/// A borrowed MAP message-listing document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageListing<'a> {
    data: &'a [u8],
}

impl<'a> MessageListing<'a> {
    /// Wraps a message-listing body.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Iterates over the `<msg>` elements.
    #[must_use]
    pub const fn messages(self) -> Messages<'a> {
        Messages {
            rest: self.data,
            done: false,
        }
    }
}

/// One `<msg>` entry in a message listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message<'a> {
    attributes: &'a [u8],
}

impl<'a> Message<'a> {
    /// Returns the value of one attribute, or an empty slice when absent.
    #[must_use]
    pub fn attribute(&self, name: &[u8]) -> &'a [u8] {
        xml::attribute(self.attributes, name).unwrap_or(&[])
    }

    /// Returns the message handle.
    #[must_use]
    pub fn handle(&self) -> &'a [u8] {
        self.attribute(b"handle")
    }

    /// Returns the subject.
    #[must_use]
    pub fn subject(&self) -> &'a [u8] {
        self.attribute(b"subject")
    }

    /// Returns the timestamp.
    #[must_use]
    pub fn datetime(&self) -> &'a [u8] {
        self.attribute(b"datetime")
    }

    /// Returns the sender name.
    #[must_use]
    pub fn sender_name(&self) -> &'a [u8] {
        self.attribute(b"sender_name")
    }

    /// Returns the sender address.
    #[must_use]
    pub fn sender_addressing(&self) -> &'a [u8] {
        self.attribute(b"sender_addressing")
    }

    /// Returns the recipient name.
    #[must_use]
    pub fn recipient_name(&self) -> &'a [u8] {
        self.attribute(b"recipient_name")
    }

    /// Returns the recipient address.
    #[must_use]
    pub fn recipient_addressing(&self) -> &'a [u8] {
        self.attribute(b"recipient_addressing")
    }

    /// Returns the message type.
    #[must_use]
    pub fn message_type(&self) -> &'a [u8] {
        self.attribute(b"type")
    }

    /// Returns the encoded message size.
    #[must_use]
    pub fn size(&self) -> &'a [u8] {
        self.attribute(b"size")
    }

    /// Returns the reception status.
    #[must_use]
    pub fn reception_status(&self) -> &'a [u8] {
        self.attribute(b"reception_status")
    }

    /// Returns the message text summary.
    #[must_use]
    pub fn text(&self) -> &'a [u8] {
        self.attribute(b"text")
    }

    /// Returns the attachment size.
    #[must_use]
    pub fn attachment_size(&self) -> &'a [u8] {
        self.attribute(b"attachment_size")
    }

    /// Returns the priority.
    #[must_use]
    pub fn priority(&self) -> &'a [u8] {
        self.attribute(b"priority")
    }

    /// Returns the read flag.
    #[must_use]
    pub fn read(&self) -> &'a [u8] {
        self.attribute(b"read")
    }

    /// Returns the sent flag.
    #[must_use]
    pub fn sent(&self) -> &'a [u8] {
        self.attribute(b"sent")
    }

    /// Returns the protected flag.
    #[must_use]
    pub fn protected(&self) -> &'a [u8] {
        self.attribute(b"protected")
    }

    /// Returns the reply-to address.
    #[must_use]
    pub fn reply_to_addressing(&self) -> &'a [u8] {
        self.attribute(b"replyto_addressing")
    }

    /// Returns the delivery status.
    #[must_use]
    pub fn delivery_status(&self) -> &'a [u8] {
        self.attribute(b"delivery_status")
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

    /// Returns the message direction.
    #[must_use]
    pub fn direction(&self) -> &'a [u8] {
        self.attribute(b"direction")
    }

    /// Returns the attachment MIME type.
    #[must_use]
    pub fn attachment_mime(&self) -> &'a [u8] {
        self.attribute(b"attachment_mime")
    }
}

/// An iterator over the `<msg>` elements of a message listing.
#[derive(Clone, Copy, Debug)]
pub struct Messages<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> Iterator for Messages<'a> {
    type Item = Message<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let start = xml::find_start_tag(self.rest, b"<msg")?;
            let after = &self.rest[start + b"<msg".len()..];
            let end = xml::attribute_end(after)?;
            let attributes = &after[..end];
            self.rest = &after[end..];
            self.rest = match self.rest.first() {
                Some(b'>') => &self.rest[1..],
                _ => self.rest,
            };
            let handle = xml::attribute(attributes, b"handle").unwrap_or(&[]);
            if handle.is_empty() {
                continue;
            }
            return Some(Message { attributes });
        }
    }
}

/// A borrowed MAP folder-listing document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FolderListing<'a> {
    data: &'a [u8],
}

impl<'a> FolderListing<'a> {
    /// Wraps a folder-listing body.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Iterates over the `<folder>` elements.
    #[must_use]
    pub const fn folders(self) -> Folders<'a> {
        Folders {
            rest: self.data,
            done: false,
        }
    }
}

/// One `<folder>` entry in a folder listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FolderEntry<'a> {
    attributes: &'a [u8],
}

impl<'a> FolderEntry<'a> {
    /// Returns the folder name.
    #[must_use]
    pub fn name(&self) -> &'a [u8] {
        xml::attribute(self.attributes, b"name").unwrap_or(&[])
    }
}

/// An iterator over the `<folder>` elements of a folder listing.
#[derive(Clone, Copy, Debug)]
pub struct Folders<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> Iterator for Folders<'a> {
    type Item = FolderEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        loop {
            let start = xml::find_start_tag(self.rest, b"<folder")?;
            let after = &self.rest[start + b"<folder".len()..];
            let end = xml::attribute_end(after)?;
            let attributes = &after[..end];
            self.rest = &after[end..];
            self.rest = match self.rest.first() {
                Some(b'>') => &self.rest[1..],
                _ => self.rest,
            };
            let name = xml::attribute(attributes, b"name").unwrap_or(&[]);
            if name.is_empty() {
                continue;
            }
            return Some(FolderEntry { attributes });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTING: &[u8] = br#"<?xml version="1.0"?>
<MAP-msg-listing version="1.0">
<msg handle="42" subject="Hello" datetime="20260101T120000" sender_name="Alice" read="no"/>
<msg handle="43" subject="World" sender_name="Bob &amp; Co" read="yes"/>
</MAP-msg-listing>"#;

    const FOLDERS: &[u8] = br#"<?xml version="1.0"?>
<folder-listing version="1.0">
<folder name="inbox"/><folder name='sent'></folder><folder name=""/>
</folder-listing>"#;

    #[test]
    fn parses_messages() {
        let messages: std::vec::Vec<_> = MessageListing::new(LISTING).messages().collect();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0].handle(), b"42");
        assert_eq!(messages[0].subject(), b"Hello");
        assert_eq!(messages[0].sender_name(), b"Alice");
        assert_eq!(messages[0].read(), b"no");
        assert_eq!(messages[1].handle(), b"43");
        assert_eq!(messages[1].sender_name(), b"Bob &amp; Co");
    }

    #[test]
    fn parses_folders() {
        let folders: std::vec::Vec<_> = FolderListing::new(FOLDERS).folders().collect();
        assert_eq!(folders.len(), 2);
        assert_eq!(folders[0].name(), b"inbox");
        assert_eq!(folders[1].name(), b"sent");
    }

    #[test]
    fn malformed_input_yields_no_panic() {
        for document in [
            &b""[..],
            b"<msg",
            b"<msg handle=",
            b"<msg handle=\"unterminated",
            b"<MAP-msg-listing></MAP-msg-listing>",
        ] {
            assert_eq!(MessageListing::new(document).messages().count(), 0);
        }
    }
}
