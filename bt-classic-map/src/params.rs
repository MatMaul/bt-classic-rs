//! MAP application-parameter encoding and decoding.
//!
//! MAP carries request and response options in the OBEX
//! `ApplicationParameters` header. Each parameter is a one-octet tag, a
//! one-octet length, and the value. This module provides a fixed-size typed
//! representation, a writer, and a bounded parser. Unknown tags are ignored.

use bt_classic_core::wire::{Reader, Writer};
use bt_classic_obex::{Bytes, MAX_APPLICATION_PARAMETERS};

use crate::Error;
use crate::profile::{
    Charset, ChatState, ConversationParameterMask, FilterMessageType, FractionDeliver,
    FractionRequest, ModifyText, NotificationFilterMask, NotificationStatus, ParameterMask,
    PresenceAvailability, Priority, ReadStatus, StatusIndicator, SupportedFeatures,
};

/// Maximum bytes retained from a MAP variable-length string parameter.
pub const MAX_STRING: usize = 255;
/// Maximum bytes retained from a MAP identifier parameter.
pub const MAX_IDENTIFIER: usize = 32;

/// MAP application-parameter tags.
pub mod tag {
    /// `MaxListCount`.
    pub const MAX_LIST_COUNT: u8 = 0x01;
    /// `ListStartOffset`.
    pub const LIST_START_OFFSET: u8 = 0x02;
    /// `FilterMessageType`.
    pub const FILTER_MESSAGE_TYPE: u8 = 0x03;
    /// `FilterPeriodBegin`.
    pub const FILTER_PERIOD_BEGIN: u8 = 0x04;
    /// `FilterPeriodEnd`.
    pub const FILTER_PERIOD_END: u8 = 0x05;
    /// `FilterReadStatus`.
    pub const FILTER_READ_STATUS: u8 = 0x06;
    /// `FilterRecipient`.
    pub const FILTER_RECIPIENT: u8 = 0x07;
    /// `FilterOriginator`.
    pub const FILTER_ORIGINATOR: u8 = 0x08;
    /// `FilterPriority`.
    pub const FILTER_PRIORITY: u8 = 0x09;
    /// `Attachment`.
    pub const ATTACHMENT: u8 = 0x0a;
    /// `Transparent`.
    pub const TRANSPARENT: u8 = 0x0b;
    /// `Retry`.
    pub const RETRY: u8 = 0x0c;
    /// `NewMessage`.
    pub const NEW_MESSAGE: u8 = 0x0d;
    /// `NotificationStatus`.
    pub const NOTIFICATION_STATUS: u8 = 0x0e;
    /// `MASInstanceID`.
    pub const MAS_INSTANCE_ID: u8 = 0x0f;
    /// `ParameterMask`.
    pub const PARAMETER_MASK: u8 = 0x10;
    /// `FolderListingSize`.
    pub const FOLDER_LISTING_SIZE: u8 = 0x11;
    /// `MessagesListingSize`.
    pub const MESSAGES_LISTING_SIZE: u8 = 0x12;
    /// `SubjectLength`.
    pub const SUBJECT_LENGTH: u8 = 0x13;
    /// `Charset`.
    pub const CHARSET: u8 = 0x14;
    /// `FractionRequest`.
    pub const FRACTION_REQUEST: u8 = 0x15;
    /// `FractionDeliver`.
    pub const FRACTION_DELIVER: u8 = 0x16;
    /// `StatusIndicator`.
    pub const STATUS_INDICATOR: u8 = 0x17;
    /// `StatusValue`.
    pub const STATUS_VALUE: u8 = 0x18;
    /// `MSETime`.
    pub const MSE_TIME: u8 = 0x19;
    /// `DatabaseIdentifier`.
    pub const DATABASE_IDENTIFIER: u8 = 0x1a;
    /// `ConversationListingVersionCounter`.
    pub const CONVERSATION_LISTING_VERSION_COUNTER: u8 = 0x1b;
    /// `PresenceAvailability`.
    pub const PRESENCE_AVAILABILITY: u8 = 0x1c;
    /// `PresenceText`.
    pub const PRESENCE_TEXT: u8 = 0x1d;
    /// `LastActivity`.
    pub const LAST_ACTIVITY: u8 = 0x1e;
    /// `FilterLastActivityBegin`.
    pub const FILTER_LAST_ACTIVITY_BEGIN: u8 = 0x1f;
    /// `FilterLastActivityEnd`.
    pub const FILTER_LAST_ACTIVITY_END: u8 = 0x20;
    /// `ChatState`.
    pub const CHAT_STATE: u8 = 0x21;
    /// `ConversationId`.
    pub const CONVERSATION_ID: u8 = 0x22;
    /// `FolderVersionCounter`.
    pub const FOLDER_VERSION_COUNTER: u8 = 0x23;
    /// `FilterMessageHandle`.
    pub const FILTER_MESSAGE_HANDLE: u8 = 0x24;
    /// `NotificationFilterMask`.
    pub const NOTIFICATION_FILTER_MASK: u8 = 0x25;
    /// `ConversationParameterMask`.
    pub const CONVERSATION_PARAMETER_MASK: u8 = 0x26;
    /// `OwnerUci`.
    pub const OWNER_UCI: u8 = 0x27;
    /// `ExtendedData`.
    pub const EXTENDED_DATA: u8 = 0x28;
    /// `MAPSupportedFeatures`.
    pub const MAP_SUPPORTED_FEATURES: u8 = 0x29;
    /// `MessageHandle`.
    pub const MESSAGE_HANDLE: u8 = 0x2a;
    /// `ModifyText`.
    pub const MODIFY_TEXT: u8 = 0x2b;
}

/// A decoded MAP `ApplicationParameters` header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ApplicationParameters {
    /// `MaxListCount`.
    pub max_list_count: Option<u16>,
    /// `ListStartOffset`.
    pub list_start_offset: Option<u16>,
    /// `FilterMessageType`.
    pub filter_message_type: Option<FilterMessageType>,
    /// `FilterPeriodBegin`.
    pub filter_period_begin: Option<Bytes<MAX_STRING>>,
    /// `FilterPeriodEnd`.
    pub filter_period_end: Option<Bytes<MAX_STRING>>,
    /// `FilterReadStatus`.
    pub filter_read_status: Option<ReadStatus>,
    /// `FilterRecipient`.
    pub filter_recipient: Option<Bytes<MAX_STRING>>,
    /// `FilterOriginator`.
    pub filter_originator: Option<Bytes<MAX_STRING>>,
    /// `FilterPriority`.
    pub filter_priority: Option<Priority>,
    /// `Attachment`.
    pub attachment: Option<bool>,
    /// `Transparent`.
    pub transparent: Option<bool>,
    /// `Retry`.
    pub retry: Option<bool>,
    /// `NewMessage`.
    pub new_message: Option<bool>,
    /// `NotificationStatus`.
    pub notification_status: Option<NotificationStatus>,
    /// `MASInstanceID`.
    pub mas_instance_id: Option<u8>,
    /// `ParameterMask`.
    pub parameter_mask: Option<ParameterMask>,
    /// `FolderListingSize`.
    pub folder_listing_size: Option<u16>,
    /// `MessagesListingSize`.
    pub messages_listing_size: Option<u16>,
    /// `SubjectLength`.
    pub subject_length: Option<u8>,
    /// `Charset`.
    pub charset: Option<Charset>,
    /// `FractionRequest`.
    pub fraction_request: Option<FractionRequest>,
    /// `FractionDeliver`.
    pub fraction_deliver: Option<FractionDeliver>,
    /// `StatusIndicator`.
    pub status_indicator: Option<StatusIndicator>,
    /// `StatusValue`.
    pub status_value: Option<bool>,
    /// `MSETime`.
    pub mse_time: Option<Bytes<MAX_STRING>>,
    /// `DatabaseIdentifier`.
    pub database_identifier: Option<Bytes<MAX_IDENTIFIER>>,
    /// `ConversationListingVersionCounter`.
    pub conversation_listing_version_counter: Option<Bytes<MAX_IDENTIFIER>>,
    /// `PresenceAvailability`.
    pub presence_availability: Option<PresenceAvailability>,
    /// `PresenceText`.
    pub presence_text: Option<Bytes<MAX_STRING>>,
    /// `LastActivity`.
    pub last_activity: Option<Bytes<MAX_STRING>>,
    /// `FilterLastActivityBegin`.
    pub filter_last_activity_begin: Option<Bytes<MAX_STRING>>,
    /// `FilterLastActivityEnd`.
    pub filter_last_activity_end: Option<Bytes<MAX_STRING>>,
    /// `ChatState`.
    pub chat_state: Option<ChatState>,
    /// `ConversationId`.
    pub conversation_id: Option<Bytes<MAX_IDENTIFIER>>,
    /// `FolderVersionCounter`.
    pub folder_version_counter: Option<Bytes<MAX_IDENTIFIER>>,
    /// `FilterMessageHandle`.
    pub filter_message_handle: Option<Bytes<MAX_IDENTIFIER>>,
    /// `NotificationFilterMask`.
    pub notification_filter_mask: Option<NotificationFilterMask>,
    /// `ConversationParameterMask`.
    pub conversation_parameter_mask: Option<ConversationParameterMask>,
    /// `OwnerUci`.
    pub owner_uci: Option<Bytes<MAX_STRING>>,
    /// `ExtendedData`.
    pub extended_data: Option<Bytes<MAX_STRING>>,
    /// `MAPSupportedFeatures`.
    pub supported_features: Option<SupportedFeatures>,
    /// `MessageHandle`.
    pub message_handle: Option<Bytes<MAX_IDENTIFIER>>,
    /// `ModifyText`.
    pub modify_text: Option<ModifyText>,
}

impl ApplicationParameters {
    /// Creates an empty parameter list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_list_count: None,
            list_start_offset: None,
            filter_message_type: None,
            filter_period_begin: None,
            filter_period_end: None,
            filter_read_status: None,
            filter_recipient: None,
            filter_originator: None,
            filter_priority: None,
            attachment: None,
            transparent: None,
            retry: None,
            new_message: None,
            notification_status: None,
            mas_instance_id: None,
            parameter_mask: None,
            folder_listing_size: None,
            messages_listing_size: None,
            subject_length: None,
            charset: None,
            fraction_request: None,
            fraction_deliver: None,
            status_indicator: None,
            status_value: None,
            mse_time: None,
            database_identifier: None,
            conversation_listing_version_counter: None,
            presence_availability: None,
            presence_text: None,
            last_activity: None,
            filter_last_activity_begin: None,
            filter_last_activity_end: None,
            chat_state: None,
            conversation_id: None,
            folder_version_counter: None,
            filter_message_handle: None,
            notification_filter_mask: None,
            conversation_parameter_mask: None,
            owner_uci: None,
            extended_data: None,
            supported_features: None,
            message_handle: None,
            modify_text: None,
        }
    }

    /// Creates a notification-registration parameter list.
    #[must_use]
    pub const fn notification_registration(status: NotificationStatus) -> Self {
        let mut parameters = Self::new();
        parameters.notification_status = Some(status);
        parameters
    }

    /// Creates a message-status update for `message`.
    #[must_use]
    pub const fn message_status(
        message: Bytes<MAX_IDENTIFIER>,
        indicator: StatusIndicator,
        value: bool,
    ) -> Self {
        let mut parameters = Self::new();
        parameters.message_handle = Some(message);
        parameters.status_indicator = Some(indicator);
        parameters.status_value = Some(value);
        parameters
    }

    /// Encodes the parameters into `out`.
    ///
    /// Returns the number of bytes written. The list is bounded by the
    /// application-parameter header limit.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let limit = out.len().min(MAX_APPLICATION_PARAMETERS);
        let mut writer = Writer::new(&mut out[..limit]);
        if let Some(value) = self.max_list_count {
            put_u16(&mut writer, tag::MAX_LIST_COUNT, value)?;
        }
        if let Some(value) = self.list_start_offset {
            put_u16(&mut writer, tag::LIST_START_OFFSET, value)?;
        }
        if let Some(value) = self.filter_message_type {
            put_u8(&mut writer, tag::FILTER_MESSAGE_TYPE, value.bits())?;
        }
        if let Some(value) = self.filter_period_begin {
            put_bytes(&mut writer, tag::FILTER_PERIOD_BEGIN, value.as_slice())?;
        }
        if let Some(value) = self.filter_period_end {
            put_bytes(&mut writer, tag::FILTER_PERIOD_END, value.as_slice())?;
        }
        if let Some(value) = self.filter_read_status {
            put_u8(&mut writer, tag::FILTER_READ_STATUS, value.as_raw())?;
        }
        if let Some(value) = self.filter_recipient {
            put_bytes(&mut writer, tag::FILTER_RECIPIENT, value.as_slice())?;
        }
        if let Some(value) = self.filter_originator {
            put_bytes(&mut writer, tag::FILTER_ORIGINATOR, value.as_slice())?;
        }
        if let Some(value) = self.filter_priority {
            put_u8(&mut writer, tag::FILTER_PRIORITY, value.as_raw())?;
        }
        if let Some(value) = self.attachment {
            put_u8(&mut writer, tag::ATTACHMENT, u8::from(value))?;
        }
        if let Some(value) = self.transparent {
            put_u8(&mut writer, tag::TRANSPARENT, u8::from(value))?;
        }
        if let Some(value) = self.retry {
            put_u8(&mut writer, tag::RETRY, u8::from(value))?;
        }
        if let Some(value) = self.new_message {
            put_u8(&mut writer, tag::NEW_MESSAGE, u8::from(value))?;
        }
        if let Some(value) = self.notification_status {
            put_u8(&mut writer, tag::NOTIFICATION_STATUS, value.as_raw())?;
        }
        if let Some(value) = self.mas_instance_id {
            put_u8(&mut writer, tag::MAS_INSTANCE_ID, value)?;
        }
        if let Some(value) = self.parameter_mask {
            put_u32(&mut writer, tag::PARAMETER_MASK, value.bits())?;
        }
        if let Some(value) = self.folder_listing_size {
            put_u16(&mut writer, tag::FOLDER_LISTING_SIZE, value)?;
        }
        if let Some(value) = self.messages_listing_size {
            put_u16(&mut writer, tag::MESSAGES_LISTING_SIZE, value)?;
        }
        if let Some(value) = self.subject_length {
            put_u8(&mut writer, tag::SUBJECT_LENGTH, value)?;
        }
        if let Some(value) = self.charset {
            put_u8(&mut writer, tag::CHARSET, value.as_raw())?;
        }
        if let Some(value) = self.fraction_request {
            put_u8(&mut writer, tag::FRACTION_REQUEST, value.as_raw())?;
        }
        if let Some(value) = self.fraction_deliver {
            put_u8(&mut writer, tag::FRACTION_DELIVER, value.as_raw())?;
        }
        if let Some(value) = self.status_indicator {
            put_u8(&mut writer, tag::STATUS_INDICATOR, value.as_raw())?;
        }
        if let Some(value) = self.status_value {
            put_u8(&mut writer, tag::STATUS_VALUE, u8::from(value))?;
        }
        if let Some(value) = self.mse_time {
            put_bytes(&mut writer, tag::MSE_TIME, value.as_slice())?;
        }
        if let Some(value) = self.database_identifier {
            put_bytes(&mut writer, tag::DATABASE_IDENTIFIER, value.as_slice())?;
        }
        if let Some(value) = self.conversation_listing_version_counter {
            put_bytes(
                &mut writer,
                tag::CONVERSATION_LISTING_VERSION_COUNTER,
                value.as_slice(),
            )?;
        }
        if let Some(value) = self.presence_availability {
            put_u8(&mut writer, tag::PRESENCE_AVAILABILITY, value.as_raw())?;
        }
        if let Some(value) = self.presence_text {
            put_bytes(&mut writer, tag::PRESENCE_TEXT, value.as_slice())?;
        }
        if let Some(value) = self.last_activity {
            put_bytes(&mut writer, tag::LAST_ACTIVITY, value.as_slice())?;
        }
        if let Some(value) = self.filter_last_activity_begin {
            put_bytes(
                &mut writer,
                tag::FILTER_LAST_ACTIVITY_BEGIN,
                value.as_slice(),
            )?;
        }
        if let Some(value) = self.filter_last_activity_end {
            put_bytes(&mut writer, tag::FILTER_LAST_ACTIVITY_END, value.as_slice())?;
        }
        if let Some(value) = self.chat_state {
            put_u8(&mut writer, tag::CHAT_STATE, value.as_raw())?;
        }
        if let Some(value) = self.conversation_id {
            put_bytes(&mut writer, tag::CONVERSATION_ID, value.as_slice())?;
        }
        if let Some(value) = self.folder_version_counter {
            put_bytes(&mut writer, tag::FOLDER_VERSION_COUNTER, value.as_slice())?;
        }
        if let Some(value) = self.filter_message_handle {
            put_bytes(&mut writer, tag::FILTER_MESSAGE_HANDLE, value.as_slice())?;
        }
        if let Some(value) = self.notification_filter_mask {
            put_u32(&mut writer, tag::NOTIFICATION_FILTER_MASK, value.bits())?;
        }
        if let Some(value) = self.conversation_parameter_mask {
            put_u32(&mut writer, tag::CONVERSATION_PARAMETER_MASK, value.bits())?;
        }
        if let Some(value) = self.owner_uci {
            put_bytes(&mut writer, tag::OWNER_UCI, value.as_slice())?;
        }
        if let Some(value) = self.extended_data {
            put_bytes(&mut writer, tag::EXTENDED_DATA, value.as_slice())?;
        }
        if let Some(value) = self.supported_features {
            put_u32(&mut writer, tag::MAP_SUPPORTED_FEATURES, value.bits())?;
        }
        if let Some(value) = self.message_handle {
            put_bytes(&mut writer, tag::MESSAGE_HANDLE, value.as_slice())?;
        }
        if let Some(value) = self.modify_text {
            put_u8(&mut writer, tag::MODIFY_TEXT, value.as_raw())?;
        }
        Ok(writer.written())
    }

    /// Parses an `ApplicationParameters` header.
    ///
    /// Unknown tags are skipped. A known tag with a wrong length is rejected
    /// because accepting it would silently misread the request.
    pub fn parse(data: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(data);
        let mut parameters = Self::new();
        while !reader.is_empty() {
            let tag = reader.u8().map_err(|_| Error::Malformed)?;
            let length = usize::from(reader.u8().map_err(|_| Error::Malformed)?);
            let value = reader.take(length).map_err(|_| Error::Malformed)?;
            match tag {
                tag::MAX_LIST_COUNT => {
                    parameters.max_list_count = Some(u16::from_be_bytes(two(value)?));
                }
                tag::LIST_START_OFFSET => {
                    parameters.list_start_offset = Some(u16::from_be_bytes(two(value)?));
                }
                tag::FILTER_MESSAGE_TYPE => {
                    parameters.filter_message_type =
                        Some(FilterMessageType::from_bits(one(value)?));
                }
                tag::FILTER_PERIOD_BEGIN => {
                    parameters.filter_period_begin = Some(bytes(value)?);
                }
                tag::FILTER_PERIOD_END => {
                    parameters.filter_period_end = Some(bytes(value)?);
                }
                tag::FILTER_READ_STATUS => {
                    parameters.filter_read_status =
                        Some(ReadStatus::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::FILTER_RECIPIENT => {
                    parameters.filter_recipient = Some(bytes(value)?);
                }
                tag::FILTER_ORIGINATOR => {
                    parameters.filter_originator = Some(bytes(value)?);
                }
                tag::FILTER_PRIORITY => {
                    parameters.filter_priority =
                        Some(Priority::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::ATTACHMENT => {
                    parameters.attachment = Some(one(value)? != 0);
                }
                tag::TRANSPARENT => {
                    parameters.transparent = Some(one(value)? != 0);
                }
                tag::RETRY => {
                    parameters.retry = Some(one(value)? != 0);
                }
                tag::NEW_MESSAGE => {
                    parameters.new_message = Some(one(value)? != 0);
                }
                tag::NOTIFICATION_STATUS => {
                    parameters.notification_status =
                        Some(NotificationStatus::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::MAS_INSTANCE_ID => {
                    parameters.mas_instance_id = Some(one(value)?);
                }
                tag::PARAMETER_MASK => {
                    parameters.parameter_mask =
                        Some(ParameterMask::from_bits(u32::from_be_bytes(four(value)?)));
                }
                tag::FOLDER_LISTING_SIZE => {
                    parameters.folder_listing_size = Some(u16::from_be_bytes(two(value)?));
                }
                tag::MESSAGES_LISTING_SIZE => {
                    parameters.messages_listing_size = Some(u16::from_be_bytes(two(value)?));
                }
                tag::SUBJECT_LENGTH => {
                    parameters.subject_length = Some(one(value)?);
                }
                tag::CHARSET => {
                    parameters.charset =
                        Some(Charset::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::FRACTION_REQUEST => {
                    parameters.fraction_request =
                        Some(FractionRequest::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::FRACTION_DELIVER => {
                    parameters.fraction_deliver =
                        Some(FractionDeliver::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::STATUS_INDICATOR => {
                    parameters.status_indicator =
                        Some(StatusIndicator::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::STATUS_VALUE => {
                    parameters.status_value = Some(one(value)? != 0);
                }
                tag::MSE_TIME => {
                    parameters.mse_time = Some(bytes(value)?);
                }
                tag::DATABASE_IDENTIFIER => {
                    parameters.database_identifier = Some(identifier(value)?);
                }
                tag::CONVERSATION_LISTING_VERSION_COUNTER => {
                    parameters.conversation_listing_version_counter = Some(identifier(value)?);
                }
                tag::PRESENCE_AVAILABILITY => {
                    parameters.presence_availability =
                        Some(PresenceAvailability::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::PRESENCE_TEXT => {
                    parameters.presence_text = Some(bytes(value)?);
                }
                tag::LAST_ACTIVITY => {
                    parameters.last_activity = Some(bytes(value)?);
                }
                tag::FILTER_LAST_ACTIVITY_BEGIN => {
                    parameters.filter_last_activity_begin = Some(bytes(value)?);
                }
                tag::FILTER_LAST_ACTIVITY_END => {
                    parameters.filter_last_activity_end = Some(bytes(value)?);
                }
                tag::CHAT_STATE => {
                    parameters.chat_state =
                        Some(ChatState::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                tag::CONVERSATION_ID => {
                    parameters.conversation_id = Some(identifier(value)?);
                }
                tag::FOLDER_VERSION_COUNTER => {
                    parameters.folder_version_counter = Some(identifier(value)?);
                }
                tag::FILTER_MESSAGE_HANDLE => {
                    parameters.filter_message_handle = Some(identifier(value)?);
                }
                tag::NOTIFICATION_FILTER_MASK => {
                    parameters.notification_filter_mask = Some(NotificationFilterMask::from_bits(
                        u32::from_be_bytes(four(value)?),
                    ));
                }
                tag::CONVERSATION_PARAMETER_MASK => {
                    parameters.conversation_parameter_mask = Some(
                        ConversationParameterMask::from_bits(u32::from_be_bytes(four(value)?)),
                    );
                }
                tag::OWNER_UCI => {
                    parameters.owner_uci = Some(bytes(value)?);
                }
                tag::EXTENDED_DATA => {
                    parameters.extended_data = Some(bytes(value)?);
                }
                tag::MAP_SUPPORTED_FEATURES => {
                    parameters.supported_features = Some(SupportedFeatures::from_bits(
                        u32::from_be_bytes(four(value)?),
                    ));
                }
                tag::MESSAGE_HANDLE => {
                    parameters.message_handle = Some(identifier(value)?);
                }
                tag::MODIFY_TEXT => {
                    parameters.modify_text =
                        Some(ModifyText::from_raw(one(value)?).ok_or(Error::Malformed)?);
                }
                _ => {}
            }
        }
        Ok(parameters)
    }
}

fn put_u8(writer: &mut Writer<'_>, tag: u8, value: u8) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(1).map_err(|_| Error::NoResources)?;
    writer.u8(value).map_err(|_| Error::NoResources)
}

fn put_u16(writer: &mut Writer<'_>, tag: u8, value: u16) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(2).map_err(|_| Error::NoResources)?;
    writer.be_u16(value).map_err(|_| Error::NoResources)
}

fn put_u32(writer: &mut Writer<'_>, tag: u8, value: u32) -> Result<(), Error> {
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer.u8(4).map_err(|_| Error::NoResources)?;
    writer.be_u32(value).map_err(|_| Error::NoResources)
}

fn put_bytes(writer: &mut Writer<'_>, tag: u8, value: &[u8]) -> Result<(), Error> {
    if value.len() > u8::MAX as usize {
        return Err(Error::NoResources);
    }
    writer.u8(tag).map_err(|_| Error::NoResources)?;
    writer
        .u8(value.len() as u8)
        .map_err(|_| Error::NoResources)?;
    writer.bytes(value).map_err(|_| Error::NoResources)
}

fn one(value: &[u8]) -> Result<u8, Error> {
    value
        .first()
        .copied()
        .filter(|_| value.len() == 1)
        .ok_or(Error::Malformed)
}

fn two(value: &[u8]) -> Result<[u8; 2], Error> {
    value.try_into().map_err(|_| Error::Malformed)
}

fn four(value: &[u8]) -> Result<[u8; 4], Error> {
    value.try_into().map_err(|_| Error::Malformed)
}

fn bytes(value: &[u8]) -> Result<Bytes<MAX_STRING>, Error> {
    Bytes::from_slice(value).map_err(Error::from)
}

fn identifier(value: &[u8]) -> Result<Bytes<MAX_IDENTIFIER>, Error> {
    if value.len() > MAX_IDENTIFIER {
        return Err(Error::Malformed);
    }
    Bytes::from_slice(value).map_err(Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_listing_parameters() {
        let parameters = ApplicationParameters {
            max_list_count: Some(100),
            list_start_offset: Some(5),
            filter_message_type: Some(FilterMessageType::SMS_GSM),
            filter_period_begin: Some(Bytes::from_slice(b"20260101T000000").unwrap()),
            filter_period_end: Some(Bytes::from_slice(b"20260102T000000").unwrap()),
            filter_read_status: Some(ReadStatus::Unread),
            filter_recipient: Some(Bytes::from_slice(b"Alice").unwrap()),
            filter_originator: Some(Bytes::from_slice(b"Bob").unwrap()),
            filter_priority: Some(Priority::High),
            parameter_mask: Some(ParameterMask::SUBJECT),
            subject_length: Some(32),
            charset: Some(Charset::Utf8),
            ..ApplicationParameters::new()
        };
        let mut buffer = [0u8; MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(
            ApplicationParameters::parse(&buffer[..length]).unwrap(),
            parameters
        );
    }

    #[test]
    fn round_trips_notification_and_status_parameters() {
        let parameters = ApplicationParameters {
            notification_status: Some(NotificationStatus::On),
            mas_instance_id: Some(3),
            supported_features: Some(SupportedFeatures::ALL),
            ..ApplicationParameters::new()
        };
        let mut buffer = [0u8; MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(
            ApplicationParameters::parse(&buffer[..length]).unwrap(),
            parameters
        );

        let parameters = ApplicationParameters {
            status_indicator: Some(StatusIndicator::Deleted),
            status_value: Some(true),
            ..ApplicationParameters::new()
        };
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(
            ApplicationParameters::parse(&buffer[..length]).unwrap(),
            parameters
        );
    }

    #[test]
    fn round_trips_conversation_parameters() {
        let parameters = ApplicationParameters {
            conversation_listing_version_counter: Some(Bytes::from_slice(&[0x11; 16]).unwrap()),
            presence_availability: Some(PresenceAvailability::Online),
            presence_text: Some(Bytes::from_slice(b"Available").unwrap()),
            last_activity: Some(Bytes::from_slice(b"20260101T120000").unwrap()),
            chat_state: Some(ChatState::Composing),
            conversation_id: Some(Bytes::from_slice(&[0x22; 16]).unwrap()),
            folder_version_counter: Some(Bytes::from_slice(&[0x33; 16]).unwrap()),
            filter_message_handle: Some(Bytes::from_slice(b"abc").unwrap()),
            notification_filter_mask: Some(NotificationFilterMask::NEW_MESSAGE),
            conversation_parameter_mask: Some(ConversationParameterMask::CONVERSATION_NAME),
            owner_uci: Some(Bytes::from_slice(b"uci").unwrap()),
            extended_data: Some(Bytes::from_slice(b"ext").unwrap()),
            message_handle: Some(Bytes::from_slice(b"42").unwrap()),
            modify_text: Some(ModifyText::Prepend),
            ..ApplicationParameters::new()
        };
        let mut buffer = [0u8; MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(
            ApplicationParameters::parse(&buffer[..length]).unwrap(),
            parameters
        );
    }

    #[test]
    fn ignores_unknown_tags() {
        let data = [0x7f, 2, 0xaa, 0xbb, tag::MAX_LIST_COUNT, 2, 0, 7];
        let parameters = ApplicationParameters::parse(&data).unwrap();
        assert_eq!(parameters.max_list_count, Some(7));
    }

    #[test]
    fn rejects_truncated_and_wrong_length_values() {
        assert_eq!(
            ApplicationParameters::parse(&[tag::MAX_LIST_COUNT, 2, 0]),
            Err(Error::Malformed)
        );
        assert_eq!(
            ApplicationParameters::parse(&[tag::NOTIFICATION_STATUS, 1, 9]),
            Err(Error::Malformed)
        );
        assert_eq!(
            ApplicationParameters::parse(&[tag::PARAMETER_MASK, 2, 0, 0]),
            Err(Error::Malformed)
        );
    }

    #[test]
    fn notification_registration_has_the_expected_bytes() {
        let parameters = ApplicationParameters::notification_registration(NotificationStatus::On);
        let mut buffer = [0u8; 16];
        let length = parameters.encode(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], &[tag::NOTIFICATION_STATUS, 1, 1]);
    }
}
