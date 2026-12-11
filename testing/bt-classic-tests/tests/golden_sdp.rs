//! Golden vectors: SDP data elements, PDUs, and server responses.
//!
//! The corpus stores the expected wire bytes; this test decodes them through
//! the public SDP codecs and, where the vector is canonical, re-encodes the
//! declarative value and compares the result with the committed bytes.

use bt_classic_core::{
    AttributeRange, Element, ElementType, SdpError, Uuid, Value,
    sdp::pdu::{self, AttributeList, Request, Response},
};
use bt_classic_test_vectors::{
    SdpAttributeExpect, SdpRequestExpect, SdpResponseExpect, SdpUuid, SdpValue, load,
    sdp_error_code,
};

/// Converts a corpus value into an owned `Value` tree. Test-only leakage keeps
/// the declarative tree borrowed for the duration of the process.
fn leak_value(value: &SdpValue) -> Value<'static> {
    match value {
        SdpValue::Nil => Value::Nil,
        SdpValue::Uint(value) => Value::Uint(*value),
        SdpValue::Int(value) => Value::Int(*value),
        SdpValue::Uint128(_) | SdpValue::Int128(_) => {
            panic!("16-octet integers are decode-only in the golden corpus")
        }
        SdpValue::Uuid16(value) => Value::Uuid(Uuid::Uuid16(*value)),
        SdpValue::Uuid32(value) => Value::Uuid(Uuid::Uuid32(*value)),
        SdpValue::Uuid128(value) => Value::Uuid(Uuid::Uuid128(*value)),
        SdpValue::Text(value) => Value::Text(Box::leak(value.clone().into_boxed_slice())),
        SdpValue::Bool(value) => Value::Bool(*value),
        SdpValue::Sequence(items) => {
            let values: Vec<_> = items.iter().map(leak_value).collect();
            Value::Sequence(Box::leak(values.into_boxed_slice()))
        }
        SdpValue::Alternative(items) => {
            let values: Vec<_> = items.iter().map(leak_value).collect();
            Value::Alternative(Box::leak(values.into_boxed_slice()))
        }
        SdpValue::Url(value) => Value::Url(Box::leak(value.clone().into_boxed_slice())),
    }
}

fn assert_element_matches(element: Element<'_>, expected: &SdpValue, id: &str) {
    match expected {
        SdpValue::Nil => {
            assert_eq!(element.element_type(), ElementType::Nil, "{id}: type");
            assert_eq!(element.data(), &[], "{id}: Nil data");
        }
        SdpValue::Uint(value) => {
            assert_eq!(element.element_type(), ElementType::Uint, "{id}: type");
            assert_eq!(element.as_uint(), Some(*value), "{id}: unsigned value");
        }
        SdpValue::Uint128(value) => {
            assert_eq!(element.element_type(), ElementType::Uint, "{id}: type");
            assert_eq!(
                element.as_uint(),
                None,
                "{id}: wide unsigned value fits u64"
            );
            assert_eq!(
                element.as_uint_bytes(),
                Some(value.as_slice()),
                "{id}: unsigned bytes"
            );
        }
        SdpValue::Int(value) => {
            assert_eq!(element.element_type(), ElementType::Int, "{id}: type");
            assert_eq!(element.as_int(), Some(*value), "{id}: signed value");
        }
        SdpValue::Int128(value) => {
            assert_eq!(element.element_type(), ElementType::Int, "{id}: type");
            assert_eq!(element.as_int(), None, "{id}: wide signed value fits i64");
            assert_eq!(
                element.as_int_bytes(),
                Some(value.as_slice()),
                "{id}: signed bytes"
            );
        }
        SdpValue::Uuid16(value) => {
            assert_eq!(element.as_uuid(), Some(Uuid::Uuid16(*value)), "{id}: UUID");
        }
        SdpValue::Uuid32(value) => {
            assert_eq!(element.as_uuid(), Some(Uuid::Uuid32(*value)), "{id}: UUID");
        }
        SdpValue::Uuid128(value) => {
            assert_eq!(element.as_uuid(), Some(Uuid::Uuid128(*value)), "{id}: UUID");
        }
        SdpValue::Text(value) => {
            assert_eq!(element.element_type(), ElementType::Text, "{id}: type");
            assert_eq!(element.data(), value.as_slice(), "{id}: text");
        }
        SdpValue::Bool(value) => {
            assert_eq!(element.element_type(), ElementType::Bool, "{id}: type");
            assert_eq!(element.as_bool(), Some(*value), "{id}: boolean");
        }
        SdpValue::Sequence(items) => {
            assert_eq!(element.element_type(), ElementType::Sequence, "{id}: type");
            let mut iter = element.sequence().expect("sequence decoder");
            for item in items {
                let actual = iter
                    .next()
                    .unwrap_or_else(|| panic!("{id}: short sequence"));
                assert_element_matches(actual, item, id);
            }
            assert!(iter.next().is_none(), "{id}: long sequence");
        }
        SdpValue::Alternative(items) => {
            assert_eq!(
                element.element_type(),
                ElementType::Alternative,
                "{id}: type"
            );
            let mut iter = element.alternative().expect("alternative decoder");
            for item in items {
                let actual = iter
                    .next()
                    .unwrap_or_else(|| panic!("{id}: short alternative"));
                assert_element_matches(actual, item, id);
            }
            assert!(iter.next().is_none(), "{id}: long alternative");
        }
        SdpValue::Url(value) => {
            assert_eq!(element.element_type(), ElementType::Url, "{id}: type");
            assert_eq!(element.data(), value.as_slice(), "{id}: URL");
        }
    }
}

#[test]
fn element_vectors_match_the_corpus() {
    let corpus = load().expect("embedded element vectors must validate");
    assert!(!corpus.sdp_elements.is_empty());

    for vector in &corpus.sdp_elements {
        let decoded = Element::decode(&vector.bytes);
        if vector.malformed {
            assert!(decoded.is_err(), "{}: expected malformed", vector.id);
            continue;
        }

        let (element, used) = decoded.unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(used, vector.bytes.len(), "{}: consumed bytes", vector.id);

        if let Some(value) = &vector.value {
            assert_element_matches(element, value, &vector.id);
            if vector.check_encode {
                let value = leak_value(value);
                let mut out = vec![0u8; 1024];
                let len = value
                    .encode(&mut out)
                    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                assert_eq!(
                    &out[..len],
                    vector.bytes.as_slice(),
                    "{}: encoding",
                    vector.id
                );
            }
        }

        if let Some(expected) = vector.limits.sequence_depth {
            let mut current = element;
            let mut depth = 0u8;
            while let Some(mut iter) = current.sequence() {
                let Some(next) = iter.next() else {
                    break;
                };
                current = next;
                depth += 1;
            }
            assert_eq!(depth, expected, "{}: sequence depth", vector.id);
        }

        if let Some(expected) = vector.limits.elements {
            let count = element
                .sequence()
                .unwrap_or_else(|| panic!("{}: expected a sequence", vector.id))
                .count();
            assert_eq!(count, expected, "{}: element count", vector.id);
        }
    }
}

fn to_uuid(uuid: &SdpUuid) -> Uuid {
    match uuid {
        SdpUuid::Uuid16(value) => Uuid::Uuid16(*value),
        SdpUuid::Uuid32(value) => Uuid::Uuid32(*value),
        SdpUuid::Uuid128(value) => Uuid::Uuid128(*value),
    }
}

fn to_ranges(ranges: &[bt_classic_test_vectors::SdpAttributeRange]) -> Vec<AttributeRange> {
    ranges
        .iter()
        .map(|range| AttributeRange::range(range.start, range.end).expect("valid range"))
        .collect()
}

fn to_attributes(attributes: &[SdpAttributeExpect]) -> Vec<(u16, Value<'static>)> {
    attributes
        .iter()
        .map(|attribute| (attribute.id, leak_value(&attribute.value)))
        .collect()
}

fn assert_attribute_list(actual: AttributeList<'_>, expected: &[SdpAttributeExpect], id: &str) {
    let actual: Vec<(u16, Element<'_>)> = actual.iter().collect();
    assert_eq!(actual.len(), expected.len(), "{id}: attribute count");
    for ((actual_id, actual_value), expected) in actual.into_iter().zip(expected) {
        assert_eq!(actual_id, expected.id, "{id}: attribute id");
        assert_element_matches(actual_value, &expected.value, id);
    }
}

#[test]
fn request_vectors_match_the_corpus() {
    let corpus = load().expect("embedded SDP request vectors must validate");
    assert!(!corpus.sdp_requests.is_empty());

    for vector in &corpus.sdp_requests {
        let (header, parameters) = pdu::parse_pdu(&vector.bytes).unwrap();
        assert_eq!(header.pdu_id, vector.request.pdu_id(), "{}", vector.id);
        assert_eq!(
            header.transaction_id, vector.transaction_id,
            "{}",
            vector.id
        );
        let request = pdu::parse_request(header.pdu_id, parameters).unwrap();

        match (&request, &vector.request) {
            (
                Request::ServiceSearch(actual),
                SdpRequestExpect::ServiceSearch {
                    pattern,
                    max_records,
                    continuation,
                },
            ) => {
                let expected: Vec<Uuid> = pattern.iter().map(to_uuid).collect();
                assert_eq!(
                    actual.pattern.iter().collect::<Vec<_>>(),
                    expected,
                    "{}: pattern",
                    vector.id
                );
                assert_eq!(actual.max_records, *max_records, "{}", vector.id);
                assert_eq!(
                    actual.continuation,
                    continuation.as_slice(),
                    "{}: continuation",
                    vector.id
                );
            }
            (
                Request::ServiceAttribute(actual),
                SdpRequestExpect::ServiceAttribute {
                    record_handle,
                    max_bytes,
                    attributes,
                    continuation,
                },
            ) => {
                assert_eq!(actual.record_handle, *record_handle, "{}", vector.id);
                assert_eq!(actual.max_bytes, *max_bytes, "{}", vector.id);
                assert_eq!(
                    actual.attributes.iter().collect::<Vec<_>>(),
                    to_ranges(attributes),
                    "{}: attributes",
                    vector.id
                );
                assert_eq!(
                    actual.continuation,
                    continuation.as_slice(),
                    "{}: continuation",
                    vector.id
                );
            }
            (
                Request::ServiceSearchAttribute(actual),
                SdpRequestExpect::ServiceSearchAttribute {
                    pattern,
                    max_bytes,
                    attributes,
                    continuation,
                },
            ) => {
                let expected: Vec<Uuid> = pattern.iter().map(to_uuid).collect();
                assert_eq!(
                    actual.pattern.iter().collect::<Vec<_>>(),
                    expected,
                    "{}: pattern",
                    vector.id
                );
                assert_eq!(actual.max_bytes, *max_bytes, "{}", vector.id);
                assert_eq!(
                    actual.attributes.iter().collect::<Vec<_>>(),
                    to_ranges(attributes),
                    "{}: attributes",
                    vector.id
                );
                assert_eq!(
                    actual.continuation,
                    continuation.as_slice(),
                    "{}: continuation",
                    vector.id
                );
            }
            _ => panic!("{}: request type mismatch", vector.id),
        }

        let mut out = vec![0u8; 512];
        let len = match &vector.request {
            SdpRequestExpect::ServiceSearch {
                pattern,
                max_records,
                continuation,
            } => {
                let pattern: Vec<Uuid> = pattern.iter().map(to_uuid).collect();
                pdu::encode_service_search_request(
                    &mut out,
                    vector.transaction_id,
                    &pattern,
                    *max_records,
                    continuation,
                )
            }
            SdpRequestExpect::ServiceAttribute {
                record_handle,
                max_bytes,
                attributes,
                continuation,
            } => pdu::encode_service_attribute_request(
                &mut out,
                vector.transaction_id,
                *record_handle,
                *max_bytes,
                &to_ranges(attributes),
                continuation,
            ),
            SdpRequestExpect::ServiceSearchAttribute {
                pattern,
                max_bytes,
                attributes,
                continuation,
            } => {
                let pattern: Vec<Uuid> = pattern.iter().map(to_uuid).collect();
                pdu::encode_service_search_attribute_request(
                    &mut out,
                    vector.transaction_id,
                    &pattern,
                    *max_bytes,
                    &to_ranges(attributes),
                    continuation,
                )
            }
        }
        .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(
            &out[..len],
            vector.bytes.as_slice(),
            "{}: encoding",
            vector.id
        );
    }
}

#[test]
fn response_vectors_match_the_corpus() {
    let corpus = load().expect("embedded SDP response vectors must validate");
    assert!(!corpus.sdp_responses.is_empty());

    for vector in &corpus.sdp_responses {
        let (header, parameters) = pdu::parse_pdu(&vector.bytes).unwrap();
        assert_eq!(header.pdu_id, vector.response.pdu_id(), "{}", vector.id);
        assert_eq!(
            header.transaction_id, vector.transaction_id,
            "{}",
            vector.id
        );
        let response = pdu::parse_response(header.pdu_id, parameters).unwrap();

        match (&response, &vector.response) {
            (
                Response::ServiceSearch(actual),
                SdpResponseExpect::ServiceSearch {
                    total_records,
                    handles,
                    continuation,
                },
            ) => {
                assert_eq!(actual.total_records, *total_records, "{}", vector.id);
                assert_eq!(
                    actual.current_records as usize,
                    handles.len(),
                    "{}",
                    vector.id
                );
                assert_eq!(
                    actual.handle_iter().collect::<Vec<_>>(),
                    *handles,
                    "{}: handles",
                    vector.id
                );
                assert_eq!(
                    actual.continuation,
                    continuation.as_slice(),
                    "{}: continuation",
                    vector.id
                );
            }
            (
                Response::ServiceAttribute(actual),
                SdpResponseExpect::ServiceAttribute {
                    attributes,
                    continuation,
                },
            ) => {
                assert_attribute_list(actual.attributes, attributes, &vector.id);
                assert_eq!(
                    actual.continuation,
                    continuation.as_slice(),
                    "{}: continuation",
                    vector.id
                );
            }
            (
                Response::ServiceSearchAttribute(actual),
                SdpResponseExpect::ServiceSearchAttribute {
                    records,
                    continuation,
                },
            ) => {
                let actual_records: Vec<_> = actual.records.iter().collect();
                assert_eq!(actual_records.len(), records.len(), "{}", vector.id);
                for (actual, expected) in actual_records.iter().zip(records) {
                    assert_attribute_list(*actual, expected, &vector.id);
                }
                assert_eq!(
                    actual.continuation,
                    continuation.as_slice(),
                    "{}: continuation",
                    vector.id
                );
            }
            (Response::Error(actual), SdpResponseExpect::Error { error, info }) => {
                let code = sdp_error_code(error).expect("validated error name");
                assert_eq!(
                    actual.error,
                    SdpError::from_raw(code).expect("known error"),
                    "{}",
                    vector.id
                );
                assert_eq!(actual.info, info.as_slice(), "{}: info", vector.id);
            }
            _ => panic!("{}: response type mismatch", vector.id),
        }

        let mut out = vec![0u8; 1024];
        let len = match &vector.response {
            SdpResponseExpect::ServiceSearch {
                total_records,
                handles,
                continuation,
            } => pdu::encode_service_search_response(
                &mut out,
                vector.transaction_id,
                *total_records,
                handles,
                continuation,
            ),
            SdpResponseExpect::ServiceAttribute {
                attributes,
                continuation,
            } => pdu::encode_service_attribute_response(
                &mut out,
                vector.transaction_id,
                &to_attributes(attributes),
                continuation,
            ),
            SdpResponseExpect::ServiceSearchAttribute {
                records,
                continuation,
            } => {
                let owned: Vec<Vec<(u16, Value<'static>)>> =
                    records.iter().map(|record| to_attributes(record)).collect();
                let borrowed: Vec<&[(u16, Value<'static>)]> =
                    owned.iter().map(|record| record.as_slice()).collect();
                pdu::encode_service_search_attribute_response(
                    &mut out,
                    vector.transaction_id,
                    &borrowed,
                    continuation,
                )
            }
            SdpResponseExpect::Error { error, info } => {
                let code = sdp_error_code(error).expect("validated error name");
                let error = SdpError::from_raw(code).expect("known error");
                pdu::encode_error_response(&mut out, vector.transaction_id, error, info)
            }
        }
        .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(
            &out[..len],
            vector.bytes.as_slice(),
            "{}: encoding",
            vector.id
        );
    }
}
