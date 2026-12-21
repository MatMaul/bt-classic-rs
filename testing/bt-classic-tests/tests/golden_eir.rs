//! Golden vectors: Extended Inquiry Response decoding.
//!
//! The vectors are BlueZ/BTstack-derived record layouts and malformed length
//! chains. Expected fields are stored in the corpus rather than hard-coded in
//! this test, so source updates are reviewed as data changes.

use bt_classic_test_vectors::load;
use bt_core::{ClassOfDevice, Eir};

#[test]
fn eir_vectors_match_reference_decoding() {
    let corpus = load().expect("embedded EIR vectors must validate");
    assert!(!corpus.eir.is_empty());

    for vector in &corpus.eir {
        let eir = Eir::new(&vector.raw);

        let records: Vec<_> = eir.records().collect();
        assert_eq!(
            records.len(),
            vector.expect.records.len(),
            "{}: record count",
            vector.id
        );
        for (actual, expected) in records.iter().zip(&vector.expect.records) {
            assert_eq!(
                actual.data_type, expected.data_type,
                "{}: record type",
                vector.id
            );
            assert_eq!(
                actual.data,
                expected.data.as_slice(),
                "{}: record data",
                vector.id
            );
        }

        assert_eq!(eir.flags(), vector.expect.flags, "{}: flags", vector.id);
        assert_eq!(
            eir.local_name().map(<[u8]>::to_vec),
            vector.expect.local_name,
            "{}: local name",
            vector.id
        );
        assert_eq!(
            eir.tx_power(),
            vector.expect.tx_power,
            "{}: TX power",
            vector.id
        );
        assert_eq!(
            eir.class_of_device().map(ClassOfDevice::raw),
            vector.expect.class_of_device,
            "{}: class of device",
            vector.id
        );
        assert_eq!(
            eir.service_uuids16().collect::<Vec<_>>(),
            vector.expect.service_uuids16,
            "{}: 16-bit UUIDs",
            vector.id
        );
        assert_eq!(
            eir.service_uuids32().collect::<Vec<_>>(),
            vector.expect.service_uuids32,
            "{}: 32-bit UUIDs",
            vector.id
        );
        assert_eq!(
            eir.service_uuids128().collect::<Vec<_>>(),
            vector.expect.service_uuids128,
            "{}: 128-bit UUIDs",
            vector.id
        );
        assert_eq!(
            eir.service_data().map(|(uuid, data)| (uuid, data.to_vec())),
            vector.expect.service_data,
            "{}: service data",
            vector.id
        );
        assert_eq!(
            eir.manufacturer_data()
                .map(|(company_id, data)| (company_id, data.to_vec())),
            vector.expect.manufacturer_data,
            "{}: manufacturer data",
            vector.id
        );
    }
}
