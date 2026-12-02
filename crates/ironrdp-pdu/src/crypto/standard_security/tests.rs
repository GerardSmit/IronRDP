use core::array;

use super::*;
use crate::mcs::{DisconnectProviderUltimatum, DisconnectReason};

const V40_MAC: &str = "d1269e255f0b4401";
const V40_ENC: &str = "d1269efca4772bce";
const V40_DEC: &str = "d1269e05fdc6f505";
const V40_PKT0: &str =
    "48000000f8257af0de95bdab179eed70ff75e7dfb9a57f69c9c5916a9b81267a457af16d9301c855c7f6c95fb9d394dc57";
const V40_PKT1: &str =
    "48000000f8257af0de95bdab87bfa302a9b03df39df698bf80e7413dde80b0c58846d9fcff2f4df1d7cbd6ca0130b3ec20";
const V40_PKT4095: &str =
    "08000000f8257af0de95bdab2a30881329a3f3dd761bd8300b3bf23631594b415f0b32e25c84ecb910ccbf565ca9a28d4f";
const V40_PKT4096: &str =
    "08000000f8257af0de95bdab8c7248db2dfa02b27ef22769ce0ffa744b475377b96f9ed6ec9bc6e0ac55f65f6c1571c9f4";
const V40_SALTED0: &str =
    "480800008886a1e84aa5c98f179eed70ff75e7dfb9a57f69c9c5916a9b81267a457af16d9301c855c7f6c95fb9d394dc57";
const V40_SALTED1: &str =
    "48080000130d1fcce1898d7c87bfa302a9b03df39df698bf80e7413dde80b0c58846d9fcff2f4df1d7cbd6ca0130b3ec20";
const V56_MAC: &str = "d1cbab255f0b4401";
const V56_ENC: &str = "d154fffca4772bce";
const V56_DEC: &str = "d1047705fdc6f505";
const V56_PKT0: &str =
    "480000003c9ec51a93ccfb4b59d8a5890e4a5ce33639b4a0eebb5dbb376db908c0e71a3dcc8abe2fa7b05a84279a1b9d69";
const V56_PKT1: &str =
    "480000003c9ec51a93ccfb4be71bab6e58a85ce65d2aaa98c904d1e8c72f6f9ab623c0f1bb578c34a51715249075f18f6e";
const V56_PKT4095: &str =
    "080000003c9ec51a93ccfb4bfdf672e3539b4cc841588739ecdcd7da7b347d95048a6078b50d87f38385644ccfa1c2d2b3";
const V56_PKT4096: &str =
    "080000003c9ec51a93ccfb4bdc0ac7b1962043e73569467a4e720b15a81f81bdeaed69efc7021b86810f7305b42b152e93";
const V56_SALTED0: &str =
    "48080000a25aefae35e7515059d8a5890e4a5ce33639b4a0eebb5dbb376db908c0e71a3dcc8abe2fa7b05a84279a1b9d69";
const V56_SALTED1: &str =
    "48080000493f80a2c75178b5e71bab6e58a85ce65d2aaa98c904d1e8c72f6f9ab623c0f1bb578c34a51715249075f18f6e";
const V128_MAC: &str = "d3cbab255f0b440131261fea5b917b0e";
const V128_ENC: &str = "9854fffca4772bce1de4814e332130d1";
const V128_DEC: &str = "ad047705fdc6f5058d7a221b5ccf984c";
const V128_PKT0: &str =
    "4800000050f7be51ab5574ba3faa968d271c72f7930ededd1b7d1f99236c101099b7d8b92a3c60852e686ac23f8dcbd282";
const V128_PKT1: &str =
    "4800000050f7be51ab5574baacaf2417e30f7885548fbd0d24d1a7b598f7e58630aef5a838d6f88e44bf8e99bec6559e7b";
const V128_PKT4095: &str =
    "0800000050f7be51ab5574ba92d2eb3719ad9fa53abd8a97d7736e3d0bcdb84d8daf0a2d61f0e3772c72cc3707d73fa366";
const V128_PKT4096: &str =
    "0800000050f7be51ab5574ba425478e68c23a1c025d95be4cbe5af8639aa310316b8d18177b33f2adcc4e1474cc15ee48b";
const V128_SALTED0: &str =
    "4808000032f2e02dcba503503faa968d271c72f7930ededd1b7d1f99236c101099b7d8b92a3c60852e686ac23f8dcbd282";
const V128_SALTED1: &str =
    "480800003249a772ae6fec22acaf2417e30f7885548fbd0d24d1a7b598f7e58630aef5a838d6f88e44bf8e99bec6559e7b";
const FP_PLAIN1: &str = "0806001e011e";
const FP_SEALED1: &str = "880e02e3fffb14a5b2f57ff5d5d0";
const FP_PLAIN2: &str = "002b14001e011e001e011e001e011e001e011e001e011e001e011e001e011e001e011e001e011e001e011e";
const FP_SEALED2: &str =
    "80331e88b84e192c785f14634735aedb599588572e50c87323435dcdfc8ff0727b3bc0722b35835ff2a8afe6f2ef7854b94b20";
const FP_OUT_SEALED: &str = "8014db67e823ee275fc5a38c0d2a0c64a425cc85";
const FP_OUT_PLAIN: &str = "000c00010203040506070809";
const FP_OUT_SEALED_SALTED: &str = "c019e4a182d3c854c45b709b70e9dc6217fb265b05c66b8649";
const FP_OUT_PLAIN_SALTED: &str = "00110a0b0c0d0e0f101112131415161718";
const PROPRIETARY_CERTIFICATE: &str = "01000000010000000100000006005c005253413148000000000200003f00000001000100e55ba228c1018bae01142769afa1be99eebccde52245ae3765e2192e5a7954a5cc1481900a84b7f58baf3ff2bf6fbe2683a5c69b1fdc3ed1d4e84c2d81965ae60000000000000000080048005fc9d79d5757779d2b5d01fd79fd234d7077d49d88eee6f91822d2054f5cc945832be523def783c4c25ce797c3aefbd83ef5762e20ab73f148611e6263bb05390000000000000000";
const PROPRIETARY_MODULUS_BE: &str = "e65a96812d4ce8d4d13edc1f9bc6a58326be6fbff23faf8bf5b7840a908114cca554795a2e19e26537ae4522e5cdbcee99bea1af69271401ae8b01c128a25be5";
const ENCRYPTED_CLIENT_RANDOM: &str = "999a223a12e6b60eb9fc38b046d2d2df02e7162c1f6671efbb77b019d54b600babe5343a0b98d4767e96b90dd35a5c2efc804751b3559a3af0c5e2a9d5d86055";
const X509_CERTIFICATE: &str = "308201fc30820165a003020102021455b2cf0a0d39ffabb3144fdfd64cca8871146608300d06092a864886f70d01010b0500300f310d300b06035504030c04746573743020170d3236313230313030333132305a180f32313236313130373030333132305a300f310d300b06035504030c047465737430819f300d06092a864886f70d010101050003818d0030818902818100bb053a56f7b23e50149c78128763eb5583ac7270924b55f3253478a91ae897577bcedcc285d3029202c8c4fc346ab699a66d31372002fce2a265b4009311151411f8f3a127335ef6af4f7a9525491d3d2403241f0cf138833175809f6f464167ed2fee7c9eaddcb8932bf39bb722d363d0f47f0ac8224298957a98966a9452670203010001a3533051301d0603551d0e041604142007126dc6da1bafa2a2828d257f7b129e6cb2ea301f0603551d230418301680142007126dc6da1bafa2a2828d257f7b129e6cb2ea300f0603551d130101ff040530030101ff300d06092a864886f70d01010b050003818100b90df44abe9e07de7d82bad3697aee65a7b446e37de62b651b67841c231b4db8d1f042a34e6c3f6da9e930b96cb4a6080db0ab82e0c590490a22f1098fa83192c2d009806f9be380ff1bf2031987bd045cb948a562b1adab199eff063462a3b7de646546dc7960542f2ab0a3c20ba67334b8f5c65442e7ce18d7f4773377e78d";
const X509_SUBJECT_PUBLIC_KEY_INFO: &str = "30819f300d06092a864886f70d010101050003818d0030818902818100bb053a56f7b23e50149c78128763eb5583ac7270924b55f3253478a91ae897577bcedcc285d3029202c8c4fc346ab699a66d31372002fce2a265b4009311151411f8f3a127335ef6af4f7a9525491d3d2403241f0cf138833175809f6f464167ed2fee7c9eaddcb8932bf39bb722d363d0f47f0ac8224298957a98966a9452670203010001";
const X509_MODULUS_BE: &str = "bb053a56f7b23e50149c78128763eb5583ac7270924b55f3253478a91ae897577bcedcc285d3029202c8c4fc346ab699a66d31372002fce2a265b4009311151411f8f3a127335ef6af4f7a9525491d3d2403241f0cf138833175809f6f464167ed2fee7c9eaddcb8932bf39bb722d363d0f47f0ac8224298957a98966a945267";
const PROPRIETARY_SUBJECT_PUBLIC_KEY_INFO: &str = "305c300d06092a864886f70d0101010500034b003048024100e65a96812d4ce8d4d13edc1f9bc6a58326be6fbff23faf8bf5b7840a908114cca554795a2e19e26537ae4522e5cdbcee99bea1af69271401ae8b01c128a25be50203010001";

fn hex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = core::str::from_utf8(pair).expect("ascii hex digits");
            u8::from_str_radix(pair, 16).expect("hex digit pair")
        })
        .collect()
}

fn client_random() -> [u8; RANDOM_SIZE] {
    array::from_fn(|index| u8::try_from(index).expect("index fits in a byte"))
}

fn server_random() -> [u8; RANDOM_SIZE] {
    array::from_fn(|index| 0xA0 + u8::try_from(index).expect("index fits in a byte"))
}

fn payload() -> Vec<u8> {
    (0x40..0x40 + 37).collect()
}

fn method(bits: u16) -> EncryptionMethod {
    match bits {
        40 => EncryptionMethod::BIT_40,
        56 => EncryptionMethod::BIT_56,
        _ => EncryptionMethod::BIT_128,
    }
}

fn client(bits: u16) -> SecurityContext {
    SecurityContext::new(
        method(bits),
        EncryptionLevel::ClientCompatible,
        &client_random(),
        &server_random(),
    )
    .expect("derive client keys")
}

fn server(bits: u16) -> SecurityContext {
    SecurityContext::with_role(
        method(bits),
        EncryptionLevel::ClientCompatible,
        &client_random(),
        &server_random(),
        true,
    )
    .expect("derive server keys")
}

struct Reference {
    mac: &'static str,
    enc: &'static str,
    dec: &'static str,
    pkt0: &'static str,
    pkt1: &'static str,
    pkt4095: &'static str,
    pkt4096: &'static str,
    salted0: &'static str,
    salted1: &'static str,
}

fn reference(bits: u16) -> Reference {
    match bits {
        40 => Reference {
            mac: V40_MAC,
            enc: V40_ENC,
            dec: V40_DEC,
            pkt0: V40_PKT0,
            pkt1: V40_PKT1,
            pkt4095: V40_PKT4095,
            pkt4096: V40_PKT4096,
            salted0: V40_SALTED0,
            salted1: V40_SALTED1,
        },
        56 => Reference {
            mac: V56_MAC,
            enc: V56_ENC,
            dec: V56_DEC,
            pkt0: V56_PKT0,
            pkt1: V56_PKT1,
            pkt4095: V56_PKT4095,
            pkt4096: V56_PKT4096,
            salted0: V56_SALTED0,
            salted1: V56_SALTED1,
        },
        _ => Reference {
            mac: V128_MAC,
            enc: V128_ENC,
            dec: V128_DEC,
            pkt0: V128_PKT0,
            pkt1: V128_PKT1,
            pkt4095: V128_PKT4095,
            pkt4096: V128_PKT4096,
            salted0: V128_SALTED0,
            salted1: V128_SALTED1,
        },
    }
}

fn session_keys_match_reference(bits: u16) {
    let reference = reference(bits);
    let context = client(bits);
    let inner = context.lock();

    assert_eq!(inner.mac_key, hex(reference.mac));
    assert_eq!(inner.encrypt.key, hex(reference.enc));
    assert_eq!(inner.decrypt.key, hex(reference.dec));
}

#[test]
fn session_keys_40_bit() {
    session_keys_match_reference(40);
}

#[test]
fn session_keys_56_bit() {
    session_keys_match_reference(56);
}

#[test]
fn session_keys_128_bit() {
    session_keys_match_reference(128);
}

#[test]
fn server_side_keys_are_the_client_keys_swapped() {
    let client = client(128);
    let server = server(128);
    let (client, server) = (client.lock(), server.lock());

    assert_eq!(client.mac_key, server.mac_key);
    assert_eq!(client.encrypt.key, server.decrypt.key);
    assert_eq!(client.decrypt.key, server.encrypt.key);
}

#[test]
fn rc4_matches_published_vector() {
    assert_eq!(Rc4::new(b"Key").process(b"Plaintext"), hex("bbf316e8d940af0ad3"));
}

fn sealed_pdus_match_reference(bits: u16) {
    let reference = reference(bits);
    let context = client(bits);
    let payload = payload();
    let no_flags = BasicSecurityHeaderFlags::empty();

    assert_eq!(
        context.seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload),
        hex(reference.pkt0)
    );
    assert_eq!(
        context.seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload),
        hex(reference.pkt1)
    );

    for _ in 2..4095 {
        context.seal_slow_path(no_flags, &payload);
    }

    // The last PDU protected with the initial key, then the first one protected with the updated key.
    assert_eq!(context.seal_slow_path(no_flags, &payload), hex(reference.pkt4095));
    assert_eq!(context.seal_slow_path(no_flags, &payload), hex(reference.pkt4096));
}

#[test]
fn sealed_pdus_match_reference_40_bit() {
    sealed_pdus_match_reference(40);
}

#[test]
fn sealed_pdus_match_reference_56_bit() {
    sealed_pdus_match_reference(56);
}

#[test]
fn sealed_pdus_match_reference_128_bit() {
    sealed_pdus_match_reference(128);
}

fn salted_mac_matches_reference(bits: u16) {
    let reference = reference(bits);
    let context = client(bits);
    context.set_salted_mac(true);
    let payload = payload();

    assert_eq!(
        context.seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload),
        hex(reference.salted0)
    );
    assert_eq!(
        context.seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload),
        hex(reference.salted1)
    );
}

#[test]
fn salted_mac_matches_reference_40_bit() {
    salted_mac_matches_reference(40);
}

#[test]
fn salted_mac_matches_reference_128_bit() {
    salted_mac_matches_reference(128);
}

#[test]
fn key_is_updated_after_4096_pdus_in_each_direction() {
    for bits in [40, 56, 128] {
        let client = client(bits);
        let server = server(bits);
        let no_flags = BasicSecurityHeaderFlags::empty();

        for index in 0..4200u32 {
            let message = vec![
                u8::try_from(index % 251).expect("remainder fits in a byte");
                20 + usize::try_from(index % 7).expect("remainder fits")
            ];

            let sealed = client.seal_slow_path(no_flags, &message);
            let unsealed = server.unseal_slow_path(&sealed).expect("server unseals client PDU");
            assert_eq!(unsealed.payload, message);
            assert_eq!(unsealed.flags, 0);

            let sealed = server.seal_slow_path(no_flags, &message);
            let unsealed = client.unseal_slow_path(&sealed).expect("client unseals server PDU");
            assert_eq!(unsealed.payload, message);
        }

        let inner = client.lock();
        assert_ne!(inner.encrypt.key, inner.encrypt.initial_key);
    }
}

#[test]
fn sealed_pdu_keeps_header_flags_and_sets_encrypt() {
    let sealed = client(128).seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload());

    assert_eq!(&sealed[..4], [0x48, 0x00, 0x00, 0x00]);
    assert_eq!(sealed.len(), 12 + payload().len());
}

#[test]
fn unsealed_flags_exclude_encryption_flags() {
    let client = client(128);
    let server = server(128);

    let sealed = server.seal_slow_path(BasicSecurityHeaderFlags::LICENSE_PKT, &payload());
    let unsealed = client.unseal_slow_path(&sealed).expect("unseal license PDU");

    assert_eq!(unsealed.flags, BasicSecurityHeaderFlags::LICENSE_PKT.bits());
    assert_eq!(unsealed.payload, payload());
}

#[test]
fn unencrypted_pdu_is_returned_as_is() {
    let unsealed = client(128)
        .unseal_slow_path(&[0x00, 0x00, 0x00, 0x00, 1, 2, 3])
        .expect("unencrypted PDU");

    assert_eq!(unsealed.flags, 0);
    assert_eq!(unsealed.payload, [1, 2, 3]);
}

#[test]
fn tampered_pdu_is_rejected() {
    let client = client(128);
    let server = server(128);

    let mut sealed = server.seal_slow_path(BasicSecurityHeaderFlags::empty(), &payload());
    *sealed.last_mut().expect("sealed PDU is not empty") ^= 0x01;

    assert_eq!(
        client.unseal_slow_path(&sealed),
        Err(SecurityError::IntegrityCheckFailed)
    );
}

#[test]
fn truncated_pdus_are_rejected() {
    let client = client(128);

    assert!(matches!(
        client.unseal_slow_path(&[0x08, 0x00, 0x00]),
        Err(SecurityError::Malformed(_))
    ));
    assert!(matches!(
        client.unseal_slow_path(&[0x08, 0x00, 0x00, 0x00, 1, 2, 3, 4]),
        Err(SecurityError::Malformed(_))
    ));
}

#[test]
fn fast_path_input_matches_reference() {
    let context = client(128);

    assert_eq!(
        context.seal_fast_path_input(&hex(FP_PLAIN1)).expect("seal short input"),
        hex(FP_SEALED1)
    );
    assert_eq!(
        context.seal_frame(&hex(FP_PLAIN2), false).expect("seal long input"),
        hex(FP_SEALED2)
    );
}

#[test]
fn fast_path_input_that_is_already_encrypted_is_rejected() {
    assert!(matches!(
        client(128).seal_fast_path_input(&hex(FP_SEALED1)),
        Err(SecurityError::Malformed(_))
    ));
}

#[test]
fn fast_path_output_is_decrypted() {
    let context = client(128);

    assert_eq!(
        context.unseal_fast_path_output(&hex(FP_OUT_SEALED)),
        Ok(Some(hex(FP_OUT_PLAIN)))
    );
    // The second frame is sent with the salted MAC.
    assert_eq!(
        context.unseal_frame(&hex(FP_OUT_SEALED_SALTED)).map(Cow::into_owned),
        Ok(hex(FP_OUT_PLAIN_SALTED))
    );
}

#[test]
fn unencrypted_fast_path_output_is_left_alone() {
    let context = client(128);

    assert_eq!(context.unseal_fast_path_output(&hex(FP_OUT_PLAIN)), Ok(None));
    assert_eq!(
        context.unseal_frame(&hex(FP_OUT_PLAIN)).map(Cow::into_owned),
        Ok(hex(FP_OUT_PLAIN))
    );
}

#[test]
fn tampered_fast_path_output_is_rejected() {
    let mut frame = hex(FP_OUT_SEALED);
    *frame.last_mut().expect("frame is not empty") ^= 0x01;

    assert_eq!(
        client(128).unseal_fast_path_output(&frame),
        Err(SecurityError::IntegrityCheckFailed)
    );
}

fn send_data_request(user_data: &[u8]) -> Vec<u8> {
    encode_vec(&X224(McsMessage::SendDataRequest(SendDataRequest {
        initiator_id: 1002,
        channel_id: 1003,
        user_data: Cow::Borrowed(user_data),
    })))
    .expect("encode Send Data Request")
}

fn send_data_indication(user_data: &[u8]) -> Vec<u8> {
    encode_vec(&X224(McsMessage::SendDataIndication(SendDataIndication {
        initiator_id: 1002,
        channel_id: 1003,
        user_data: Cow::Borrowed(user_data),
    })))
    .expect("encode Send Data Indication")
}

fn request_user_data(frame: &[u8]) -> Vec<u8> {
    match decode::<X224<McsMessage<'_>>>(frame).expect("decode frame").0 {
        McsMessage::SendDataRequest(request) => {
            assert_eq!((request.initiator_id, request.channel_id), (1002, 1003));
            request.user_data.into_owned()
        }
        _ => panic!("unexpected MCS message"),
    }
}

fn indication_user_data(frame: &[u8]) -> Vec<u8> {
    match decode::<X224<McsMessage<'_>>>(frame).expect("decode frame").0 {
        McsMessage::SendDataIndication(indication) => {
            assert_eq!((indication.initiator_id, indication.channel_id), (1002, 1003));
            indication.user_data.into_owned()
        }
        _ => panic!("unexpected MCS message"),
    }
}

#[test]
fn frame_without_security_header_gets_one() {
    let context = client(128);

    let sealed = context
        .seal_frame(&send_data_request(&payload()), false)
        .expect("seal frame");

    assert_eq!(
        request_user_data(&sealed),
        client(128).seal_slow_path(BasicSecurityHeaderFlags::empty(), &payload())
    );
}

#[test]
fn frame_with_security_header_keeps_its_flags() {
    let mut user_data = vec![0x40, 0x00, 0x00, 0x00];
    user_data.extend_from_slice(&payload());

    let sealed = client(128)
        .seal_frame(&send_data_request(&user_data), true)
        .expect("seal client info");

    assert_eq!(
        request_user_data(&sealed),
        client(128).seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload())
    );
}

#[test]
fn license_frame_is_not_encrypted() {
    let context = client(128);
    let license = [0x80, 0x00, 0x00, 0x00, 1, 2, 3];

    let sealed = context
        .seal_frame(&send_data_request(&license), true)
        .expect("seal license PDU");
    assert_eq!(request_user_data(&sealed), license);

    // The RC4 stream was not consumed by the license PDU.
    let sealed = context
        .seal_frame(&send_data_request(&payload()), false)
        .expect("seal frame");
    assert_eq!(
        request_user_data(&sealed),
        client(128).seal_slow_path(BasicSecurityHeaderFlags::empty(), &payload())
    );
}

#[test]
fn other_mcs_messages_are_not_modified() {
    let frame = encode_vec(&X224(McsMessage::DisconnectProviderUltimatum(
        DisconnectProviderUltimatum::from_reason(DisconnectReason::UserRequested),
    )))
    .expect("encode ultimatum");
    let context = client(128);

    assert_eq!(context.seal_frame(&frame, false), Ok(frame.clone()));
    assert_eq!(context.unseal_frame(&frame).map(Cow::into_owned), Ok(frame));
}

#[test]
fn consecutive_frames_are_sealed_in_order() {
    let first = send_data_request(&payload());
    let second = send_data_request(&[1, 2, 3]);

    let sealed = client(128)
        .seal_frames(&[first.clone(), second.clone()].concat(), false)
        .expect("seal frames");

    let reference = client(128);
    let expected = [
        reference.seal_frame(&first, false).expect("seal first"),
        reference.seal_frame(&second, false).expect("seal second"),
    ]
    .concat();
    assert_eq!(sealed, expected);
}

#[test]
fn incoming_pdu_without_flags_loses_its_header() {
    let client = client(128);
    let server = server(128);

    let sealed = server.seal_slow_path(BasicSecurityHeaderFlags::empty(), &payload());
    let indication = send_data_indication(&sealed);
    let frame = client
        .unseal_frame(&indication)
        .expect("unseal frame");

    assert_eq!(indication_user_data(&frame), payload());
}

#[test]
fn incoming_pdu_with_a_special_flag_keeps_its_header() {
    let client = client(128);
    let server = server(128);

    let sealed = server.seal_slow_path(BasicSecurityHeaderFlags::LICENSE_PKT, &payload());
    let indication = send_data_indication(&sealed);
    let frame = client
        .unseal_frame(&indication)
        .expect("unseal frame");

    let mut expected = vec![0x80, 0x00, 0x00, 0x00];
    expected.extend_from_slice(&payload());
    assert_eq!(indication_user_data(&frame), expected);
}

#[test]
fn incoming_unencrypted_pdu_loses_its_header() {
    let mut user_data = vec![0x00, 0x00, 0x00, 0x00];
    user_data.extend_from_slice(&payload());

    let indication = send_data_indication(&user_data);
    let frame = client(128)
        .unseal_frame(&indication)
        .expect("unseal frame");

    assert_eq!(indication_user_data(&frame), payload());
}

#[test]
fn security_exchange_pdu_encoding() {
    let pdu = SecurityExchangePdu {
        encrypted_client_random: vec![0xAB; 64],
    };

    let mut expected = vec![0x01, 0x00, 0x00, 0x00, 72, 0x00, 0x00, 0x00];
    expected.extend_from_slice(&[0xAB; 64]);
    expected.extend_from_slice(&[0; 8]);

    let encoded = encode_vec(&pdu).expect("encode security exchange");
    assert_eq!(encoded, expected);
    assert_eq!(
        decode::<SecurityExchangePdu>(&encoded).expect("decode security exchange"),
        pdu
    );
}

#[test]
fn security_exchange_pdu_requires_its_flag() {
    let mut encoded = encode_vec(&SecurityExchangePdu {
        encrypted_client_random: vec![0xAB; 64],
    })
    .expect("encode security exchange");
    encoded[0] = 0x00;

    assert!(decode::<SecurityExchangePdu>(&encoded).is_err());
}

#[test]
fn security_exchange_pdu_rejects_short_length() {
    let encoded = [0x01, 0x00, 0x00, 0x00, 4, 0x00, 0x00, 0x00, 0, 0, 0, 0];

    assert!(decode::<SecurityExchangePdu>(&encoded).is_err());
}

fn server_security_data(certificate: Vec<u8>) -> ServerSecurityData {
    ServerSecurityData {
        encryption_method: EncryptionMethod::BIT_128,
        encryption_level: EncryptionLevel::ClientCompatible,
        server_random: Some(server_random()),
        server_cert: certificate,
    }
}

#[test]
fn proprietary_certificate_is_signed_with_the_terminal_services_key() {
    let key = parse_server_certificate(&hex(PROPRIETARY_CERTIFICATE)).expect("valid certificate");

    assert_eq!(key.modulus, hex(PROPRIETARY_MODULUS_BE));
    assert_eq!(key.exponent, [0x00, 0x01, 0x00, 0x01]);
}

#[test]
fn proprietary_certificate_with_altered_key_is_rejected() {
    let mut certificate = hex(PROPRIETARY_CERTIFICATE);
    certificate[40] ^= 0x01;

    assert_eq!(
        parse_server_certificate(&certificate),
        Err(SecurityError::InvalidCertificateSignature)
    );
}

#[test]
fn proprietary_certificate_with_altered_signature_is_rejected() {
    let mut certificate = hex(PROPRIETARY_CERTIFICATE);
    let index = certificate.len() - 40;
    certificate[index] ^= 0x01;

    assert_eq!(
        parse_server_certificate(&certificate),
        Err(SecurityError::InvalidCertificateSignature)
    );
}

#[test]
fn truncated_certificate_is_rejected() {
    let certificate = hex(PROPRIETARY_CERTIFICATE);

    assert!(matches!(
        parse_server_certificate(&certificate[..certificate.len() - 20]),
        Err(SecurityError::InvalidCertificate(_))
    ));
}

#[test]
fn unknown_certificate_version_is_rejected() {
    assert!(matches!(
        parse_server_certificate(&[0x07, 0x00, 0x00, 0x00, 0x00]),
        Err(SecurityError::InvalidCertificate(_))
    ));
}

fn x509_chain() -> Vec<u8> {
    let certificate = hex(X509_CERTIFICATE);
    let length = u32::try_from(certificate.len()).expect("certificate length fits");

    let mut chain = vec![0x02, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00];
    for _ in 0..2 {
        chain.extend_from_slice(&length.to_le_bytes());
        chain.extend_from_slice(&certificate);
    }
    chain.extend_from_slice(&[0; 16]);
    chain
}

#[test]
fn x509_chain_yields_the_key_of_the_last_certificate() {
    let key = parse_server_certificate(&x509_chain()).expect("valid chain");

    assert_eq!(key.modulus, hex(X509_MODULUS_BE));
    assert_eq!(key.exponent, [0x01, 0x00, 0x01]);
    assert_eq!(key.to_subject_public_key_info(), hex(X509_SUBJECT_PUBLIC_KEY_INFO));
}

#[test]
fn proprietary_key_is_exposed_as_subject_public_key_info() {
    let security = ServerSecurity::parse(&server_security_data(hex(PROPRIETARY_CERTIFICATE)))
        .expect("valid security data")
        .expect("encryption is selected");

    assert_eq!(security.public_key_info(), hex(PROPRIETARY_SUBJECT_PUBLIC_KEY_INFO));
}

#[test]
fn exchange_encrypts_the_client_random_with_the_server_key() {
    let security = ServerSecurity::parse(&server_security_data(hex(PROPRIETARY_CERTIFICATE)))
        .expect("valid security data")
        .expect("encryption is selected");

    let (context, pdu) = security.exchange(&client_random()).expect("exchange");

    assert_eq!(pdu.encrypted_client_random, hex(ENCRYPTED_CLIENT_RANDOM));
    assert_eq!(
        context.info(),
        LegacySecurityInfo {
            key_length_bits: 128,
            encryption_level: EncryptionLevel::ClientCompatible,
        }
    );
    assert_eq!(
        context.seal_slow_path(BasicSecurityHeaderFlags::INFO_PKT, &payload()),
        hex(V128_PKT0)
    );
}

#[test]
fn rsa_encryption_round_trips_with_the_terminal_services_private_key() {
    const PRIVATE_EXPONENT: [u8; 64] = [
        0x87, 0xa7, 0x19, 0x32, 0xda, 0x11, 0x87, 0x55, 0x58, 0x00, 0x16, 0x16, 0x25, 0x65, 0x68, 0xf8, 0x24, 0x3e,
        0xe6, 0xfa, 0xe9, 0x67, 0x49, 0x94, 0xcf, 0x92, 0xcc, 0x33, 0x99, 0xe8, 0x08, 0x60, 0x17, 0x9a, 0x12, 0x9f,
        0x24, 0xdd, 0xb1, 0x24, 0x99, 0xc7, 0x3a, 0xb8, 0x0a, 0x7b, 0x0d, 0xdd, 0x35, 0x07, 0x79, 0x17, 0x0b, 0x51,
        0x9b, 0xb3, 0xc7, 0x10, 0x01, 0x13, 0xe7, 0x3f, 0xf3, 0x5f,
    ];

    let key = ServerPublicKey::new(
        reversed(&TERMINAL_SERVICES_MODULUS),
        TERMINAL_SERVICES_EXPONENT.to_be_bytes().to_vec(),
    )
    .expect("valid key");

    let encrypted = key.encrypt(&client_random());
    assert_eq!(encrypted.len(), 64);

    let decrypted = BigUint::from_bytes_le(&encrypted).modpow(
        &BigUint::from_bytes_le(&PRIVATE_EXPONENT),
        &BigUint::from_bytes_le(&TERMINAL_SERVICES_MODULUS),
    );
    let mut decrypted = decrypted.to_bytes_le();
    decrypted.resize(RANDOM_SIZE, 0);
    assert_eq!(decrypted, client_random());
}

#[test]
fn short_rsa_modulus_is_rejected() {
    assert!(matches!(
        ServerPublicKey::new(vec![0x80; 32], vec![0x01, 0x00, 0x01]),
        Err(SecurityError::InvalidCertificate(_))
    ));
}

#[test]
fn no_encryption_is_reported_as_such() {
    assert_eq!(ServerSecurity::parse(&ServerSecurityData::no_security()), Ok(None));
}

#[test]
fn fips_is_rejected() {
    let mut data = server_security_data(hex(PROPRIETARY_CERTIFICATE));
    data.encryption_method = EncryptionMethod::FIPS;
    assert_eq!(ServerSecurity::parse(&data), Err(SecurityError::FipsNotSupported));

    let mut data = server_security_data(hex(PROPRIETARY_CERTIFICATE));
    data.encryption_level = EncryptionLevel::Fips;
    assert_eq!(ServerSecurity::parse(&data), Err(SecurityError::FipsNotSupported));
}

#[test]
fn ambiguous_or_missing_method_is_rejected() {
    let mut data = server_security_data(hex(PROPRIETARY_CERTIFICATE));
    data.encryption_method = EncryptionMethod::BIT_40 | EncryptionMethod::BIT_128;
    assert!(matches!(
        ServerSecurity::parse(&data),
        Err(SecurityError::UnsupportedEncryption(_))
    ));

    let mut data = server_security_data(hex(PROPRIETARY_CERTIFICATE));
    data.encryption_method = EncryptionMethod::empty();
    assert!(matches!(
        ServerSecurity::parse(&data),
        Err(SecurityError::UnsupportedEncryption(_))
    ));
}

#[test]
fn missing_random_or_certificate_is_rejected() {
    let mut data = server_security_data(hex(PROPRIETARY_CERTIFICATE));
    data.server_random = None;
    assert!(matches!(
        ServerSecurity::parse(&data),
        Err(SecurityError::MissingServerData(_))
    ));

    assert!(matches!(
        ServerSecurity::parse(&server_security_data(Vec::new())),
        Err(SecurityError::MissingServerData(_))
    ));
}

#[test]
fn der_integers_are_minimal_and_positive() {
    assert_eq!(der_integer(&[0x00, 0x00, 0x80, 0x01]), [0x02, 0x03, 0x00, 0x80, 0x01]);
    assert_eq!(der_integer(&[0x7F]), [0x02, 0x01, 0x7F]);
    assert_eq!(der_integer(&[]), [0x02, 0x01, 0x00]);
}

#[test]
fn der_lengths_use_the_shortest_form() {
    assert_eq!(&der_tlv(0x30, &[0; 127])[..2], [0x30, 0x7F]);
    assert_eq!(&der_tlv(0x30, &[0; 200])[..3], [0x30, 0x81, 200]);
    assert_eq!(&der_tlv(0x30, &[0; 300])[..4], [0x30, 0x82, 0x01, 0x2C]);
}
