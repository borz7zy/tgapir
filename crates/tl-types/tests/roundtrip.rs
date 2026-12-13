use tl_types::api::{enums, functions, types};
use tl_types::mtproto;
use tl_types::rt::*;

#[test]
fn bytes_padding() {
    for len in [0usize, 1, 3, 4, 253, 254, 255, 1000, 70000] {
        let data = vec![7u8; len];
        let mut out = Vec::new();
        write_bytes(&mut out, &data);
        assert_eq!(out.len() % 4, 0);
        assert_eq!(out.len(), Bytes::encoded_len(len));
        let mut r = Reader::new(&out);
        assert_eq!(r.bytes().unwrap(), &data[..]);
        assert_eq!(r.remaining(), 0);
    }
}

#[test]
fn res_pq_decodes() {
    // resPQ from the MTProto documentation example.
    let hex = "632416053e0549828cca27e966b301a48fece2fca5cf4d33f4a11ea877ba4aa5739073300817ed48941a08f98100000015c4b51c01000000216be86c022bb4c3";
    let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let v: mtproto::enums::ResPQ = Reader::new(&bytes).read().unwrap();
    let mtproto::enums::ResPQ::ResPQ(p) = v;
    assert_eq!(p.pq.as_bytes(), &[0x17, 0xed, 0x48, 0x94, 0x1a, 0x08, 0xf9, 0x81]);
    let fps: Vec<i64> = p.server_public_key_fingerprints.iter().map(Result::unwrap).collect();
    assert_eq!(fps, vec![0xc3b42b026ce86b21u64 as i64]);
    assert_eq!(v.to_vec(), bytes);
}

#[test]
fn request_with_flags_and_nested_objects() {
    let peer = enums::InputPeer::User(types::InputPeerUser { user_id: 42, access_hash: -7 });
    let entity = enums::MessageEntity::Bold(types::MessageEntityBold { offset: 0, length: 5 });
    let entities = [entity];
    let mut req = functions::messages::SendMessage::new(Obj::new(&peer), "hello".into(), 99);
    req.silent = true;
    req.entities = Some(Vector::Slice(&entities));
    let buf = req.to_vec();
    assert_eq!(buf.len(), req.size());
    assert_eq!(&buf[..4], &<functions::messages::SendMessage as Identifiable>::CONSTRUCTOR_ID.to_le_bytes()[..]);
    // flags: silent = bit 5, entities = bit 3
    let flags = u32::from_le_bytes(buf[4..8].try_into().unwrap());
    assert_eq!(flags, (1 << 5) | (1 << 3));
}

#[test]
fn lazy_message_roundtrip() {
    // Build a `message` as the server would send it, then read it back lazily.
    let from = enums::Peer::User(types::PeerUser { user_id: 1 });
    let to = enums::Peer::Chat(types::PeerChat { chat_id: 2 });
    let mut m = types::Message::new(10, Obj::new(&to), 1700000000, "текст".into());
    m.from_id = Some(Obj::new(&from));
    m.out = true;
    m.views = Some(5);
    m.forwards = Some(0); // shares flags.10 with `views`
    let msg = enums::Message::Message(m);
    let buf = msg.to_vec();
    assert_eq!(buf.len(), msg.size());

    let back: enums::Message = Reader::new(&buf).read().unwrap();
    let enums::Message::Message(b) = back else { panic!() };
    assert!(b.out);
    assert_eq!(b.id, 10);
    assert_eq!(b.views, Some(5));
    assert_eq!(b.message.as_str().unwrap(), "текст");
    let enums::Peer::User(u) = b.from_id.unwrap().get().unwrap() else { panic!() };
    assert_eq!(u.user_id, 1);
    // Raw objects re-encode byte-for-byte.
    assert_eq!(back.to_vec(), buf);
    // skip == read length
    let mut r = Reader::new(&buf);
    <enums::Message as TlRead>::skip(&mut r).unwrap();
    assert_eq!(r.remaining(), 0);
}

#[test]
fn unknown_constructor_is_an_error() {
    let buf = 0xdeadbeefu32.to_le_bytes();
    let e = Reader::new(&buf).read::<enums::Peer>().unwrap_err();
    assert!(matches!(e, Error::UnknownConstructor { id: 0xdeadbeef, .. }));
}

#[test]
fn truncated_input_never_panics() {
    let from = enums::Peer::User(types::PeerUser { user_id: 1 });
    let mut m = types::Message::new(10, Obj::new(&from), 1, "x".into());
    m.post_author = Some("author".into());
    let buf = enums::Message::Message(m).to_vec();
    for n in 0..buf.len() {
        assert!(Reader::new(&buf[..n]).read::<enums::Message>().is_err());
    }
}

#[test]
fn generic_wrapper() {
    let inner = functions::help::GetConfig::new();
    let init = functions::InitConnection::new(
        1,
        "dev".into(),
        "sys".into(),
        "app".into(),
        "en".into(),
        "".into(),
        "en".into(),
        Query(&inner),
    );
    let w = functions::InvokeWithLayer::new(tl_types::LAYER, Query(&init));
    let b = w.to_vec();
    assert_eq!(b.len(), w.size());
    assert_eq!(&b[b.len() - 4..], &<functions::help::GetConfig as Identifiable>::CONSTRUCTOR_ID.to_le_bytes()[..]);
}
