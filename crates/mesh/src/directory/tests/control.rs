use super::*;
use hickory_proto::{
    op::{Message, MessageType},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, CNAME},
    },
};

async fn dns_response(
    d: &Directory,
    q: &str,
    reply: impl FnOnce(&mut Message),
) -> io::Result<Vec<IpAddr>> {
    let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let query = d.inner.ask(s.local_addr().unwrap(), q, RecordType::A);
    let respond = async {
        let mut bytes = [0; 1024];
        let (len, addr) = s.recv_from(&mut bytes).await.unwrap();
        let mut response = Message::from_vec(&bytes[..len]).unwrap();
        response.metadata.message_type = MessageType::Response;
        reply(&mut response);
        s.send_to(&response.to_vec().unwrap(), addr).await.unwrap();
    };
    let (result, ()) = timeout(Duration::from_secs(3), async {
        tokio::join!(query, respond)
    })
    .await
    .unwrap();
    result
}
fn address(name: Name, last: u8) -> Record {
    Record::from_rdata(name, 60, RData::A(A(Ipv4Addr::new(192, 0, 2, last))))
}

#[tokio::test]
async fn physical_dns_accepts_wire_names_and_only_the_valid_answer_chain() {
    let (_temp, d, _, _) = setup("a");
    for name in ["control.test", "CONTROL.TEST."] {
        let result = dns_response(&d, name, |msg| {
            let q = msg.queries[0].name.clone();
            assert!(q.is_fqdn());
            msg.answers.push(address(q, 3));
            msg.answers
                .push(address(Name::from_ascii("unrelated.test.").unwrap(), 99));
        })
        .await
        .unwrap();
        assert_eq!(result, vec![IpAddr::from([192, 0, 2, 3])]);
    }
    let result = dns_response(&d, "control.test", |msg| {
        let q = msg.queries[0].name.clone();
        let alias = Name::from_ascii("origin.test.").unwrap();
        msg.answers.push(address(alias.clone(), 10));
        msg.answers
            .push(Record::from_rdata(q, 60, RData::CNAME(CNAME(alias))));
    })
    .await
    .unwrap();
    assert_eq!(result, vec![IpAddr::from([192, 0, 2, 10])]);
}

#[tokio::test]
async fn control_aliases_cannot_reenter_the_directory_or_mismatch_the_question() {
    let (_temp, d, _, _) = setup("a");
    write(&d.inner.memory).names.insert("private.test".into());
    for target in ["private.test.", "control.test."] {
        let answer = dns_response(&d, "control.test", |msg| {
            let q = msg.queries[0].name.clone();
            let alias = Name::from_ascii(target).unwrap();
            msg.answers
                .push(Record::from_rdata(q, 60, RData::CNAME(CNAME(alias))));
        })
        .await
        .unwrap_err();
        assert_eq!(answer.kind(), io::ErrorKind::PermissionDenied);
    }
    assert!(
        dns_response(&d, "control.test", |msg| msg.metadata.id ^= 1)
            .await
            .is_err()
    );
    assert!(
        dns_response(&d, "control.test", |msg| msg.queries[0].name =
            Name::from_ascii("other.test.").unwrap())
        .await
        .is_err()
    );
}
