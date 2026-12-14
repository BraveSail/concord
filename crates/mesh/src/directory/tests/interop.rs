use super::*;

pub(super) async fn verify(local: &Arc<Directory>, port: u16) -> io::Result<()> {
    let environment = env(local);
    let cx = DialCx::new(&environment, Initiator::Other, None);
    let target = Address::new("peer.test", port);
    let route = local.service("peer.test", port, Network::Tcp)?;
    let mut stream = route.connect(&cx, &target).await?;
    let chunk = [0x53; 4096];
    for _ in 0..64 {
        stream.write_all(&chunk).await?;
    }
    stream.shutdown().await?;
    let mut answer = Vec::new();
    stream.take(64).read_to_end(&mut answer).await?;
    assert_eq!(answer, b"complete after FIN");
    Ok(())
}

async fn fixed_stream(local: &Directory, service: u16) -> io::Result<BoxStream> {
    use concord_proxy::pair::{Connector, Service};
    let peer = local.inner.view.load().members.get("b").unwrap().clone();
    let endpoint = peer.endpoint.unwrap();
    assert!(endpoint.ip().is_loopback());
    let wire = tokio::net::TcpStream::connect(endpoint).await?;
    let client = Connector::new(&peer.encryption)?;
    client
        .open(Box::new(wire), &peer.outbound, Service::Udp(service))
        .await
}

pub(super) async fn datagram_boundaries(local: &Directory, port: u16) -> io::Result<()> {
    let mut stream = fixed_stream(local, port).await?;
    stream.write_all(&[0]).await?;
    stream.flush().await?;
    let mut tail = vec![3, 7, 8, 9, 0, 2, 10, 11];
    stream.write_all(&tail).await?;
    stream.flush().await?;
    let mut reply = [0; 9];
    stream.read_exact(&mut reply).await?;
    tail.insert(0, 0);
    assert_eq!(reply.as_slice(), tail);
    drop(stream);
    for (request, partial) in [
        (&[0u8][..], true),
        (&[0, 4, 1, 2][..], true),
        (&[255, 255][..], false),
    ] {
        let mut stream = fixed_stream(local, port).await?;
        stream.write_all(request).await?;
        stream.flush().await?;
        if partial {
            stream.shutdown().await?;
        }
        let mut buf = [0; 1];
        match timeout(Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(0)) => {}
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::UnexpectedEof
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::BrokenPipe
                ) => {}
            other => panic!("fixed UDP invalid input was not closed: {request:?}, {other:?}"),
        }
    }
    Ok(())
}

#[tokio::test]
async fn directory_udp_rejects_non_ipv4_lengths_and_incomplete_records() {
    let (_left, a, ia, _) = setup("a");
    let (_right, b, ib, _) = setup("b");
    let profile = doc(&ia, &ib, free().await, free().await);
    change(&a, view(&profile, ia)).await.unwrap();
    change(&b, view(&profile, ib)).await.unwrap();
    a.start().await;
    b.start().await;
    timeout(
        Duration::from_secs(8),
        datagram_boundaries(&a, udp_echo().await),
    )
    .await
    .unwrap()
    .unwrap();
    b.stop().await;
    a.stop().await;
}
