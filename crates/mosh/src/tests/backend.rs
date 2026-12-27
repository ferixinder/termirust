use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use termirust_terminal::TermSize;

use super::{Screen, Server, key};
use crate::wire::Event;
use crate::{End, Link, Phase, connect};

type Action = Box<dyn FnOnce(&mut Server) + Send>;

/// Runs [`Server`] on a real socket until the session is over.
fn serve(padding: usize) -> (u16, mpsc::Sender<Action>, JoinHandle<Server>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind");
    let port = socket.local_addr().expect("address").port();
    let timeout = Some(Duration::from_millis(5));
    socket.set_read_timeout(timeout).expect("timeout");
    let (tx, rx) = mpsc::channel::<Action>();
    let server = thread::spawn(move || {
        let start = Instant::now();
        let mut server = Server::new(1, start);
        server.padding = padding;
        let mut peer: Option<SocketAddr> = None;
        let mut buffer = [0; 2048];
        let mut over = None;
        while over.is_none_or(|over: Instant| over.elapsed() < Duration::from_millis(300)) {
            assert!(start.elapsed() < Duration::from_secs(60));
            if let Ok((n, from)) = socket.recv_from(&mut buffer) {
                peer = Some(from);
                server.receive(&buffer[..n], Instant::now());
            }
            for action in rx.try_iter() {
                action(&mut server);
            }
            if let Some(peer) = peer {
                for datagram in server.poll(Instant::now()) {
                    let _ = socket.send_to(&datagram, peer);
                }
            }
            if server.client_closed || server.confirmed_close {
                over.get_or_insert_with(Instant::now);
            }
        }
        server
    });
    (port, tx, server)
}

#[test]
fn a_session_over_a_socket() {
    let (port, tx, server) = serve(0);
    let link = Link::default();
    assert_eq!(link.status().phase, Phase::Connecting);
    let address = Ipv4Addr::LOCALHOST.into();
    let size = TermSize::default();
    let (mut backend, exit) = connect(address, port, key(), size, link.clone()).expect("connect");
    let text = vec![b'k'; 50_000];
    backend.writer.write_all(&text).expect("write");
    (backend.resize)(TermSize {
        columns: 100,
        lines: 0,
        ..size
    });
    tx.send(Box::new(|server| server.screen = 5)).expect("send");
    let mut buffer = [0; 100];
    let n = backend.reader.read(&mut buffer).expect("read");
    let mut screen = Screen::default();
    screen.show(&buffer[..n]);
    assert_eq!(screen.now, 5);
    let status = link.status();
    assert_eq!(status.phase, Phase::Connected);
    assert!(status.last_contact.expect("contact") < Duration::from_secs(5));
    // The writer takes input before it is sent.
    let (typed, all) = mpsc::channel();
    while all.try_iter().last() != Some(text.len()) {
        let typed = typed.clone();
        tx.send(Box::new(move |server| {
            let _ = typed.send(server.typed().len());
        }))
        .expect("send");
        thread::sleep(Duration::from_millis(50));
    }

    let mut reader = backend.reader;
    let reader = thread::spawn(move || reader.read(&mut [0; 10]));
    thread::sleep(Duration::from_millis(50));
    drop(backend.resize);
    assert_eq!(reader.join().expect("reader").expect("end"), 0);
    assert!(backend.writer.write_all(b"x").is_err());
    exit.recv_blocking().expect("exit");
    assert_eq!(link.status().phase, Phase::Closed(End::Local));
    let server = server.join().expect("server");
    assert!(server.client_closed);
    assert_eq!(server.typed(), text);
    let resize = |columns, lines| Event::Resize { columns, lines };
    assert!(server.events().contains(&resize(80, 24)));
    assert!(server.events().contains(&resize(100, 1)));
}

#[test]
fn the_last_output_is_delivered_to_a_slow_terminal() {
    let (port, tx, server) = serve(80_000);
    let link = Link::default();
    let address = Ipv4Addr::LOCALHOST.into();
    let size = TermSize::default();
    let (mut backend, exit) = connect(address, port, key(), size, link.clone()).expect("connect");
    for screen in 1..=3 {
        tx.send(Box::new(move |server| {
            server.screen = screen;
            server.closing = screen == 3;
        }))
        .expect("send");
        thread::sleep(Duration::from_millis(700));
    }
    thread::sleep(Duration::from_millis(1500));
    let mut output = Vec::new();
    backend.reader.read_to_end(&mut output).expect("read");
    let mut screen = Screen::default();
    screen.show(&output);
    assert_eq!(screen.now, 3);
    exit.recv_blocking().expect("exit");
    assert_eq!(link.status().phase, Phase::Closed(End::Remote));
    drop(tx);
    server.join().expect("server");
}
