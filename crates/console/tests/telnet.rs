use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::AtomicBool;
use std::thread;
use std::time::Duration;

use termirust_console::{Exit, telnet};
use termirust_terminal::{Backend, TermSize};

const WAIT: Duration = Duration::from_secs(5);

fn pair() -> (Backend, Exit, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listen");
    let (backend, exit) = telnet::connect(
        "127.0.0.1",
        listener.local_addr().expect("address").port(),
        TermSize::default(),
        WAIT,
        &AtomicBool::new(false),
    )
    .expect("connect");
    let (server, _) = listener.accept().expect("accept");
    server.set_read_timeout(Some(WAIT)).expect("timeout");
    server.set_write_timeout(Some(WAIT)).expect("timeout");
    (backend, exit, server)
}

fn expect(reader: &mut impl Read, bytes: &[u8]) {
    let mut data = vec![0; bytes.len()];
    reader.read_exact(&mut data).expect("read");
    assert_eq!(data, bytes);
}

#[test]
fn split_commands_refusals_duplicates_and_resize() {
    let (mut backend, _, mut server) = pair();
    (backend.resize)(TermSize {
        columns: 255,
        lines: 30,
        ..TermSize::default()
    });
    server
        .write_all(&[
            255, 251, 1, 255, 251, 1, 255, 251, 3, 255, 253, 3, 255, 253, 39, 255, 251, 39, 255,
            250, 39, 1, 255, 240, 255, 253, 24, 255, 250, 24, 1, 255, 240, 255, 253, 31, 255, 253,
            31, b'!',
        ])
        .expect("requests");
    // The server sends the whole sequence, but the parser sees one byte per read.
    expect(&mut backend.reader, b"!");
    expect(
        &mut server,
        &[
            255, 253, 1, 255, 253, 3, 255, 251, 3, 255, 252, 39, 255, 254, 39, 255, 251, 24,
        ],
    );
    expect(&mut server, b"\xff\xfa\x18\x00xterm-256color\xff\xf0");
    expect(
        &mut server,
        &[255, 251, 31, 255, 250, 31, 0, 255, 255, 0, 30, 255, 240],
    );
    (backend.resize)(TermSize {
        columns: 80,
        lines: 511,
        ..TermSize::default()
    });
    expect(&mut server, &[255, 250, 31, 0, 80, 1, 255, 255, 255, 240]);
    server
        .write_all(&[255, 254, 31, 255, 254, 31, 255, 252, 1, b'.'])
        .expect("disable");
    expect(&mut backend.reader, b".");
    (backend.resize)(TermSize::default());
    backend.writer.write_all(b"x").expect("marker");
    expect(&mut server, &[255, 252, 31, 255, 254, 1, b'x']);
}

#[test]
fn nvt_and_binary_are_directional() {
    let (mut backend, _, mut server) = pair();
    backend.writer.write_all(b"one\r").expect("CR");
    backend.writer.write_all(b"\n\xff\n\r").expect("LF");
    backend.writer.flush().expect("flush");
    expect(&mut server, b"one\r\n\xff\xff\r\n\r\0");
    server
        .write_all(b"\r\0\r\n\xff\xff\xff\xfb\0\r\0")
        .expect("remote binary");
    for byte in b"\r\r\n\xff\r\0" {
        expect(&mut backend.reader, &[*byte]);
    }
    backend.writer.write_all(b"\rX").expect("NVT");
    expect(&mut server, b"\xff\xfd\0\r\0X");
    server.write_all(b"\xff\xfd\0!").expect("local binary");
    expect(&mut backend.reader, b"!");
    backend.writer.write_all(b"\r\0\n\xff").expect("binary");
    expect(&mut server, b"\xff\xfb\0\r\0\n\xff\xff");
}

#[test]
fn oversized_subnegotiation_is_discarded_until_real_end() {
    let (mut backend, _, mut server) = pair();
    let peer = thread::spawn(move || {
        server
            .write_all(b"\xff\xfd\x18\xff\xfa\x18\x01")
            .expect("begin");
        server.write_all(&vec![1; 256 * 1024]).expect("flood");
        server
            .write_all(b"\xff\xff\xf0hidden\xff\xf0ok")
            .expect("end");
        expect(&mut server, b"\xff\xfb\x18!");
    });
    expect(&mut backend.reader, b"ok");
    backend.writer.write_all(b"!").expect("marker");
    peer.join().expect("server");
}

#[test]
fn reply_flood_disconnects() {
    let (mut backend, exit, mut server) = pair();
    server
        .write_all(&[255, 253, 39].repeat(500))
        .expect("flood");
    server.shutdown(Shutdown::Write).expect("finish");
    let error = backend.reader.read(&mut [0; 4096]).expect_err("limit");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    exit.try_recv().expect("exit");
    let mut replies = Vec::new();
    let _ = server.read_to_end(&mut replies);
    assert!(replies.len() <= 128 * 3);
}

#[test]
fn resize_drop_interrupts_read_and_closes_socket() {
    let (mut backend, exit, mut server) = pair();
    let read = thread::spawn(move || backend.reader.read(&mut [0]));
    drop(backend.resize);
    assert_eq!(server.read(&mut [0]).expect("peer EOF"), 0);
    assert_eq!(read.join().expect("reader").expect("EOF"), 0);
    assert!(backend.writer.write_all(b"x").is_err());
    exit.try_recv().expect("exit");
}

#[test]
fn peer_eof_reports_exit() {
    let (mut backend, exit, server) = pair();
    drop(server);
    assert_eq!(backend.reader.read(&mut [0]).expect("EOF"), 0);
    exit.try_recv().expect("exit");
}
