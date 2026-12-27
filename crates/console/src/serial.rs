//! Raw serial connections.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use parking_lot::Mutex;
pub use serial2::{CharSize as DataBits, FlowControl, Parity, StopBits};
use serial2::{SerialPort, Settings};
use termirust_terminal::Backend;

use crate::{Error, Exit, POLL};

pub struct Port {
    pub path: PathBuf,
    pub description: String,
}

/// Enumerate on a background thread. Does not open any ports.
pub fn ports() -> Result<Vec<Port>, Error> {
    let paths = SerialPort::available_ports().map_err(|_| Error::Serial)?;
    #[cfg(windows)]
    let names = windows_names();
    Ok(paths
        .into_iter()
        .map(|path| {
            #[cfg(windows)]
            let name = names.get(&path).cloned();
            #[cfg(target_os = "linux")]
            let name = usb_product(&path);
            #[cfg(any(windows, target_os = "linux"))]
            let description = name.unwrap_or_else(|| description(&path));
            #[cfg(not(any(windows, target_os = "linux")))]
            let description = description(&path);
            Port { description, path }
        })
        .collect())
}

fn description(path: &Path) -> String {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let label = name
        .strip_prefix("cu.")
        .or_else(|| name.strip_prefix("tty."))
        .unwrap_or(&name);
    format!("Serial port {label}")
}

#[cfg(target_os = "linux")]
fn usb_product(path: &Path) -> Option<String> {
    let device = Path::new("/sys/class/tty")
        .join(path.file_name()?)
        .join("device")
        .canonicalize()
        .ok()?;
    device.ancestors().find_map(|dir| {
        let product = std::fs::read_to_string(dir.join("product")).ok()?;
        let product = product.trim();
        (!product.is_empty()).then(|| product.to_owned())
    })
}

#[cfg(windows)]
fn windows_names() -> std::collections::HashMap<PathBuf, String> {
    let mut names = std::collections::HashMap::new();
    for bus in ["USB", "FTDIBUS", "BTHENUM", "ACPI"] {
        let Ok(root) =
            windows_registry::LOCAL_MACHINE.open(format!(r"SYSTEM\CurrentControlSet\Enum\{bus}"))
        else {
            continue;
        };
        let Ok(devices) = root.keys() else { continue };
        for device in devices {
            let Ok(key) = root.open(device) else { continue };
            let Ok(instances) = key.keys() else { continue };
            for id in instances {
                let Ok(instance) = key.open(id) else { continue };
                let Ok(name) = instance.get_string("FriendlyName") else {
                    continue;
                };
                if let Ok(port) = instance
                    .open("Device Parameters")
                    .and_then(|k| k.get_string("PortName"))
                {
                    names.insert(PathBuf::from(port), name);
                }
            }
        }
    }
    names
}

#[derive(Debug, Clone, Copy)]
pub struct Config {
    pub baud: u32,
    pub data_bits: DataBits,
    pub parity: Parity,
    pub stop_bits: StopBits,
    /// XonXoff is software control, RtsCts is hardware control.
    pub flow_control: FlowControl,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            baud: 115_200,
            data_bits: DataBits::Bits8,
            parity: Parity::None,
            stop_bits: StopBits::One,
            flow_control: FlowControl::None,
        }
    }
}

/// Blocking. Run on a background thread.
pub fn open(
    path: &Path,
    config: Config,
    cancel: &AtomicBool,
) -> Result<(Backend, Break, Exit), Error> {
    let path = path.to_owned();
    crate::open(cancel, Duration::from_secs(10), move |_, _| {
        let port = SerialPort::open(path, |mut s: Settings| {
            s.set_raw();
            s.set_baud_rate(config.baud)?;
            s.set_char_size(config.data_bits);
            s.set_parity(config.parity);
            s.set_stop_bits(config.stop_bits);
            s.set_flow_control(config.flow_control);
            Ok(s)
        })
        .map_err(|_| Error::Serial)?;
        backend(port).map_err(|_| Error::Serial)
    })
}

fn backend(mut port: SerialPort) -> io::Result<(Backend, Break, Exit)> {
    port.set_read_timeout(POLL)?;
    port.set_write_timeout(POLL)?;
    let (exit, rx) = async_channel::bounded(1);
    let line = Arc::new(Line {
        port: Mutex::new(Some(Arc::new(port))),
        exit,
    });
    let close = Close(line.clone());
    let backend = Backend {
        reader: Box::new(End(line.clone())),
        writer: Box::new(End(line.clone())),
        resize: Box::new(move |_| {
            let _ = &close;
        }),
    };
    Ok((backend, Break(line), rx))
}

struct Line {
    port: Mutex<Option<Arc<SerialPort>>>,
    exit: async_channel::Sender<()>,
}

impl Line {
    fn close(&self) {
        if self.port.lock().take().is_some() {
            let _ = self.exit.try_send(());
        }
    }
}

struct Close(Arc<Line>);

impl Drop for Close {
    fn drop(&mut self) {
        self.0.close();
    }
}

pub struct Break(Arc<Line>);

impl Break {
    /// Assert or clear the break signal. Run on a background thread.
    pub fn set(&self, enabled: bool) -> Result<(), Error> {
        let port = self.0.port.lock().clone().ok_or(Error::Serial)?;
        port.set_break(enabled).map_err(|_| Error::Serial)
    }
}

struct End(Arc<Line>);

impl End {
    // Hold the device only for one timed operation. Even idle handles can
    // outlive the session without keeping a COM port exclusively locked.
    fn transfer(&self, mut op: impl FnMut(&SerialPort) -> io::Result<usize>) -> io::Result<usize> {
        loop {
            let Some(port) = self.0.port.lock().clone() else {
                return Ok(0);
            };
            match op(&port) {
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                    // Some Windows drivers keep returning timeouts after removal.
                    #[cfg(windows)]
                    if port.get_configuration().is_err() {
                        self.0.close();
                        return Ok(0);
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) =>
                {
                    continue;
                }
                Ok(0) | Err(_) => {
                    self.0.close();
                    return Ok(0);
                }
                Ok(n) => return Ok(n),
            }
        }
    }
}

impl Read for End {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.transfer(|port| port.read(buf))
    }
}

impl Write for End {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.transfer(|port| port.write(buf))? {
            0 => Err(io::ErrorKind::BrokenPipe.into()),
            n => Ok(n),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        // Unbuffered. A driver drain can hang forever under flow control.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_labels() {
        assert_eq!(
            description(Path::new("/dev/cu.usbserial-A")),
            "Serial port usbserial-A"
        );
        assert_eq!(description(Path::new("COM42")), "Serial port COM42");
    }

    #[test]
    fn cancelled_before_open() {
        let config = Config {
            baud: 123_456,
            ..Config::default()
        };
        let result = open(Path::new(""), config, &AtomicBool::new(true));
        assert!(matches!(result, Err(Error::Cancelled)));
    }

    #[cfg(unix)]
    #[test]
    fn pty_transfers_raw_bytes_and_reports_hangup() {
        let (master, slave) = SerialPort::pair().expect("pty");
        let (mut backend, _control, exit) = backend(slave).expect("backend");
        let bytes = b"\r\n\0\x08\xff";
        let mut buf = [0; 5];
        master.write_all(bytes).expect("send");
        backend.reader.read_exact(&mut buf).expect("receive");
        assert_eq!(&buf, bytes);
        backend.writer.write_all(bytes).expect("send");
        master.read_exact(&mut buf).expect("receive");
        assert_eq!(&buf, bytes);
        drop(master);
        assert_eq!(backend.reader.read(&mut buf).expect("hangup"), 0);
        exit.try_recv().expect("exit");
        assert!(backend.writer.write_all(bytes).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dropping_resize_stops_both_directions() {
        let (_master, slave) = SerialPort::pair().expect("pty");
        let (mut backend, control, exit) = backend(slave).expect("backend");
        let reader = std::thread::spawn(move || backend.reader.read(&mut [0]));
        let writer = std::thread::spawn(move || backend.writer.write_all(&vec![0; 1 << 20]));
        std::thread::sleep(POLL);
        drop(backend.resize);
        assert_eq!(reader.join().expect("reader").expect("EOF"), 0);
        assert!(writer.join().expect("writer").is_err());
        assert!(control.set(true).is_err());
        exit.try_recv().expect("exit");
    }
}
