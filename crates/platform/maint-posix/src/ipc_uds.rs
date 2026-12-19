#[cfg(not(unix))]
use maint_core::error::MaintError;
use maint_core::error::Result;
use maint_core::{IpcBusListener, IpcBusListenerPort};
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
struct UdsClient {
    id: u64,
    stream: std::os::unix::net::UnixStream,
    buf: Vec<u8>,
}

#[cfg(unix)]
struct UdsBusListener {
    listener: std::os::unix::net::UnixListener,
    sock_path: PathBuf,
    next_id: u64,
    clients: Vec<UdsClient>,
}

#[cfg(unix)]
impl Drop for UdsBusListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

#[cfg(unix)]
impl IpcBusListener for UdsBusListener {
    fn poll_accept_all(&mut self) -> Vec<u64> {
        let mut accepted = Vec::new();
        while let Ok((stream, _)) = self.listener.accept() {
            let _ = stream.set_nonblocking(true);
            let id = self.next_id;
            self.next_id = self.next_id.saturating_add(1);
            self.clients.push(UdsClient {
                id,
                stream,
                buf: Vec::with_capacity(512),
            });
            accepted.push(id);
            if self.clients.len() >= 16 {
                break;
            }
        }
        accepted
    }

    fn poll_inbound_client_lines(&mut self) -> Vec<(u64, String)> {
        use std::io::Read;
        let mut out = Vec::new();
        let mut tmp = [0u8; 1024];
        let mut dead = Vec::new();
        for c in &mut self.clients {
            match c.stream.read(&mut tmp) {
                Ok(0) => dead.push(c.id),
                Ok(n) => {
                    c.buf.extend_from_slice(&tmp[..n]);
                    while let Some(nl) = c.buf.iter().position(|&b| b == b'\n') {
                        let line = String::from_utf8_lossy(&c.buf[..nl]).trim().to_owned();
                        c.buf.drain(..=nl);
                        if !line.is_empty() {
                            out.push((c.id, line));
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => dead.push(c.id),
            }
        }
        if !dead.is_empty() {
            self.clients.retain(|c| !dead.contains(&c.id));
        }
        out
    }

    fn try_push_to_client(&mut self, client_id: u64, line: &str) -> bool {
        use std::io::Write;
        let Some(c) = self.clients.iter_mut().find(|c| c.id == client_id) else {
            return false;
        };
        let payload = format!("{line}\n");
        c.stream.write_all(payload.as_bytes()).is_ok()
    }

    fn client_ids(&self) -> Vec<u64> {
        self.clients.iter().map(|c| c.id).collect()
    }

    fn is_client_connected(&self) -> bool {
        !self.clients.is_empty()
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixIpcBusListenerPort;

impl IpcBusListenerPort for PosixIpcBusListenerPort {
    fn bind(&self, endpoint: &str) -> Result<Box<dyn IpcBusListener>> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let raw = endpoint.strip_prefix("unix://").unwrap_or(endpoint);
            let sock_path = PathBuf::from(raw);
            if let Some(parent) = sock_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let _ = std::fs::remove_file(&sock_path);
            let listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
            listener.set_nonblocking(true)?;
            let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));
            Ok(Box::new(UdsBusListener {
                listener,
                sock_path,
                next_id: 1,
                clients: Vec::new(),
            }))
        }
        #[cfg(not(unix))]
        {
            Err(MaintError::InvalidConfig(format!(
                "PosixIpcBusListenerPort requires a Unix host (endpoint `{endpoint}`)"
            )))
        }
    }

    fn supported_schemes(&self) -> &'static [&'static str] {
        &["unix", ".sock"]
    }
}
