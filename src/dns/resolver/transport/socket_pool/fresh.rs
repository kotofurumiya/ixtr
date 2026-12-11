use std::io;
use std::net::SocketAddr;

use super::{SocketPool, UpstreamSocket};

/// Opens a new socket for every query and closes it afterwards, so each
/// query leaves from its own random port.
#[derive(Debug, Default)]
pub struct FreshSockets;

impl SocketPool for FreshSockets {
    fn take(&self, target: SocketAddr) -> io::Result<UpstreamSocket> {
        UpstreamSocket::open(target)
    }

    fn give_back(&self, _socket: UpstreamSocket, _target: SocketAddr) {}
}
