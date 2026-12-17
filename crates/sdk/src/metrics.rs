use outsy_qos::ClassStats;
use std::time::Duration;

/// What the network is doing right now, for an application that adapts to it:
/// an encoder lowering its bitrate, a UI warning about a poor link.
///
/// Values come straight from the transport and the send scheduler. The
/// capacity figure is an estimate from the congestion window, not a
/// measurement of the link.
#[derive(Clone, Debug, Default)]
pub struct PathMetrics {
    pub rtt: Duration,
    pub congestion_window: u64,
    pub congestion_events: u64,
    pub lost_packets: u64,
    pub lost_bytes: u64,
    pub sent_packets: u64,
    /// Largest UDP payload the path has been shown to carry.
    pub mtu: u16,
    /// Largest datagram right now, header included. `None` if the peer cannot
    /// receive datagrams.
    pub max_datagram: Option<usize>,
    /// Congestion window divided by round-trip time, in bits per second.
    pub capacity_estimate_bps: Option<u64>,
    /// How long the datagram sent last had waited in the send scheduler.
    pub send_queue_age: Duration,
    /// The longest any sent datagram has waited.
    pub max_send_queue_age: Duration,
    /// Bytes handed to the transport and not yet on the wire.
    pub transport_queue_bytes: usize,
    /// Per class, in the order interactive, realtime, bulk.
    pub classes: [ClassStats; 3],
    pub rx_datagrams: u64,
    /// Datagrams for a flow the peer never opened or was not allowed to open.
    pub rx_unauthorized: u64,
    /// Datagrams dropped because the application was not reading.
    pub rx_overrun: u64,
    /// Datagrams the transport refused (too large for the path, closed).
    pub tx_refused: u64,
}
