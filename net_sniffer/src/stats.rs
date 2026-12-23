use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

pub struct Stats {
    start: Instant,

    total: AtomicU64,

    ipv4: AtomicU64,
    ipv6: AtomicU64,

    tcp: AtomicU64,
    udp: AtomicU64,

    icmp: AtomicU64,
    icmpv6: AtomicU64,

    arp: AtomicU64,

    dns: AtomicU64,
    mdns: AtomicU64,
    dhcp: AtomicU64,
    http: AtomicU64,
    tls: AtomicU64,
    ech: AtomicU64,
    quic: AtomicU64,

    bytes: AtomicU64,
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

impl Stats {
    pub fn new() -> Self {
        Self {
            start: Instant::now(),

            total: AtomicU64::new(0),

            ipv4: AtomicU64::new(0),
            ipv6: AtomicU64::new(0),

            tcp: AtomicU64::new(0),
            udp: AtomicU64::new(0),

            icmp: AtomicU64::new(0),
            icmpv6: AtomicU64::new(0),

            arp: AtomicU64::new(0),

            dns: AtomicU64::new(0),
            mdns: AtomicU64::new(0),
            dhcp: AtomicU64::new(0),
            http: AtomicU64::new(0),
            tls: AtomicU64::new(0),
            ech: AtomicU64::new(0),
            quic: AtomicU64::new(0),

            bytes: AtomicU64::new(0),
        }
    }

    #[inline]
    fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn packet(&self) {
        Self::inc(&self.total);
    }

    pub fn ipv4(&self) {
        Self::inc(&self.ipv4);
    }

    pub fn ipv6(&self) {
        Self::inc(&self.ipv6);
    }

    pub fn tcp(&self) {
        Self::inc(&self.tcp);
    }

    pub fn udp(&self) {
        Self::inc(&self.udp);
    }

    pub fn icmp(&self) {
        Self::inc(&self.icmp);
    }

    pub fn icmpv6(&self) {
        Self::inc(&self.icmpv6);
    }

    pub fn arp(&self) {
        Self::inc(&self.arp);
    }

    pub fn dns(&self) {
        Self::inc(&self.dns);
    }

    pub fn mdns(&self) {
        Self::inc(&self.mdns);
    }

    pub fn dhcp(&self) {
        Self::inc(&self.dhcp);
    }

    pub fn quic(&self) {
        Self::inc(&self.quic);
    }

    pub fn http(&self) {
        Self::inc(&self.http);
    }

    pub fn tls(&self) {
        Self::inc(&self.tls);
    }

    /// Increments the count of observed TLS/QUIC Encrypted Client Hello (ECH) handshakes.
    pub fn ech(&self) {
        Self::inc(&self.ech);
    }

    /// Returns the number of observed ECH handshakes.
    pub fn ech_count(&self) -> u64 {
        self.ech.load(Ordering::Relaxed)
    }

    pub fn bytes(&self, n: u64) {
        self.bytes.fetch_add(n, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.total.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn ipv4_count(&self) -> u64 {
        self.ipv4.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn udp_count(&self) -> u64 {
        self.udp.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn arp_count(&self) -> u64 {
        self.arp.load(Ordering::Relaxed)
    }

    pub fn print_summary(&self) {
        let secs = self.start.elapsed().as_secs_f64();

        let total = self.total.load(Ordering::Relaxed);

        let pps = if secs > 0.0 { total as f64 / secs } else { 0.0 };

        println!();
        println!("==============================");
        println!("Capture Summary");
        println!("==============================");
        println!("Duration : {:.2}s", secs);
        println!("Packets  : {}", total);
        println!("Rate     : {:.1} pkt/s", pps);
        println!("Bytes    : {}", self.bytes.load(Ordering::Relaxed));

        println!();
        println!("IPv4     : {}", self.ipv4.load(Ordering::Relaxed));
        println!("IPv6     : {}", self.ipv6.load(Ordering::Relaxed));

        println!("TCP      : {}", self.tcp.load(Ordering::Relaxed));
        println!("UDP      : {}", self.udp.load(Ordering::Relaxed));

        println!("ICMP     : {}", self.icmp.load(Ordering::Relaxed));
        println!("ICMPv6   : {}", self.icmpv6.load(Ordering::Relaxed));

        println!("ARP      : {}", self.arp.load(Ordering::Relaxed));

        println!("DNS      : {}", self.dns.load(Ordering::Relaxed));
        println!("mDNS     : {}", self.mdns.load(Ordering::Relaxed));
        println!("DHCP     : {}", self.dhcp.load(Ordering::Relaxed));
        println!("HTTP     : {}", self.http.load(Ordering::Relaxed));
        println!("TLS      : {}", self.tls.load(Ordering::Relaxed));
        println!("ECH      : {}", self.ech.load(Ordering::Relaxed));
        println!("QUIC     : {}", self.quic.load(Ordering::Relaxed));
    }
}
