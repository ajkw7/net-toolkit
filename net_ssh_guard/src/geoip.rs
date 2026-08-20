use maxminddb::{Reader, geoip2};
use std::net::IpAddr;

/// Wraps a MaxMind GeoLite2-City database for country lookups.
pub struct GeoIp {
    reader: Reader<Vec<u8>>,
}

impl GeoIp {
    /// Opens the `.mmdb` file at `path`.
    pub fn new(path: &str) -> anyhow::Result<Self> {
        Ok(Self {
            reader: Reader::open_readfile(path)?,
        })
    }

    /// Looks up `ip`'s country name, or `"Unknown"` if the database has no entry.
    pub fn country(&self, ip: IpAddr) -> String {
        let city: geoip2::City = match self.reader.lookup(ip) {
            Ok(result) => match result.decode::<geoip2::City>() {
                Ok(Some(city)) => city,
                _ => return "Unknown".into(),
            },
            Err(_) => return "Unknown".into(),
        };

        city.country
            .names
            .english
            .map(|name| name.to_string())
            .unwrap_or_else(|| "Unknown".into())
    }
}
