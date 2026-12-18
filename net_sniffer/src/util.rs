pub fn print_banner() {
    println!("netsniffer - lightweight packet analyzer");
}

/// Replaces ASCII control/escape bytes (including ESC, which can smuggle
/// ANSI sequences) with `.` before printing attacker-controlled text — a
/// DNS qname or HTTP request line is wire data the remote peer fully
/// controls.
pub fn sanitize_for_terminal(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .collect()
}

#[cfg(test)]
mod sanitize_tests {
    use super::sanitize_for_terminal;

    #[test]
    fn passes_through_printable_text() {
        assert_eq!(sanitize_for_terminal("example.com"), "example.com");
    }

    #[test]
    fn strips_escape_and_control_bytes() {
        assert_eq!(sanitize_for_terminal("a\x1b[31mb\x07c"), "a.[31mb.c");
    }
}

/// Renders a bitmask of TCP flags (FIN/SYN/RST/PSH/ACK/URG/ECE/CWR) as `"----"` or their names joined.
pub fn tcp_flags(flags: u8) -> String {
    let mut names = Vec::new();
    if flags & 0x01 != 0 {
        names.push("FIN");
    }
    if flags & 0x02 != 0 {
        names.push("SYN");
    }
    if flags & 0x04 != 0 {
        names.push("RST");
    }
    if flags & 0x08 != 0 {
        names.push("PSH");
    }
    if flags & 0x10 != 0 {
        names.push("ACK");
    }
    if flags & 0x20 != 0 {
        names.push("URG");
    }
    if flags & 0x40 != 0 {
        names.push("ECE");
    }
    if flags & 0x80 != 0 {
        names.push("CWR");
    }

    if names.is_empty() {
        "----".to_string()
    } else {
        names.join("")
    }
}

/// Parses a slice of exactly 4 bytes as an IPv4 address.
pub fn ipv4_from_bytes(bytes: &[u8]) -> Option<std::net::Ipv4Addr> {
    let &[b0, b1, b2, b3] = bytes else {
        return None;
    };
    Some(std::net::Ipv4Addr::new(b0, b1, b2, b3))
}

/// Formats a slice of exactly 6 bytes as a colon-separated lowercase hex MAC address.
pub fn mac_from_bytes(bytes: &[u8]) -> Option<String> {
    use std::fmt::Write;

    if bytes.len() != 6 {
        return None;
    }

    let mut out = String::with_capacity(17); // "xx:xx:xx:xx:xx:xx"
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            out.push(':');
        }
        let _ = write!(out, "{b:02x}");
    }
    Some(out)
}

/// Formats bytes as unseparated lowercase hex.
pub fn hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Reads a big-endian `u16` from `buf[offset..offset+2]`, `None` if out of range.
pub fn read_be_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_be_bytes(buf.get(offset..end)?.try_into().ok()?))
}

/// Reads a big-endian `u32` from `buf[offset..offset+4]`, `None` if out of range.
pub fn read_be_u32(buf: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_be_bytes(buf.get(offset..end)?.try_into().ok()?))
}

pub fn hex_dump(data: &[u8], limit: usize) {
    const WIDTH: usize = 16;

    let was_truncated = data.len() > limit;

    let data = if was_truncated {
        data.get(..limit)
            .expect("was_truncated means limit < data.len()")
    } else {
        data
    };

    for (offset, chunk) in data.chunks(WIDTH).enumerate() {
        print!("{:04x}  ", offset * WIDTH);

        for i in 0..WIDTH {
            match chunk.get(i) {
                Some(byte) => print!("{byte:02x} "),
                None => print!("   "),
            }

            if i == 7 {
                print!(" ");
            }
        }

        print!(" |");

        for b in chunk {
            let c = *b;

            if c.is_ascii_graphic() || c == b' ' {
                print!("{}", c as char);
            } else {
                print!(".");
            }
        }

        println!("|");
    }

    if was_truncated {
        println!("... truncated (limit={} bytes)", limit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_flags_render_as_expected() {
        assert_eq!(tcp_flags(0x02), "SYN");
        assert_eq!(tcp_flags(0x12), "SYNACK");
        assert_eq!(tcp_flags(0), "----");
    }

    #[test]
    fn ipv4_from_bytes_requires_exactly_four_bytes() {
        assert_eq!(
            ipv4_from_bytes(&[192, 168, 1, 1]),
            Some(std::net::Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(ipv4_from_bytes(&[192, 168, 1]), None);
        assert_eq!(ipv4_from_bytes(&[192, 168, 1, 1, 1]), None);
    }

    #[test]
    fn mac_from_bytes_requires_exactly_six_bytes() {
        assert_eq!(
            mac_from_bytes(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x01]),
            Some("de:ad:be:ef:00:01".to_string())
        );
        assert_eq!(mac_from_bytes(&[0xde, 0xad]), None);
    }

    #[test]
    fn hex_bytes_has_no_separators() {
        assert_eq!(hex_bytes(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
        assert_eq!(hex_bytes(&[]), "");
    }

    #[test]
    fn read_be_reads_at_offset_and_rejects_out_of_range() {
        let buf = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert_eq!(read_be_u16(&buf, 1), Some(0x0102));
        assert_eq!(read_be_u16(&buf, 5), None);
        assert_eq!(read_be_u32(&buf, 1), Some(0x0102_0304));
        assert_eq!(read_be_u32(&buf, 3), None);
        assert_eq!(read_be_u16(&buf, usize::MAX), None);
        assert_eq!(read_be_u32(&buf, usize::MAX - 1), None);
    }
}
