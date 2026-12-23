//! Runs the `net_sniffer` program on capture files. Never opens an interface.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use net_sniffer::{pcap::PcapWriter, pcapng::PcapNgWriter};

fn net_sniffer(args: &[&str], file: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_net_sniffer"))
        .args(["--no-color", "--read"])
        .arg(file)
        .args(args)
        .output()
        .expect("running net_sniffer")
}

/// A path for a new file of this test run.
fn temp_path(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("net_sniffer_cli_{}_{name}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    path
}

/// An ARP request, and a UDP datagram from 192.0.2.1:1000 to 192.0.2.2:2000.
fn frames() -> [Vec<u8>; 2] {
    let mut arp = vec![0xff; 6];
    arp.extend([2, 0, 0, 0, 0, 1, 0x08, 0x06]);
    arp.extend([0, 1, 8, 0, 6, 4, 0, 1]);
    arp.extend([2, 0, 0, 0, 0, 1, 192, 0, 2, 1]);
    arp.extend([0, 0, 0, 0, 0, 0, 192, 0, 2, 2]);

    let mut udp = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00];
    udp.extend([0x45, 0, 0, 32, 0, 0, 0, 0, 64, 17, 0, 0]);
    udp.extend([192, 0, 2, 1, 192, 0, 2, 2]);
    udp.extend([0x03, 0xe8, 0x07, 0xd0, 0, 12, 0, 0]);
    udp.extend(*b"test");
    [arp, udp]
}

/// Whether the summary has the line `name : count`.
fn counted(output: &Output, name: &str, count: u32) -> bool {
    String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        line.split_once(':')
            .is_some_and(|(n, c)| n.trim() == name && c.trim() == count.to_string())
    })
}

#[test]
fn reads_both_formats_whatever_the_file_is_called() {
    let classic = temp_path("classic.pcapng");
    let ng = temp_path("ng.pcap");
    let mut classic_writer = PcapWriter::create(&classic).unwrap();
    let mut ng_writer = PcapNgWriter::create(&ng).unwrap();
    for frame in frames() {
        classic_writer.write_frame(&frame).unwrap();
        ng_writer.write_frame(&frame).unwrap();
    }
    classic_writer.flush().unwrap();
    ng_writer.flush().unwrap();

    for path in [&classic, &ng] {
        let output = net_sniffer(&[], path);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        assert!(counted(&output, "Packets", 2), "{output:?}");
        assert!(counted(&output, "ARP", 1), "{output:?}");
        assert!(counted(&output, "UDP", 1), "{output:?}");

        let output = net_sniffer(&["-n", "1"], path);
        assert!(counted(&output, "Packets", 1), "{output:?}");
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn a_damaged_file_is_summarized_up_to_the_damage_and_fails() {
    let path = temp_path("damaged.pcap");
    let mut writer = PcapWriter::create(&path).unwrap();
    for frame in frames() {
        writer.write_frame(&frame).unwrap();
    }
    writer.flush().unwrap();
    let bytes = std::fs::read(&path).unwrap();
    std::fs::write(&path, bytes.get(..bytes.len() - 1).unwrap()).unwrap();

    let output = net_sniffer(&[], &path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(counted(&output, "Packets", 1), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("stopped after 1 packets"), "{stderr}");
}

#[test]
fn unusable_files_exit_with_1() {
    let missing = net_sniffer(&[], &temp_path("missing.pcap"));
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).starts_with("error: reading capture file"));

    let path = temp_path("text.pcap");
    std::fs::write(&path, "this is no capture file at all").unwrap();
    let text = net_sniffer(&[], &path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(text.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&text.stderr).contains("not a classic pcap stream"));
}

#[test]
fn reading_conflicts_with_live_capture_options() {
    for args in [["-i", "eth0"], ["-w", "out.pcap"]] {
        let output = net_sniffer(&args, Path::new("in.pcap"));
        assert_eq!(output.status.code(), Some(2), "{args:?}");
    }
}

/// An Ethernet/IPv4 frame between 192.0.2.1:40000 and 192.0.2.2:443.
fn to_https(protocol: u8, transport_rest: &[u8], payload: &[u8]) -> Vec<u8> {
    let transport = [&[0x9c, 0x40, 0x01, 0xbb], transport_rest, payload].concat();
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x08, 0x00, 0x45, 0];
    frame.extend((20 + transport.len() as u16).to_be_bytes());
    frame.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
    frame.extend([192, 0, 2, 1, 192, 0, 2, 2]);
    frame.extend(transport);
    frame
}

fn udp_to_https(payload: &[u8]) -> Vec<u8> {
    let [hi, lo] = (8 + payload.len() as u16).to_be_bytes();
    to_https(17, &[hi, lo, 0, 0], payload)
}

/// Reads a classic pcap file of `frames`, each with its time in milliseconds.
fn read_frames(name: &str, frames: &[(u32, Vec<u8>)]) -> String {
    let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0];
    file.extend([0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0]);
    for (millis, frame) in frames {
        let len = frame.len() as u32;
        let micros = millis % 1000 * 1000;
        for field in [1_700_000_000 + millis / 1000, micros, len, len] {
            file.extend(field.to_le_bytes());
        }
        file.extend(frame);
    }
    let path = temp_path(name);
    std::fs::write(&path, file).unwrap();
    let output = net_sniffer(&[], &path);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn spin_bit_rtt_comes_from_the_capture_timestamps() {
    let long = [&[0xe0, 0, 0, 0, 1, 0, 4, 9, 9, 9, 9], [0xaa; 30].as_slice()].concat();
    let short = |spin: u8| udp_to_https(&[&[0x40 | spin], [0xaa; 30].as_slice()].concat());
    let stdout = read_frames(
        "spin.pcap",
        &[
            (0, udp_to_https(&long)),
            (990, short(0)),
            (1000, short(0x20)), // first change: no earlier one to measure from
            (1100, short(0)),
            (1250, short(0x20)),
        ],
    );
    let rtts: Vec<&str> = stdout
        .lines()
        .filter(|line| line.starts_with("[QUIC]"))
        .filter_map(|line| line.split_once("rtt=").map(|(_, rtt)| rtt))
        .collect();
    assert_eq!(rtts, ["100.0ms", "150.0ms"], "{stdout}");
    assert!(stdout.trim_end().ends_with("rtt=150.0ms"), "{stdout}");
}

#[test]
fn control_bytes_from_packets_never_reach_the_terminal() {
    let with_len = |data: &[u8]| [&(data.len() as u16).to_be_bytes(), data].concat();
    let name = b"x\x1b]0;title\x07\x1b[2J";
    let sni = with_len(&[&[0], with_len(name).as_slice()].concat());
    let alpn = with_len(b"\x05\x1b[31m");
    let extensions = [vec![0, 0], with_len(&sni), vec![0, 16], with_len(&alpn)].concat();
    let mut hello = vec![3, 3];
    hello.extend([0; 33]);
    hello.extend([0, 2, 0x13, 1, 1, 0]);
    hello.extend(with_len(&extensions));
    let handshake = [&[1, 0], with_len(&hello).as_slice()].concat();
    let record = [&[0x16, 3, 1], with_len(&handshake).as_slice()].concat();
    let tcp = [0, 0, 0, 1, 0, 0, 0, 1, 0x50, 0x18, 1, 0, 0, 0, 0, 0];

    let stdout = read_frames("escape.pcap", &[(0, to_https(6, &tcp, &record))]);
    assert_eq!(stdout.matches("sni=x.]0;title..[2J").count(), 2, "{stdout}");
    assert!(
        stdout.chars().all(|c| c == '\n' || !c.is_control()),
        "{stdout:?}"
    );
}
