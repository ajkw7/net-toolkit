#![no_main]

use libfuzzer_sys::fuzz_target;
use net_sniffer::pcap::PcapReader;

fuzz_target!(|data: &[u8]| {
    if let Ok(mut reader) = PcapReader::from_reader(data) {
        while let Ok(Some(_record)) = reader.next_record() {}
    }
});
