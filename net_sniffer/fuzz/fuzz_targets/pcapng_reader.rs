#![no_main]

use libfuzzer_sys::fuzz_target;
use net_sniffer::pcapng::PcapNgReader;

fuzz_target!(|data: &[u8]| {
    if let Ok(mut reader) = PcapNgReader::from_reader(data) {
        while let Ok(Some(_record)) = reader.next_record() {}
    }
});
