use colossus_audit::{git, report};
use std::io::{self, Write};

struct FullDisk;
impl Write for FullDisk {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::Error::from_raw_os_error(112))
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
#[test]
fn full_disk_is_a_report_failure() {
    assert!(report::write_checked(&mut FullDisk, b"report").is_err());
}
#[test]
fn malformed_and_unsupported_index_is_rejected() {
    assert!(git::parse_index(b"not an index").is_err());
    let mut d = vec![0; 32];
    d[0..4].copy_from_slice(b"DIRC");
    d[7] = 4;
    assert!(git::parse_index(&d).unwrap_err().contains("version 4"));
}

#[test]
fn unsafe_index_paths_are_rejected() {
    let mut d = vec![0; 12 + 72 + 20];
    d[..4].copy_from_slice(b"DIRC");
    d[7] = 2;
    d[11] = 1;
    d[12 + 62..12 + 69].copy_from_slice(b"../evil");
    assert!(git::parse_index(&d).unwrap_err().contains("unsafe"));
}
