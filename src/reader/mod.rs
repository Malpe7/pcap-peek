pub(crate) mod packet;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use pcap_parser::pcapng::Block;
use pcap_parser::traits::PcapNGPacketBlock;
use pcap_parser::{PcapBlockOwned, PcapError, create_reader};

use crate::analysis::Stats;
use crate::error::Error;
use crate::findings::sanitize_display;
use crate::reader::packet::parse_packet;

const INITIAL_READER_CAPACITY: usize = 64 * 1024;
const MAX_READER_CAPACITY: usize = 16 * 1024 * 1024;
const MAX_INTERFACES_PER_SECTION: usize = 4096;
const MAX_LINKTYPES: usize = 64;

/// Capture format and interface details discovered while streaming.
pub(crate) struct CaptureMetadata {
    pub(crate) format: String,
    pub(crate) interfaces: u32,
    pub(crate) linktypes: Vec<String>,
}

impl CaptureMetadata {
    fn new() -> Self {
        Self {
            format: "unknown".to_owned(),
            interfaces: 0,
            linktypes: Vec::new(),
        }
    }

    fn add_linktype(&mut self, linktype: i32, stats: &mut Stats) {
        let name = packet::linktype_description(linktype);
        if self.linktypes.iter().any(|existing| existing == &name) {
            return;
        }
        if self.linktypes.len() >= MAX_LINKTYPES {
            stats.record_limit("max_linktypes");
            return;
        }
        self.linktypes.push(name);
    }

    fn add_interface(
        &mut self,
        linktype: i32,
        resolution: u64,
        timestamp_offset: i64,
        interfaces: &mut Vec<InterfaceInfo>,
        stats: &mut Stats,
    ) {
        self.interfaces = self.interfaces.saturating_add(1);
        self.add_linktype(linktype, stats);

        if interfaces.len() >= MAX_INTERFACES_PER_SECTION {
            stats.record_limit("max_interfaces");
            return;
        }
        interfaces.push(InterfaceInfo {
            linktype,
            resolution,
            timestamp_offset,
        });
    }
}

#[derive(Clone, Copy)]
struct InterfaceInfo {
    linktype: i32,
    resolution: u64,
    timestamp_offset: i64,
}

impl Default for InterfaceInfo {
    fn default() -> Self {
        Self {
            linktype: -1,
            resolution: 1_000_000,
            timestamp_offset: 0,
        }
    }
}

/// Read a capture in bounded chunks and immediately reduce each packet to owned counters.
pub(crate) fn read_capture(path: &Path, stats: &mut Stats) -> Result<CaptureMetadata, Error> {
    let path_text = sanitize_display(&path.to_string_lossy());
    let file = File::open(path).map_err(|source| Error::OpenCapture {
        path: path_text.clone(),
        source,
    })?;
    read_capture_from(file, path_text, stats)
}

pub(crate) fn read_capture_from<R: Read + Send>(
    source: R,
    path_text: String,
    stats: &mut Stats,
) -> Result<CaptureMetadata, Error> {
    let mut reader = create_reader(INITIAL_READER_CAPACITY, source).map_err(|error| {
        let reason = match error {
            PcapError::Eof => "file is empty",
            PcapError::HeaderNotRecognized => "unrecognized PCAP/PCAPNG header",
            PcapError::ReadError => "capture read failed",
            _ => "invalid capture header",
        };
        Error::InvalidCapture {
            path: path_text.clone(),
            reason: reason.to_owned(),
        }
    })?;

    let mut metadata = CaptureMetadata::new();
    let mut interfaces = Vec::<InterfaceInfo>::new();
    let mut legacy_linktype = -1;
    let mut legacy_nanosecond_precision = false;
    let mut reader_capacity = INITIAL_READER_CAPACITY;
    let mut frame_number = 0u64;

    loop {
        let (offset, block) = match reader.next() {
            Ok(value) => value,
            Err(PcapError::Eof) => break,
            Err(PcapError::Incomplete(_)) => {
                if reader.refill().is_err() {
                    return Err(Error::ReadCapture {
                        path: path_text.clone(),
                    });
                }
                continue;
            }
            Err(PcapError::BufferTooSmall) => {
                let next_capacity = reader_capacity.saturating_mul(2).min(MAX_READER_CAPACITY);
                if next_capacity <= reader_capacity || !reader.grow(next_capacity) {
                    stats.record_malformed(true);
                    break;
                }
                reader_capacity = next_capacity;
                continue;
            }
            Err(PcapError::UnexpectedEof) => {
                stats.record_malformed(true);
                break;
            }
            Err(PcapError::ReadError) => {
                return Err(Error::ReadCapture {
                    path: path_text.clone(),
                });
            }
            Err(_) => {
                stats.record_malformed(false);
                break;
            }
        };

        match block {
            PcapBlockOwned::LegacyHeader(header) => {
                metadata.format = "pcap".to_owned();
                legacy_linktype = header.network.0;
                legacy_nanosecond_precision = header.is_nanosecond_precision();
                interfaces.clear();
                metadata.add_interface(
                    legacy_linktype,
                    if legacy_nanosecond_precision {
                        1_000_000_000
                    } else {
                        1_000_000
                    },
                    0,
                    &mut interfaces,
                    stats,
                );
            }
            PcapBlockOwned::Legacy(frame) => {
                frame_number = frame_number.saturating_add(1);
                let packet = parse_packet(frame.data, legacy_linktype);
                let timestamp_fraction = if legacy_nanosecond_precision {
                    frame.ts_usec as f64 / 1_000_000_000.0
                } else {
                    frame.ts_usec as f64 / 1_000_000.0
                };
                stats.ingest(
                    packet,
                    frame.data.len(),
                    Some(frame.ts_sec as f64 + timestamp_fraction),
                    false,
                    frame.caplen < frame.origlen,
                    frame_number,
                );
            }
            PcapBlockOwned::NG(ng_block) => match ng_block {
                Block::SectionHeader(_) => {
                    metadata.format = "pcapng".to_owned();
                    interfaces.clear();
                }
                Block::InterfaceDescription(interface) => {
                    let resolution = interface.ts_resolution().unwrap_or(1_000_000);
                    metadata.add_interface(
                        interface.linktype.0,
                        resolution,
                        interface.ts_offset(),
                        &mut interfaces,
                        stats,
                    );
                }
                Block::EnhancedPacket(frame) => {
                    frame_number = frame_number.saturating_add(1);
                    let interface = usize::try_from(frame.if_id)
                        .ok()
                        .and_then(|index| interfaces.get(index))
                        .copied()
                        .unwrap_or_default();
                    let packet_data = frame.packet_data();
                    let packet = parse_packet(packet_data, interface.linktype);
                    let ticks = (u64::from(frame.ts_high) << 32) | u64::from(frame.ts_low);
                    let timestamp = ticks as f64 / interface.resolution as f64
                        + interface.timestamp_offset as f64;
                    let invalid_interface = interface.linktype < 0;
                    stats.ingest(
                        packet,
                        packet_data.len(),
                        Some(timestamp),
                        invalid_interface,
                        packet_data.len() < frame.orig_len() as usize,
                        frame_number,
                    );
                }
                Block::SimplePacket(frame) => {
                    frame_number = frame_number.saturating_add(1);
                    let interface = interfaces.first().copied().unwrap_or_default();
                    let packet_data = frame.packet_data();
                    let packet = parse_packet(packet_data, interface.linktype);
                    stats.ingest(
                        packet,
                        packet_data.len(),
                        None,
                        interface.linktype < 0,
                        packet_data.len() < frame.orig_len() as usize,
                        frame_number,
                    );
                }
                _ => {}
            },
        }
        reader.consume(offset);
    }

    metadata.linktypes.sort();
    Ok(metadata)
}
