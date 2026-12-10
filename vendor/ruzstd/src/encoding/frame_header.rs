//! Utilities and representations for a frame header.
use crate::common::MAGIC_NUM;
use crate::encoding::util::{find_min_size, minify_val};
use alloc::vec::Vec;
use core::convert::TryFrom;

/// A header for a single Zstandard frame.
///
/// <https://github.com/facebook/zstd/blob/dev/doc/zstd_compression_format.md#frame_header>
#[derive(Debug)]
pub struct FrameHeader {
    /// Optionally, the original (uncompressed) size of the data within the frame in bytes.
    /// If not present, `window_size` must be set.
    pub frame_content_size: Option<u64>,
    /// If set to true, data must be regenerated within a single
    /// continuous memory segment.
    pub single_segment: bool,
    /// If set to true, a 32 bit content checksum will be present
    /// at the end of the frame.
    pub content_checksum: bool,
    /// If a dictionary ID is provided, the ID of that dictionary.
    pub dictionary_id: Option<u64>,
    /// The minimum memory buffer required to compress a frame. If not present,
    /// `single_segment` will be set to true. If present, this value must be greater than 1KB
    /// and less than 3.75TB. Encoders should not generate a frame that requires a window size larger than
    /// 8mb.
    pub window_size: Option<u64>,
}

impl FrameHeader {
    /// Write the serialized frame header and its descriptor.
    pub fn serialize(self, output: &mut Vec<u8>) {
        vprintln!("Serializing frame with header: {self:?}");
        output.extend_from_slice(&MAGIC_NUM.to_le_bytes());
        output.push(self.descriptor());

        if !self.single_segment {
            let window_size = self
                .window_size
                .expect("missing window for a multi-segment frame");
            let exponent = window_size.max(1024).next_power_of_two().ilog2() - 10;
            output.push((exponent as u8) << 3);
        }
        if let Some(id) = self.dictionary_id {
            output.extend(minify_val(id));
        }
        if let Some(size) = self.frame_content_size {
            let bytes = self.content_size_bytes();
            let value = if bytes == 2 { size - 256 } else { size };
            output.extend_from_slice(&value.to_le_bytes()[..bytes]);
        }
    }

    fn descriptor(&self) -> u8 {
        let dictionary_flag = match self.dictionary_id.map(find_min_size) {
            None => 0,
            Some(1) => 1,
            Some(2) => 2,
            Some(4) => 3,
            _ => panic!("dictionary ID exceeds four bytes"),
        };
        let content_size_flag = match self.content_size_bytes() {
            0 | 1 => 0,
            2 => 1,
            4 => 2,
            _ => 3,
        };
        (content_size_flag << 6)
            | (u8::from(self.single_segment) << 5)
            | (u8::from(self.content_checksum) << 2)
            | dictionary_flag
    }

    fn content_size_bytes(&self) -> usize {
        match self.frame_content_size {
            None => {
                assert!(
                    !self.single_segment,
                    "missing content size for a single-segment frame"
                );
                0
            }
            Some(0..=255) if self.single_segment => 1,
            // The two-byte representation has an implicit offset of 256.
            Some(256..=65_791) => 2,
            Some(size) if u32::try_from(size).is_ok() => 4,
            Some(_) => 8,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::FrameHeader;
    use crate::decoding::frame::{read_frame_header, FrameDescriptor};
    use alloc::vec::Vec;

    #[test]
    fn frame_header_descriptor_decode() {
        let header = FrameHeader {
            frame_content_size: Some(1),
            single_segment: true,
            content_checksum: false,
            dictionary_id: None,
            window_size: None,
        };
        let descriptor = header.descriptor();
        let decoded_descriptor = FrameDescriptor(descriptor);
        assert_eq!(decoded_descriptor.frame_content_size_bytes().unwrap(), 1);
        assert!(!decoded_descriptor.content_checksum_flag());
        assert_eq!(decoded_descriptor.dictionary_id_bytes().unwrap(), 0);
    }

    #[test]
    fn frame_header_decode() {
        let header = FrameHeader {
            frame_content_size: Some(1),
            single_segment: true,
            content_checksum: false,
            dictionary_id: None,
            window_size: None,
        };

        let mut serialized_header = Vec::new();
        header.serialize(&mut serialized_header);
        let parsed_header = read_frame_header(serialized_header.as_slice()).unwrap().0;
        assert!(parsed_header.dictionary_id().is_none());
        assert_eq!(parsed_header.frame_content_size(), 1);
    }

    #[test]
    #[should_panic]
    fn catches_single_segment_no_fcs() {
        let header = FrameHeader {
            frame_content_size: None,
            single_segment: true,
            content_checksum: false,
            dictionary_id: None,
            window_size: Some(1),
        };

        let mut serialized_header = Vec::new();
        header.serialize(&mut serialized_header);
    }

    #[test]
    #[should_panic]
    fn catches_single_segment_no_winsize() {
        let header = FrameHeader {
            frame_content_size: Some(7),
            single_segment: false,
            content_checksum: false,
            dictionary_id: None,
            window_size: None,
        };

        let mut serialized_header = Vec::new();
        header.serialize(&mut serialized_header);
    }
}
