//! The bulk Zstandard API used by Tantivy's SSTable dictionaries.
//! Both dependency paths select this crate through the workspace patch.

#![forbid(unsafe_code)]

const BLOCK_SIZE: usize = 128 * 1024;

pub mod zstd_safe {
    /// Space for the frame header, checksum, and a header for every raw block.
    pub fn compress_bound(source_size: usize) -> usize {
        let block_count = source_size / super::BLOCK_SIZE + 1;
        source_size.saturating_add(18 + 3 * block_count)
    }
}

pub mod bulk {
    use std::io::{self, ErrorKind};

    use ruzstd::{
        decoding::{
            read_block_header, read_frame_header, BlockDecodingStrategy, BlockType, FrameDecoder,
            DEFAULT_MAX_WINDOW_SIZE,
        },
        encoding::{self, CompressionLevel},
    };

    use super::{zstd_safe::compress_bound, BLOCK_SIZE};

    // SSTable blocks are normally a few KiB. Cap any allocation requested
    // through a corrupt index at the decoder's existing window budget.
    const MAX_FRAME_SIZE: usize = DEFAULT_MAX_WINDOW_SIZE as usize;

    pub struct Compressor;

    impl Compressor {
        pub fn new(level: i32) -> io::Result<Self> {
            if level != 3 {
                return Err(io::Error::new(
                    ErrorKind::Unsupported,
                    "the Tantivy codec accepts compression level 3",
                ));
            }
            Ok(Self)
        }

        pub fn compress_to_buffer(
            &mut self,
            source: &[u8],
            destination: &mut Vec<u8>,
        ) -> io::Result<usize> {
            if source.len() > MAX_FRAME_SIZE {
                return Err(invalid_data("oversized Zstandard SSTable block"));
            }

            // Tantivy reserves compress_bound bytes, so its usual path can
            // encode directly into the caller's allocation.
            if destination.capacity() >= compress_bound(source.len()) {
                destination.clear();
                encoding::compress_slice(source, destination, CompressionLevel::Fastest);
            } else {
                let mut frame = Vec::new();
                encoding::compress_slice(source, &mut frame, CompressionLevel::Fastest);
                if frame.len() > destination.capacity() {
                    return Err(output_too_small());
                }
                destination.clear();
                destination.extend_from_slice(&frame);
            }
            Ok(destination.len())
        }
    }

    pub struct Decompressor(FrameDecoder);

    impl Decompressor {
        pub fn new() -> io::Result<Self> {
            Ok(Self(FrameDecoder::new()))
        }

        /// Return a capacity sufficient to decode a single SSTable frame.
        /// Older Rust frames can omit the original size. Estimate it from the
        /// actual block headers in that case.
        pub fn upper_bound(mut frame: &[u8]) -> Option<usize> {
            let header = read_header(&mut frame).ok()?;
            let block_limit = header.window_size.min(BLOCK_SIZE);
            let mut bound = 0usize;
            loop {
                let block = read_block_header(&mut frame).ok()?;
                let output_size = match block.block_type {
                    BlockType::Compressed => block_limit,
                    _ => block.decompressed_size as usize,
                };
                if output_size > block_limit {
                    return None;
                }
                bound = bound.checked_add(output_size)?;
                frame = frame.get(block.content_size as usize..)?;
                if block.last_block {
                    break;
                }
            }
            let size = header.content_size.unwrap_or(bound);
            let trailer_size = if header.checksum { 4 } else { 0 };
            (frame.len() == trailer_size && size <= bound && size <= MAX_FRAME_SIZE).then_some(size)
        }

        pub fn decompress_to_buffer(
            &mut self,
            source: &[u8],
            destination: &mut Vec<u8>,
        ) -> io::Result<usize> {
            destination.clear();
            let result = self.decode_frame(source, destination);
            if result.is_err() {
                destination.clear();
            }
            result
        }

        fn decode_frame(
            &mut self,
            mut source: &[u8],
            destination: &mut Vec<u8>,
        ) -> io::Result<usize> {
            let mut header_source = source;
            let header = read_header(&mut header_source)?;
            let limit = destination.capacity().min(MAX_FRAME_SIZE);
            let expected = header.content_size.unwrap_or(limit);
            if expected > limit {
                return Err(output_too_small());
            }
            self.0.init(&mut source).map_err(invalid_data)?;

            while !self.0.is_finished() {
                self.0
                    .decode_blocks(&mut source, BlockDecodingStrategy::UptoBlocks(1))
                    .map_err(invalid_data)?;
                if self.0.can_collect() > expected - destination.len() {
                    return Err(output_too_small());
                }
                self.0.collect_to_writer(&mut *destination)?;
            }

            if !source.is_empty() {
                return Err(invalid_data("trailing bytes after Zstandard SSTable frame"));
            }
            if header.content_size.is_some() && destination.len() != expected {
                return Err(invalid_data("incorrect Zstandard frame content size"));
            }
            if header.checksum
                && self.0.get_checksum_from_data() != self.0.get_calculated_checksum()
            {
                return Err(invalid_data("incorrect Zstandard frame checksum"));
            }
            Ok(destination.len())
        }
    }

    struct IndexFrameHeader {
        content_size: Option<usize>,
        window_size: usize,
        checksum: bool,
    }

    fn read_header(source: &mut &[u8]) -> io::Result<IndexFrameHeader> {
        let (header, _) = read_frame_header(source).map_err(invalid_data)?;
        if header.descriptor.reserved_flag() || header.dictionary_id().is_some() {
            return Err(invalid_data("unsupported Zstandard SSTable frame header"));
        }
        let window_size = header.window_size().map_err(invalid_data)?;
        let declared_size = header.frame_content_size();
        if window_size > DEFAULT_MAX_WINDOW_SIZE || declared_size > MAX_FRAME_SIZE as u64 {
            return Err(invalid_data("oversized Zstandard SSTable frame"));
        }
        let has_size = header
            .descriptor
            .frame_content_size_bytes()
            .map_err(invalid_data)?
            != 0;
        Ok(IndexFrameHeader {
            content_size: has_size.then_some(declared_size as usize),
            window_size: window_size as usize,
            checksum: header.descriptor.content_checksum_flag(),
        })
    }

    fn invalid_data(error: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
        io::Error::new(ErrorKind::InvalidData, error)
    }

    fn output_too_small() -> io::Error {
        io::Error::new(ErrorKind::WriteZero, "Zstandard output buffer too small")
    }
}

#[cfg(test)]
mod tests;
