//! Structures and utilities used for decoding zstd formatted data

pub mod errors;
mod frame_decoder;
mod streaming_decoder;

pub use crate::blocks::block::{BlockHeader, BlockType};
pub use dictionary::Dictionary;
pub use frame::{read_frame_header, FrameHeader};
pub use frame_decoder::{BlockDecodingStrategy, FrameDecoder, DEFAULT_MAX_WINDOW_SIZE};
pub use streaming_decoder::StreamingDecoder;

/// Read a block header without decoding its body.
pub fn read_block_header(
    source: impl crate::io::Read,
) -> Result<BlockHeader, errors::BlockHeaderReadError> {
    block_decoder::new()
        .read_block_header(source)
        .map(|(header, _)| header)
}

pub(crate) mod block_decoder;
pub(crate) mod decode_buffer;
pub(crate) mod dictionary;
pub(crate) mod frame;
pub(crate) mod literals_section_decoder;
mod ringbuffer;
#[allow(dead_code)]
pub(crate) mod scratch;
pub(crate) mod sequence_execution;
pub(crate) mod sequence_section_decoder;
