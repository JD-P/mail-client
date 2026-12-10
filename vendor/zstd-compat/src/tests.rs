use std::io::ErrorKind;

use super::bulk::{Compressor, Decompressor};
use super::zstd_safe::compress_bound;

fn encode(source: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(compress_bound(source.len()));
    let capacity = frame.capacity();
    let written = Compressor::new(3)
        .unwrap()
        .compress_to_buffer(source, &mut frame)
        .unwrap();
    assert_eq!(written, frame.len());
    assert_eq!(frame.capacity(), capacity);
    frame
}

#[test]
fn opens_native_level_three_frames() {
    // ZSTD_compress at level 3 with libzstd 1.5.7.
    let frame = [
        0x28, 0xb5, 0x2f, 0xfd, 0x60, 0x00, 0x1e, 0x3d, 0x02, 0x00, 0xe4, 0x03, 0x4d, 0x61, 0x69,
        0x6c, 0x20, 0x66, 0x72, 0x6f, 0x6d, 0x20, 0x61, 0x6e, 0x20, 0x69, 0x6e, 0x64, 0x65, 0x78,
        0x20, 0x77, 0x72, 0x69, 0x74, 0x74, 0x65, 0x6e, 0x20, 0x77, 0x69, 0x74, 0x68, 0x20, 0x74,
        0x68, 0x65, 0x20, 0x6e, 0x61, 0x74, 0x69, 0x76, 0x65, 0x20, 0x5a, 0x73, 0x74, 0x61, 0x6e,
        0x64, 0x61, 0x72, 0x64, 0x20, 0x6c, 0x69, 0x62, 0x72, 0x61, 0x72, 0x79, 0x2e, 0x0a, 0x01,
        0x00, 0xfe, 0xeb, 0x41, 0x1f, 0xa0,
    ];
    let expected = b"Mail from an index written with the native Zstandard library.\n".repeat(128);
    assert_eq!(Decompressor::upper_bound(&frame), Some(expected.len()));
    let mut output = Vec::with_capacity(expected.len());
    let written = Decompressor::new()
        .unwrap()
        .decompress_to_buffer(&frame, &mut output)
        .unwrap();
    assert_eq!(written, expected.len());
    assert_eq!(output, expected);
}

#[test]
fn bounds_round_trip_frames_across_block_boundaries() {
    let mut random = 1u32;
    let raw: Vec<u8> = (0..2 * super::BLOCK_SIZE + 1)
        .map(|_| {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            random as u8
        })
        .collect();
    let repeated = vec![b'a'; super::BLOCK_SIZE];
    let message = b"Tantivy search stores a column dictionary.".repeat(144);
    for source in [&[][..], &repeated, &message, &raw] {
        let frame = encode(source);
        let bound = Decompressor::upper_bound(&frame).unwrap();
        assert!(bound >= source.len());
        let mut output = Vec::with_capacity(bound);
        let capacity = output.capacity();
        let written = Decompressor::new()
            .unwrap()
            .decompress_to_buffer(&frame, &mut output)
            .unwrap();
        assert_eq!(written, source.len());
        assert_eq!(output, source);
        assert_eq!(output.capacity(), capacity);
    }
}

#[test]
fn exact_frame_sizes_cover_content_size_field_boundaries() {
    let source = b"Recurring calendar entry with a short offset.".repeat(3110);
    let mut decoder = Decompressor::new().unwrap();
    let mut output = Vec::new();
    for length in [0, 1, 255, 256, 65_791, 65_792, 131_072, 131_073] {
        let frame = encode(&source[..length]);
        assert_eq!(Decompressor::upper_bound(&frame), Some(length));
        output.clear();
        output.reserve(length);
        decoder.decompress_to_buffer(&frame, &mut output).unwrap();
        assert_eq!(output, source[..length]);
    }
}

#[test]
fn round_trips_four_huffman_literal_streams() {
    use ruzstd::decoding::{read_block_header, read_frame_header, BlockType};

    let mut random = 1u32;
    let source: Vec<u8> = (0..16_384)
        .map(|_| {
            random ^= random << 13;
            random ^= random >> 17;
            random ^= random << 5;
            b'A' + (random as u8 & 31)
        })
        .collect();
    let frame = encode(&source);
    let mut block = frame.as_slice();
    read_frame_header(&mut block).unwrap();
    assert!(matches!(
        read_block_header(&mut block).unwrap().block_type,
        BlockType::Compressed
    ));
    assert_eq!(block[0] & 3, 2, "compressed literals with a Huffman table");
    assert_ne!(block[0] & 12, 0, "four Huffman streams");

    let mut output = Vec::with_capacity(source.len());
    Decompressor::new()
        .unwrap()
        .decompress_to_buffer(&frame, &mut output)
        .unwrap();
    assert_eq!(output, source);
}

#[test]
fn rejects_truncation_trailing_bytes_and_bad_checksums() {
    let mut frame = encode(&b"An intact message.".repeat(300));
    let mut decompressor = Decompressor::new().unwrap();
    let mut output = Vec::with_capacity(Decompressor::upper_bound(&frame).unwrap());
    assert!(Decompressor::upper_bound(&frame[..frame.len() - 1]).is_none());
    assert!(decompressor
        .decompress_to_buffer(&frame[..frame.len() - 1], &mut output)
        .is_err());
    frame.push(0);
    assert!(Decompressor::upper_bound(&frame).is_none());
    assert!(decompressor
        .decompress_to_buffer(&frame, &mut output)
        .is_err());
    frame.pop();
    *frame.last_mut().unwrap() ^= 1;
    assert!(decompressor
        .decompress_to_buffer(&frame, &mut output)
        .is_err());
    assert!(output.is_empty());
}

#[test]
fn reports_insufficient_destination_capacity() {
    let source = vec![b'a'; 4096];
    let frame = encode(&source);
    let mut exact_frame = Vec::with_capacity(frame.len());
    assert_eq!(
        Compressor::new(3)
            .unwrap()
            .compress_to_buffer(&source, &mut exact_frame)
            .unwrap(),
        frame.len()
    );
    assert_eq!(exact_frame, frame);
    let mut too_small = Vec::with_capacity(1);
    let error = Compressor::new(3)
        .unwrap()
        .compress_to_buffer(&source, &mut too_small)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WriteZero);
    let error = Decompressor::new()
        .unwrap()
        .decompress_to_buffer(&frame, &mut too_small)
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WriteZero);
    assert_eq!(too_small.capacity(), 1);
    assert!(too_small.is_empty());
}
