//! This module contains the decompress_literals function, used to take a
//! parsed literals header and a source and decompress it.

use super::super::blocks::literals_section::{LiteralsSection, LiteralsSectionType};
use super::scratch::HuffmanScratch;
use crate::bit_io::BitReaderReversed;
use crate::decoding::errors::DecompressLiteralsError;
use crate::huff0::HuffmanTable;
use alloc::vec::Vec;

/// Decode and decompress the provided literals section into `target`, returning the number of bytes read.
pub fn decode_literals(
    section: &LiteralsSection,
    scratch: &mut HuffmanScratch,
    source: &[u8],
    target: &mut Vec<u8>,
) -> Result<u32, DecompressLiteralsError> {
    match section.ls_type {
        LiteralsSectionType::Raw => {
            target.extend_from_slice(&source[..section.regenerated_size as usize]);
            Ok(section.regenerated_size)
        }
        LiteralsSectionType::RLE => {
            target.resize(target.len() + section.regenerated_size as usize, source[0]);
            Ok(1)
        }
        LiteralsSectionType::Compressed | LiteralsSectionType::Treeless => {
            let bytes_read = decompress_literals(section, scratch, source, target)?;

            //return sum of used bytes
            Ok(bytes_read)
        }
    }
}

/// Decompress the provided literals section and source into the provided `target`.
/// This function is used when the literals section is `Compressed` or `Treeless`
///
/// Returns the number of bytes read.
fn decompress_literals(
    section: &LiteralsSection,
    scratch: &mut HuffmanScratch,
    source: &[u8],
    target: &mut Vec<u8>,
) -> Result<u32, DecompressLiteralsError> {
    use DecompressLiteralsError as err;

    let compressed_size = section.compressed_size.ok_or(err::MissingCompressedSize)? as usize;
    let num_streams = section.num_streams.ok_or(err::MissingNumStreams)?;

    let source = &source[0..compressed_size];
    let mut bytes_read = 0;

    match section.ls_type {
        LiteralsSectionType::Compressed => {
            //read Huffman tree description
            bytes_read += scratch.table.build_decoder(source)?;
            vprintln!("Built huffman table using {} bytes", bytes_read);
        }
        LiteralsSectionType::Treeless if scratch.table.max_num_bits == 0 => {
            return Err(err::UninitializedHuffmanTable);
        }

        _ => { /* nothing to do, huffman tree has been provided by previous block */ }
    }

    let source = &source[bytes_read as usize..];
    target.resize(section.regenerated_size as usize, 0);

    if num_streams == 4 {
        read_four_streams(&scratch.table, source, target)?;
    } else {
        let mut reader = read_stream(source)?;
        for literal in target {
            *literal = scratch.table.read_symbol(&mut reader);
        }
        check_stream_consumed(&reader)?;
    }

    Ok(compressed_size as u32)
}

fn read_stream(source: &[u8]) -> Result<BitReaderReversed<'_>, DecompressLiteralsError> {
    // The first set bit when reading backwards is the end marker.
    let Some(&last) = source.last().filter(|&&byte| byte != 0) else {
        return Err(DecompressLiteralsError::ExtraPadding { skipped_bits: 9 });
    };
    let mut reader = BitReaderReversed::new(source);
    reader.get_bits(last.leading_zeros() as u8 + 1);
    Ok(reader)
}

fn check_stream_consumed(reader: &BitReaderReversed<'_>) -> Result<(), DecompressLiteralsError> {
    let remaining = reader.bits_remaining();
    if remaining != 0 {
        return Err(DecompressLiteralsError::BitstreamReadMismatch {
            read_til: remaining,
            expected: 0,
        });
    }
    Ok(())
}

fn read_four_streams(
    table: &HuffmanTable,
    source: &[u8],
    target: &mut [u8],
) -> Result<(), DecompressLiteralsError> {
    use DecompressLiteralsError as err;

    let Some((jumps, streams)) = source.split_first_chunk::<6>() else {
        return Err(err::MissingBytesForJumpHeader { got: source.len() });
    };
    let jump1 = u16::from_le_bytes([jumps[0], jumps[1]]) as usize;
    let jump2 = jump1 + u16::from_le_bytes([jumps[2], jumps[3]]) as usize;
    let jump3 = jump2 + u16::from_le_bytes([jumps[4], jumps[5]]) as usize;
    if streams.len() < jump3 {
        return Err(err::MissingBytesForLiterals {
            got: streams.len(),
            needed: jump3,
        });
    }
    let mut reader1 = read_stream(&streams[..jump1])?;
    let mut reader2 = read_stream(&streams[jump1..jump2])?;
    let mut reader3 = read_stream(&streams[jump2..jump3])?;
    let mut reader4 = read_stream(&streams[jump3..])?;

    // RFC 8878 section 3.1.1.3.1.6 assigns ceil(total / 4) literals
    // to each of the first three streams and the remainder to the fourth.
    let segment_size = target.len().div_ceil(4);
    if target.len() < 3 * segment_size {
        return Err(err::DecodedLiteralCountMismatch {
            decoded: target.len(),
            expected: 3 * segment_size,
        });
    }
    let (target1, rest) = target.split_at_mut(segment_size);
    let (target2, rest) = rest.split_at_mut(segment_size);
    let (target3, target4) = rest.split_at_mut(segment_size);
    let (head1, tail1) = target1.split_at_mut(target4.len());
    let (head2, tail2) = target2.split_at_mut(target4.len());
    let (head3, tail3) = target3.split_at_mut(target4.len());

    // The four readers are independent, so the CPU can work on multiple
    // lookups while a preceding reader is waiting for its next table entry.
    for (((a, b), c), d) in head1.iter_mut().zip(head2).zip(head3).zip(target4) {
        *a = table.read_symbol(&mut reader1);
        *b = table.read_symbol(&mut reader2);
        *c = table.read_symbol(&mut reader3);
        *d = table.read_symbol(&mut reader4);
    }
    for (tail, reader) in [
        (tail1, &mut reader1),
        (tail2, &mut reader2),
        (tail3, &mut reader3),
    ] {
        for literal in tail {
            *literal = table.read_symbol(reader);
        }
    }
    for reader in [reader1, reader2, reader3, reader4] {
        check_stream_consumed(&reader)?;
    }
    Ok(())
}
