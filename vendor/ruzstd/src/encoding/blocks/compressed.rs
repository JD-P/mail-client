use alloc::vec::Vec;

use crate::{
    bit_io::BitWriter,
    blocks::sequence_section::resolve_offset,
    encoding::frame_compressor::CompressState,
    encoding::{Matcher, Sequence},
    fse::fse_encoder::{build_table_from_data, FSETable, State},
    huff0::huff0_encoder,
};

/// A block of [`crate::common::BlockType::Compressed`]
pub fn compress_block<M: Matcher>(
    state: &mut CompressState<M>,
    output: &mut Vec<u8>,
) -> Option<huff0_encoder::HuffmanTable> {
    let block_size = state.matcher.get_last_space().len();
    let mut literals_vec = Vec::with_capacity(block_size);
    let mut sequences = Vec::with_capacity(block_size / 16);
    let recent = &mut state.offset_history;
    state.matcher.start_matching(|seq| match seq {
        Sequence::Literals { literals } => literals_vec.extend_from_slice(literals),
        Sequence::Triple {
            literals,
            offset,
            match_len,
        } => {
            literals_vec.extend_from_slice(literals);
            sequences.push(crate::blocks::sequence_section::Sequence {
                ll: literals.len() as u32,
                ml: match_len as u32,
                of: repeat_offset_code(offset as u32, !literals.is_empty(), recent),
            });
        }
    });

    // literals section

    let mut writer = BitWriter::from(output);
    let new_table = if literals_vec.len() > 1024 {
        compress_literals(&literals_vec, state.last_huff_table.as_ref(), &mut writer)
    } else {
        raw_literals(&literals_vec, &mut writer);
        None
    };

    // sequences section

    if sequences.is_empty() {
        writer.write_bits(0u8, 8);
    } else {
        encode_seqnum(sequences.len(), &mut writer);

        let literal_lengths = build_table_from_data(
            sequences.iter().map(|seq| encode_literal_length(seq.ll).0),
            9,
            false,
        );
        let match_lengths = build_table_from_data(
            sequences.iter().map(|seq| encode_match_len(seq.ml).0),
            9,
            false,
        );
        let offsets = build_table_from_data(
            sequences.iter().map(|seq| encode_offset(seq.of).0),
            8,
            false,
        );

        // Literal lengths, offsets and match lengths each use a compressed FSE table.
        writer.write_bits(0b10_10_10_00u8, 8);

        literal_lengths.write_table(&mut writer);
        offsets.write_table(&mut writer);
        match_lengths.write_table(&mut writer);

        encode_sequences(
            &sequences,
            &mut writer,
            &literal_lengths,
            &match_lengths,
            &offsets,
        );
    }
    writer.flush();
    new_table
}

fn repeat_offset_code(offset: u32, has_literals: bool, recent: &mut [u32; 3]) -> u32 {
    let literal_shift = u32::from(has_literals);
    let code = if has_literals && offset == recent[0] {
        1
    } else if offset == recent[1] {
        1 + literal_shift
    } else if offset == recent[2] {
        2 + literal_shift
    } else if !has_literals && offset == recent[0].saturating_sub(1) {
        3
    } else {
        offset + 3
    };
    let resolved = resolve_offset(code, has_literals, recent);
    debug_assert_eq!(resolved, offset);
    code
}

fn encode_sequences(
    sequences: &[crate::blocks::sequence_section::Sequence],
    writer: &mut BitWriter<&mut Vec<u8>>,
    ll_table: &FSETable,
    ml_table: &FSETable,
    of_table: &FSETable,
) {
    let (last, preceding) = sequences.split_last().unwrap();
    let (ll_code, ll_extra, ll_bits) = encode_literal_length(last.ll);
    let (of_code, of_extra, of_bits) = encode_offset(last.of);
    let (ml_code, ml_extra, ml_bits) = encode_match_len(last.ml);
    let mut ll_state: &State = ll_table.start_state(ll_code);
    let mut ml_state: &State = ml_table.start_state(ml_code);
    let mut of_state: &State = of_table.start_state(of_code);

    write_fields(
        writer,
        [
            (ll_extra.into(), ll_bits),
            (ml_extra.into(), ml_bits),
            (of_extra.into(), of_bits),
        ],
    );

    // Encode backwards so the decoder reads the first sequence first.
    for sequence in preceding.iter().rev() {
        let (ll_code, ll_extra, ll_bits) = encode_literal_length(sequence.ll);
        let (of_code, of_extra, of_bits) = encode_offset(sequence.of);
        let (ml_code, ml_extra, ml_bits) = encode_match_len(sequence.ml);

        let of_next = of_table.next_state(of_code, of_state.index);
        let ml_next = ml_table.next_state(ml_code, ml_state.index);
        let ll_next = ll_table.next_state(ll_code, ll_state.index);
        write_fields(
            writer,
            [
                (
                    (of_state.index - of_next.baseline) as u64,
                    of_next.num_bits as usize,
                ),
                (
                    (ml_state.index - ml_next.baseline) as u64,
                    ml_next.num_bits as usize,
                ),
                (
                    (ll_state.index - ll_next.baseline) as u64,
                    ll_next.num_bits as usize,
                ),
            ],
        );
        of_state = of_next;
        ml_state = ml_next;
        ll_state = ll_next;

        write_fields(
            writer,
            [
                (ll_extra.into(), ll_bits),
                (ml_extra.into(), ml_bits),
                (of_extra.into(), of_bits),
            ],
        );
    }
    write_fields(
        writer,
        [
            (ml_state.index as u64, ml_table.acc_log() as usize),
            (of_state.index as u64, of_table.acc_log() as usize),
            (ll_state.index as u64, ll_table.acc_log() as usize),
        ],
    );

    let bits_to_fill = writer.misaligned();
    if bits_to_fill == 0 {
        writer.write_bits(1u32, 8);
    } else {
        writer.write_bits(1u32, bits_to_fill);
    }
}

fn encode_seqnum(seqnum: usize, writer: &mut BitWriter<impl AsMut<Vec<u8>>>) {
    const UPPER_LIMIT: usize = 0xFFFF + 0x7F00;
    match seqnum {
        1..=127 => writer.write_bits(seqnum as u32, 8),
        128..=0x7FFF => {
            let upper = ((seqnum >> 8) | 0x80) as u8;
            let lower = seqnum as u8;
            writer.write_bits(upper, 8);
            writer.write_bits(lower, 8);
        }
        0x8000..=UPPER_LIMIT => {
            let encode = seqnum - 0x7F00;
            let upper = (encode >> 8) as u8;
            let lower = encode as u8;
            writer.write_bits(255u8, 8);
            writer.write_bits(upper, 8);
            writer.write_bits(lower, 8);
        }
        _ => unreachable!(),
    }
}

#[inline]
fn write_fields(writer: &mut BitWriter<&mut Vec<u8>>, fields: [(u64, usize); 3]) {
    let [(first, first_bits), (second, second_bits), (third, third_bits)] = fields;
    let prefix_bits = first_bits + second_bits;
    writer.write_bits(
        first | (second << first_bits) | (third << prefix_bits),
        prefix_bits + third_bits,
    );
}

fn encode_literal_length(len: u32) -> (u8, u32, usize) {
    match len {
        0..=15 => (len as u8, 0, 0),
        16..=17 => (16, len - 16, 1),
        18..=19 => (17, len - 18, 1),
        20..=21 => (18, len - 20, 1),
        22..=23 => (19, len - 22, 1),
        24..=27 => (20, len - 24, 2),
        28..=31 => (21, len - 28, 2),
        32..=39 => (22, len - 32, 3),
        40..=47 => (23, len - 40, 3),
        48..=63 => (24, len - 48, 4),
        64..=127 => (25, len - 64, 6),
        128..=255 => (26, len - 128, 7),
        256..=511 => (27, len - 256, 8),
        512..=1023 => (28, len - 512, 9),
        1024..=2047 => (29, len - 1024, 10),
        2048..=4095 => (30, len - 2048, 11),
        4096..=8191 => (31, len - 4096, 12),
        8192..=16383 => (32, len - 8192, 13),
        16384..=32767 => (33, len - 16384, 14),
        32768..=65535 => (34, len - 32768, 15),
        65536..=131071 => (35, len - 65536, 16),
        131072.. => unreachable!(),
    }
}

fn encode_match_len(len: u32) -> (u8, u32, usize) {
    match len {
        0..=2 => unreachable!(),
        3..=34 => (len as u8 - 3, 0, 0),
        35..=36 => (32, len - 35, 1),
        37..=38 => (33, len - 37, 1),
        39..=40 => (34, len - 39, 1),
        41..=42 => (35, len - 41, 1),
        43..=46 => (36, len - 43, 2),
        47..=50 => (37, len - 47, 2),
        51..=58 => (38, len - 51, 3),
        59..=66 => (39, len - 59, 3),
        67..=82 => (40, len - 67, 4),
        83..=98 => (41, len - 83, 4),
        99..=130 => (42, len - 99, 5),
        131..=258 => (43, len - 131, 7),
        259..=514 => (44, len - 259, 8),
        515..=1026 => (45, len - 515, 9),
        1027..=2050 => (46, len - 1027, 10),
        2051..=4098 => (47, len - 2051, 11),
        4099..=8194 => (48, len - 4099, 12),
        8195..=16386 => (49, len - 8195, 13),
        16387..=32770 => (50, len - 16387, 14),
        32771..=65538 => (51, len - 32771, 15),
        65539..=131074 => (52, len - 65539, 16),
        131075.. => unreachable!(),
    }
}

fn encode_offset(len: u32) -> (u8, u32, usize) {
    let log = len.ilog2();
    let lower = len & ((1 << log) - 1);
    (log as u8, lower, log as usize)
}

fn raw_literals(literals: &[u8], writer: &mut BitWriter<&mut Vec<u8>>) {
    writer.write_bits(0u8, 2);
    writer.write_bits(0b11u8, 2);
    writer.write_bits(literals.len() as u32, 20);
    writer.append_bytes(literals);
}

fn compress_literals(
    literals: &[u8],
    last_table: Option<&huff0_encoder::HuffmanTable>,
    writer: &mut BitWriter<&mut Vec<u8>>,
) -> Option<huff0_encoder::HuffmanTable> {
    let reset_idx = writer.index();

    let new_encoder_table = huff0_encoder::HuffmanTable::build_from_data(literals);

    let (encoder_table, new_table) = if let Some(_table) = last_table {
        if let Some(diff) = _table.can_encode(&new_encoder_table) {
            // TODO this is a very simple heuristic, maybe we should try to do better
            if diff > 5 {
                (&new_encoder_table, true)
            } else {
                (_table, false)
            }
        } else {
            (&new_encoder_table, true)
        }
    } else {
        (&new_encoder_table, true)
    };

    if new_table {
        writer.write_bits(2u8, 2); // compressed literals type
    } else {
        writer.write_bits(3u8, 2); // treeless compressed literals type
    }

    let (size_format, size_bits) = match literals.len() {
        0..6 => (0b00u8, 10),
        6..1024 => (0b01, 10),
        1024..16384 => (0b10, 14),
        16384..262144 => (0b11, 18),
        _ => unimplemented!("too many literals"),
    };

    writer.write_bits(size_format, 2);
    writer.write_bits(literals.len() as u32, size_bits);
    let size_index = writer.index();
    writer.write_bits(0u32, size_bits);
    let index_before = writer.index();
    let mut encoder = huff0_encoder::HuffmanEncoder::new(encoder_table, writer);
    if size_format == 0 {
        encoder.encode(literals, new_table)
    } else {
        encoder.encode4x(literals, new_table)
    };
    let encoded_len = (writer.index() - index_before) / 8;
    writer.change_bits(size_index, encoded_len as u64, size_bits);
    let total_len = (writer.index() - reset_idx) / 8;

    // If encoded len is bigger than the raw literals we are better off just writing the raw literals here
    if total_len >= literals.len() {
        writer.reset_to(reset_idx);
        raw_literals(literals, writer);
        None
    } else if new_table {
        Some(new_encoder_table)
    } else {
        None
    }
}
