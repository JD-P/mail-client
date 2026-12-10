use alloc::vec::Vec;

use crate::{
    bit_io::BitWriter,
    fse::fse_encoder::{self, FSEEncoder},
};

pub(crate) struct HuffmanEncoder<'output, 'table, V: AsMut<Vec<u8>>> {
    table: &'table HuffmanTable,
    writer: &'output mut BitWriter<V>,
}

impl<V: AsMut<Vec<u8>>> HuffmanEncoder<'_, '_, V> {
    pub fn new<'o, 't>(
        table: &'t HuffmanTable,
        writer: &'o mut BitWriter<V>,
    ) -> HuffmanEncoder<'o, 't, V> {
        HuffmanEncoder { table, writer }
    }

    /// Encodes the data using the provided table
    /// Writes
    /// * Table description
    /// * Encoded data
    /// * Padding bits to fill up last byte
    pub fn encode(&mut self, data: &[u8], with_table: bool) {
        if with_table {
            self.write_table();
        }
        Self::encode_stream(self.table, self.writer, data);
    }

    /// Encodes the data using the provided table in 4 concatenated streams
    /// Writes
    /// * Table description
    /// * Jumptable
    /// * Encoded data in 4 streams, each padded to fill the last byte
    pub fn encode4x(&mut self, data: &[u8], with_table: bool) {
        assert!(data.len() >= 4);

        // Split data in 4 equally sized parts (the last one might be a bit smaller than the rest)
        let split_size = data.len().div_ceil(4);
        let src1 = &data[..split_size];
        let src2 = &data[split_size..split_size * 2];
        let src3 = &data[split_size * 2..split_size * 3];
        let src4 = &data[split_size * 3..];

        // Write table description
        if with_table {
            self.write_table();
        }

        // Reserve space for the jump table, will be changed later
        let size_idx = self.writer.index();
        self.writer.write_bits(0u16, 16);
        self.writer.write_bits(0u16, 16);
        self.writer.write_bits(0u16, 16);

        // Write the 4 streams, noting the sizes of the encoded streams
        let index_before = self.writer.index();
        Self::encode_stream(self.table, self.writer, src1);
        let size1 = (self.writer.index() - index_before) / 8;

        let index_before = self.writer.index();
        Self::encode_stream(self.table, self.writer, src2);
        let size2 = (self.writer.index() - index_before) / 8;

        let index_before = self.writer.index();
        Self::encode_stream(self.table, self.writer, src3);
        let size3 = (self.writer.index() - index_before) / 8;

        Self::encode_stream(self.table, self.writer, src4);

        // Sanity check, if this doesn't hold we produce a broken stream
        assert!(size1 <= u16::MAX as usize);
        assert!(size2 <= u16::MAX as usize);
        assert!(size3 <= u16::MAX as usize);

        // Update the jumptable with the real sizes
        self.writer.change_bits(size_idx, size1 as u16, 16);
        self.writer.change_bits(size_idx + 16, size2 as u16, 16);
        self.writer.change_bits(size_idx + 32, size3 as u16, 16);
    }

    /// Encode one stream and pad it to fill the last byte
    fn encode_stream<VV: AsMut<Vec<u8>>>(
        table: &HuffmanTable,
        writer: &mut BitWriter<VV>,
        data: &[u8],
    ) {
        let mut groups = data.rchunks_exact(4);
        for group in &mut groups {
            let (a, a_len) = table.codes[group[3] as usize];
            let (b, b_len) = table.codes[group[2] as usize];
            let (c, c_len) = table.codes[group[1] as usize];
            let (d, d_len) = table.codes[group[0] as usize];
            let ab_len = a_len + b_len;
            let abc_len = ab_len + c_len;
            let bits = u64::from(a)
                | u64::from(b) << a_len
                | u64::from(c) << ab_len
                | u64::from(d) << abc_len;
            writer.write_bits(bits, (abc_len + d_len) as usize);
        }
        for &symbol in groups.remainder().iter().rev() {
            let (code, num_bits) = table.codes[symbol as usize];
            writer.write_bits(code, num_bits as usize);
        }

        let bits_to_fill = writer.misaligned();
        if bits_to_fill == 0 {
            writer.write_bits(1u32, 8);
        } else {
            writer.write_bits(1u32, bits_to_fill);
        }
    }

    pub(super) fn weights(&self) -> Vec<u8> {
        let max = self.table.codes.iter().map(|(_, nb)| nb).max().unwrap();
        let weights = self
            .table
            .codes
            .iter()
            .copied()
            .map(|(_, nb)| if nb == 0 { 0 } else { max - nb + 1 })
            .collect::<Vec<u8>>();

        weights
    }

    fn write_table(&mut self) {
        // TODO strategy for determining this?
        let weights = self.weights();
        let weights = &weights[..weights.len() - 1]; // dont encode last weight
        if weights.len() > 16 {
            let size_idx = self.writer.index();
            self.writer.write_bits(0u8, 8);
            let idx_before = self.writer.index();
            let mut encoder = FSEEncoder::new(
                fse_encoder::build_table_from_data(weights.iter().copied(), 6, true),
                self.writer,
            );
            encoder.encode_interleaved(weights);
            let encoded_len = (self.writer.index() - idx_before) / 8;
            assert!(encoded_len < 128);
            self.writer.change_bits(size_idx, encoded_len as u8, 8);
        } else {
            self.writer.write_bits(weights.len() as u8 + 127, 8);
            let pairs = weights.chunks_exact(2);
            let remainder = pairs.remainder();
            for pair in pairs.into_iter() {
                let weight1 = pair[0];
                let weight2 = pair[1];
                assert!(weight1 < 16);
                assert!(weight2 < 16);
                self.writer.write_bits(weight2, 4);
                self.writer.write_bits(weight1, 4);
            }
            if !remainder.is_empty() {
                let weight = remainder[0];
                assert!(weight < 16);
                self.writer.write_bits(weight << 4, 8);
            }
        }
    }
}

pub struct HuffmanTable {
    /// Index is the symbol, values are the bitstring in the lower bits of the u32 and the amount of bits in the u8
    codes: Vec<(u32, u8)>,
}

impl HuffmanTable {
    pub fn build_from_data(data: &[u8]) -> Self {
        let mut counts = [0; 256];
        let mut max = 0;
        for x in data {
            counts[*x as usize] += 1;
            max = max.max(*x);
        }

        Self::build_from_counts(&counts[..=max as usize])
    }

    pub fn build_from_counts(counts: &[usize]) -> Self {
        assert!(counts.len() <= 256);
        let mut leaves: Vec<_> = counts
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, count)| *count != 0)
            .collect();
        assert!(!leaves.is_empty());
        let mut weights = alloc::vec![0; counts.len().max(2)];
        if leaves.len() == 1 {
            let symbol = leaves[0].0;
            weights[symbol] = 1;
            weights[usize::from(symbol == 0)] = 1;
        } else {
            leaves.sort_unstable_by_key(|&(symbol, count)| (count, symbol));
            let mut minimum_count = 1;
            loop {
                let depths = code_depths(&leaves, minimum_count);
                let max_depth = *depths[..leaves.len()].iter().max().unwrap();
                if max_depth <= MAX_CODE_BITS as u8 {
                    for (&(symbol, _), depth) in leaves.iter().zip(depths) {
                        weights[symbol] = (max_depth - depth + 1) as usize;
                    }
                    break;
                }
                // Raising the rarest counts bounds the code lengths while
                // preserving the frequency ordering of the leaves.
                minimum_count *= 2;
            }
        }

        Self::build_from_weights(&weights)
    }

    pub fn build_from_weights(weights: &[usize]) -> Self {
        let mut by_weight = [0u32; MAX_CODE_BITS + 1];
        for &weight in weights {
            by_weight[weight] += 1;
        }
        by_weight[0] = 0;
        let sum: u32 = by_weight
            .iter()
            .enumerate()
            .skip(1)
            .map(|(weight, count)| count << (weight - 1))
            .sum();
        assert!(sum.is_power_of_two());
        let max_bits = sum.ilog2() as usize;

        let mut next_code = [0u32; MAX_CODE_BITS + 1];
        for weight in 1..=max_bits {
            next_code[weight] = (next_code[weight - 1] + by_weight[weight - 1]) >> 1;
        }
        let codes = weights
            .iter()
            .map(|&weight| {
                if weight == 0 {
                    return (0, 0);
                }
                let code = next_code[weight];
                next_code[weight] += 1;
                (code, (max_bits + 1 - weight) as u8)
            })
            .collect();
        Self { codes }
    }

    pub fn can_encode(&self, other: &Self) -> Option<usize> {
        if other.codes.len() > self.codes.len() {
            return None;
        }
        let mut sum = 0;
        for ((_, other_num_bits), (_, self_num_bits)) in other.codes.iter().zip(self.codes.iter()) {
            if *other_num_bits != 0 && *self_num_bits == 0 {
                return None;
            }
            sum += other_num_bits.abs_diff(*self_num_bits) as usize;
        }
        Some(sum)
    }
}

const MAX_CODE_BITS: usize = 11;
const MAX_NODES: usize = 2 * 256 - 1;

fn code_depths(leaves: &[(usize, usize)], minimum_count: usize) -> [u8; MAX_NODES] {
    let leaf_count = leaves.len();
    let root = leaf_count * 2 - 2;
    let mut frequency = [0; MAX_NODES];
    let mut parent = [0; MAX_NODES];
    for (weight, &(_, count)) in frequency.iter_mut().zip(leaves) {
        *weight = count.max(minimum_count);
    }

    // Leaves and merged nodes are each already in nondecreasing order,
    // so finding the next two minimum counts takes constant time.
    let mut first_leaf = 0;
    let mut first_parent = leaf_count;
    let mut next_child = |built, frequency: &[usize]| {
        if first_parent == built
            || (first_leaf < leaf_count && frequency[first_leaf] <= frequency[first_parent])
        {
            let child = first_leaf;
            first_leaf += 1;
            child
        } else {
            let child = first_parent;
            first_parent += 1;
            child
        }
    };
    for node in leaf_count..=root {
        let left = next_child(node, &frequency);
        let right = next_child(node, &frequency);
        frequency[node] = frequency[left] + frequency[right];
        parent[left] = node;
        parent[right] = node;
    }

    let mut depths = [0u8; MAX_NODES];
    for node in (0..root).rev() {
        depths[node] = depths[parent[node]] + 1;
    }
    depths
}

#[test]
fn huffman() {
    let table = HuffmanTable::build_from_weights(&[2, 2, 2, 1, 1]);
    assert_eq!(table.codes[0], (1, 2));
    assert_eq!(table.codes[1], (2, 2));
    assert_eq!(table.codes[2], (3, 2));
    assert_eq!(table.codes[3], (0, 3));
    assert_eq!(table.codes[4], (1, 3));

    let table = HuffmanTable::build_from_weights(&[4, 3, 2, 0, 1, 1]);
    assert_eq!(table.codes[0], (1, 1));
    assert_eq!(table.codes[1], (1, 2));
    assert_eq!(table.codes[2], (1, 3));
    assert_eq!(table.codes[3], (0, 0));
    assert_eq!(table.codes[4], (0, 4));
    assert_eq!(table.codes[5], (1, 4));
}

#[test]
fn skewed_counts_have_bounded_prefix_codes() {
    for amount in 2..=256 {
        let counts: Vec<_> = (0..amount)
            .map(|symbol| 1usize << (symbol / 8).min(17))
            .collect();
        let table = HuffmanTable::build_from_counts(&counts);
        let occupied: u32 = table
            .codes
            .iter()
            .map(|&(_, bits)| {
                assert!((1..=MAX_CODE_BITS as u8).contains(&bits));
                1 << (MAX_CODE_BITS - bits as usize)
            })
            .sum();
        assert_eq!(occupied, 1 << MAX_CODE_BITS);
        for (index, &(code, length)) in table.codes.iter().enumerate() {
            for &(other, other_length) in &table.codes[..index] {
                let shorter = length.min(other_length);
                assert_ne!(
                    code >> (length - shorter),
                    other >> (other_length - shorter)
                );
            }
        }
    }
}

#[test]
fn counts() {
    let counts = &[3, 0, 4, 1, 5];
    let table = HuffmanTable::build_from_counts(counts).codes;

    assert_eq!(table[1].1, 0);
    assert!(table[3].1 >= table[0].1);
    assert!(table[0].1 >= table[2].1);
    assert!(table[2].1 >= table[4].1);

    let counts = &[3, 0, 4, 0, 7, 2, 2, 2, 0, 2, 2, 1, 5];
    let table = HuffmanTable::build_from_counts(counts).codes;

    assert_eq!(table[1].1, 0);
    assert_eq!(table[3].1, 0);
    assert_eq!(table[8].1, 0);
    assert!(table[11].1 >= table[5].1);
    assert!(table[5].1 >= table[6].1);
    assert!(table[6].1 >= table[7].1);
    assert!(table[7].1 >= table[9].1);
    assert!(table[9].1 >= table[10].1);
    assert!(table[10].1 >= table[0].1);
    assert!(table[0].1 >= table[2].1);
    assert!(table[2].1 >= table[12].1);
    assert!(table[12].1 >= table[4].1);
}

#[test]
fn from_data() {
    let counts = &[3, 0, 4, 1, 2];
    let table = HuffmanTable::build_from_counts(counts).codes;

    let data = &[0, 2, 4, 4, 0, 3, 2, 2, 0, 2];
    let table2 = HuffmanTable::build_from_data(data).codes;

    assert_eq!(table, table2);
}
