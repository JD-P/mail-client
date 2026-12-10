use crate::bit_io::BitWriter;
use alloc::vec::Vec;

pub(crate) struct FSEEncoder<'output, V: AsMut<Vec<u8>>> {
    pub(super) table: FSETable,
    writer: &'output mut BitWriter<V>,
}

impl<V: AsMut<Vec<u8>>> FSEEncoder<'_, V> {
    pub fn new(table: FSETable, writer: &mut BitWriter<V>) -> FSEEncoder<'_, V> {
        FSEEncoder { table, writer }
    }

    #[cfg(any(test, feature = "fuzz_exports"))]
    pub fn into_table(self) -> FSETable {
        self.table
    }

    /// Encodes the data using the provided table
    /// Writes
    /// * Table description
    /// * Encoded data
    /// * Last state index
    /// * Padding bits to fill up last byte
    #[cfg(any(test, feature = "fuzz_exports"))]
    pub fn encode(&mut self, data: &[u8]) {
        self.write_table();

        let mut state = self.table.start_state(data[data.len() - 1]);
        for x in data[0..data.len() - 1].iter().rev().copied() {
            let next = self.table.next_state(x, state.index);
            let diff = state.index - next.baseline;
            self.writer.write_bits(diff as u64, next.num_bits as usize);
            state = next;
        }
        self.writer
            .write_bits(state.index as u64, self.acc_log() as usize);

        let bits_to_fill = self.writer.misaligned();
        if bits_to_fill == 0 {
            self.writer.write_bits(1u32, 8);
        } else {
            self.writer.write_bits(1u32, bits_to_fill);
        }
    }

    /// Encodes the data using the provided table but with two interleaved streams
    /// Writes
    /// * Table description
    /// * Encoded data with two interleaved states
    /// * Both Last state indexes
    /// * Padding bits to fill up last byte
    pub fn encode_interleaved(&mut self, data: &[u8]) {
        self.write_table();

        let mut state_1 = self.table.start_state(data[data.len() - 1]);
        let mut state_2 = self.table.start_state(data[data.len() - 2]);

        // The first two symbols are represented by the start states
        // Then encode the state transitions for two symbols at a time
        let mut idx = data.len() - 4;
        loop {
            {
                let state = state_1;
                let x = data[idx + 1];
                let next = self.table.next_state(x, state.index);
                let diff = state.index - next.baseline;
                self.writer.write_bits(diff as u64, next.num_bits as usize);
                state_1 = next;
            }
            {
                let state = state_2;
                let x = data[idx];
                let next = self.table.next_state(x, state.index);
                let diff = state.index - next.baseline;
                self.writer.write_bits(diff as u64, next.num_bits as usize);
                state_2 = next;
            }

            if idx < 2 {
                break;
            }
            idx -= 2;
        }

        // Determine if we have an even or odd number of symbols to encode
        // If odd we need to encode the last states transition and encode the final states in the flipped order
        if idx == 1 {
            let state = state_1;
            let x = data[0];
            let next = self.table.next_state(x, state.index);
            let diff = state.index - next.baseline;
            self.writer.write_bits(diff as u64, next.num_bits as usize);
            state_1 = next;

            self.writer
                .write_bits(state_2.index as u64, self.acc_log() as usize);
            self.writer
                .write_bits(state_1.index as u64, self.acc_log() as usize);
        } else {
            self.writer
                .write_bits(state_1.index as u64, self.acc_log() as usize);
            self.writer
                .write_bits(state_2.index as u64, self.acc_log() as usize);
        }

        let bits_to_fill = self.writer.misaligned();
        if bits_to_fill == 0 {
            self.writer.write_bits(1u32, 8);
        } else {
            self.writer.write_bits(1u32, bits_to_fill);
        }
    }

    fn write_table(&mut self) {
        self.table.write_table(self.writer);
    }

    pub(super) fn acc_log(&self) -> u8 {
        self.table.acc_log()
    }
}

#[derive(Debug, Clone)]
pub struct FSETable {
    symbols: [Symbol; 256],
    /// The decoder's states, grouped by symbol and ordered by index within each group.
    states: Vec<State>,
    pub(crate) table_size: usize,
}

impl FSETable {
    #[inline]
    pub(crate) fn next_state(&self, symbol: u8, idx: usize) -> &State {
        let symbol = &self.symbols[symbol as usize];
        let idx = idx + self.table_size;
        let bits = symbol.max_bits - u8::from(idx < symbol.threshold);
        // Invert the decoder's transition ranges. Each symbol owns the
        // successive state numbers beginning at its normalized frequency.
        let state = (idx >> bits) + symbol.first_state - symbol.probability.unsigned_abs() as usize;
        &self.states[state]
    }

    pub(crate) fn start_state(&self, symbol: u8) -> &State {
        self.next_state(symbol, 0)
    }

    pub fn acc_log(&self) -> u8 {
        self.table_size.ilog2() as u8
    }

    pub(crate) fn write_table<V: AsMut<Vec<u8>>>(&self, writer: &mut BitWriter<V>) {
        writer.write_bits(self.acc_log() - 5, 4);
        let mut probability_counter = 0usize;
        let probability_sum = 1 << self.acc_log();

        let mut prob_idx = 0;
        while probability_counter < probability_sum {
            let max_remaining_value = probability_sum - probability_counter + 1;
            let bits_to_write = max_remaining_value.ilog2() + 1;
            let low_threshold = ((1 << bits_to_write) - 1) - (max_remaining_value);
            let mask = (1 << (bits_to_write - 1)) - 1;

            let prob = self.symbols[prob_idx].probability;
            prob_idx += 1;
            let value = (prob + 1) as u32;
            if value < low_threshold as u32 {
                writer.write_bits(value, bits_to_write as usize - 1);
            } else if value > mask {
                writer.write_bits(value + low_threshold as u32, bits_to_write as usize);
            } else {
                writer.write_bits(value, bits_to_write as usize);
            }

            if prob == -1 {
                probability_counter += 1;
            } else if prob > 0 {
                probability_counter += prob as usize;
            } else {
                let mut zeros = 0u8;
                while self.symbols[prob_idx].probability == 0 {
                    zeros += 1;
                    prob_idx += 1;
                    if zeros == 3 {
                        writer.write_bits(3u8, 2);
                        zeros = 0;
                    }
                }
                writer.write_bits(zeros, 2);
            }
        }
        writer.write_bits(0u8, writer.misaligned());
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Symbol {
    first_state: usize,
    probability: i32,
    threshold: usize,
    max_bits: u8,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct State {
    /// How many bits the range of this state needs to be encoded as.
    pub(crate) num_bits: u8,
    /// The first index targeted by this state.
    pub(crate) baseline: usize,
    /// Index of this state in the decoding table.
    pub(crate) index: usize,
}

pub fn build_table_from_data(
    data: impl Iterator<Item = u8>,
    max_log: u8,
    avoid_0_numbit: bool,
) -> FSETable {
    let mut counts = [0usize; 256];
    let mut total = 0usize;
    let mut highest_symbol = 0;
    for symbol in data {
        counts[symbol as usize] += 1;
        total += 1;
        highest_symbol = highest_symbol.max(symbol as usize);
    }
    let distinct = counts[..=highest_symbol]
        .iter()
        .filter(|&&count| count != 0)
        .count();
    let min_log = distinct.next_power_of_two().ilog2().max(5);
    let acc_log = total.ilog2().max(min_log).min(u32::from(max_log)) as u8;
    let table_size = 1usize << acc_log;
    let mut probabilities = [0i32; 256];

    if distinct == 1 {
        // A compressed table still needs an encodable alternative, even
        // when the input uses just one symbol.
        let other = usize::from(highest_symbol == 0);
        let other_count = if avoid_0_numbit { table_size / 2 } else { 1 };
        probabilities[highest_symbol] = (table_size - other_count) as i32;
        probabilities[other] = other_count as i32;
        highest_symbol = highest_symbol.max(other);
    } else {
        // Reserve a state for each observed symbol, then apportion the rest
        // by cumulative frequency. This rounds once per symbol and still
        // guarantees that the probabilities sum to exactly the table size.
        let extra_states = table_size - distinct;
        let mut cumulative = total / 2;
        let mut allocated = 0;
        for (probability, count) in probabilities
            .iter_mut()
            .zip(counts)
            .take(highest_symbol + 1)
        {
            if count != 0 {
                cumulative += count * extra_states;
                let next = cumulative / total;
                *probability = (next - allocated + 1) as i32;
                allocated = next;
            }
        }

        if avoid_0_numbit {
            // FSE-compressed Huffman weights use the end of the bitstream to
            // determine their length, so each decoded weight must consume bits.
            let half = table_size as i32 / 2;
            let (largest_index, largest) = probabilities[..=highest_symbol]
                .iter_mut()
                .enumerate()
                .max_by_key(|(_, count)| **count)
                .unwrap();
            if *largest > half {
                let excess = *largest - half;
                *largest = half;
                let (_, second) = probabilities[..=highest_symbol]
                    .iter_mut()
                    .enumerate()
                    .filter(|(index, _)| *index != largest_index)
                    .max_by_key(|(_, count)| **count)
                    .unwrap();
                *second += excess;
            }
        }
    }

    build_table_from_probabilities(&probabilities[..=highest_symbol], acc_log)
}

pub(super) fn build_table_from_probabilities(probs: &[i32], acc_log: u8) -> FSETable {
    let table_size = 1 << acc_log;
    let mut spread = alloc::vec![0; table_size];
    let mut symbols = [Symbol::default(); 256];
    let mut next_state = [0; 256];
    let mut first_state = 0;
    let mut high = table_size;
    for (symbol, probability) in probs.iter().copied().enumerate() {
        let count = probability.unsigned_abs() as usize;
        if count == 0 {
            continue;
        }
        let max_bits = acc_log - (count - 1).max(1).ilog2() as u8;
        symbols[symbol] = Symbol {
            first_state,
            probability,
            threshold: count << max_bits,
            max_bits,
        };
        next_state[symbol] = count;
        first_state += count;
        if probability == -1 {
            high -= 1;
            spread[high] = symbol as u8;
        }
    }

    let mut position = 0;
    for (symbol, probability) in probs.iter().copied().enumerate() {
        for _ in 0..probability {
            spread[position] = symbol as u8;
            position = next_position(position, table_size);
            while position >= high {
                position = next_position(position, table_size);
            }
        }
    }

    let mut states = alloc::vec![State::default(); table_size];
    for (index, symbol) in spread.into_iter().enumerate() {
        let symbol = symbol as usize;
        let next = next_state[symbol];
        next_state[symbol] += 1;
        let transition = &symbols[symbol];
        let state_index =
            transition.first_state + next - transition.probability.unsigned_abs() as usize;
        let num_bits = acc_log - next.ilog2() as u8;
        states[state_index] = State {
            num_bits,
            baseline: (next << num_bits) - table_size,
            index,
        };
    }
    FSETable {
        symbols,
        states,
        table_size,
    }
}

/// Calculate the position of the next entry of the table given the current
/// position and size of the table.
fn next_position(mut p: usize, table_size: usize) -> usize {
    p += (table_size >> 1) + (table_size >> 3) + 3;
    p &= table_size - 1;
    p
}
