# ruzstd 0.9.1

The library source and MIT license come from the crates.io release of ruzstd
0.9.1, at commit `aa145e8757c6982aab6a8336d3bba43d1a4c6fae` of
[KillingSpark/zstd-rs](https://github.com/KillingSpark/zstd-rs).
The release archive SHA-256 is
`69e4ce4a039f42bf25920b95667e4d789e98749ab11bbb8d2c2936f788421bb5`.

The local manifest builds the library and omits the upstream examples,
benchmarks, development dependencies, and internal Rust standard library
build mode. The decoding module exposes the existing frame and block header
readers so the Tantivy compatibility crate can bound decompression without
decoding a frame twice.

The local codec writes sized frames for bulk slice input and uses shorter
match searches with repeat offsets. Its Huffman coder uses actual symbol
frequencies and its FSE coder uses direct transitions. The decoder reads
Huffman streams together and uses contiguous copies where the window permits.
