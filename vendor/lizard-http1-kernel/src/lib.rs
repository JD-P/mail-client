//! Portable, executable Verus kernels for strict HTTP/1 message admission.
//!
//! Extracted from JD-P/httpd-rs at revision
//! 3a61f6e7907ad0bfd58f0b7624fd8e2785328e78. The executable functions in
//! this package are the functions checked by Verus; there is no duplicate
//! runtime model.

#![forbid(unsafe_code)]

use vstd::prelude::*;

verus! {

pub open spec fn no_crlf_nul(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] != 0x0a && s[i] != 0x0d && s[i] != 0
}

/// RFC 9110 field-value bytes: HTAB, SP, visible ASCII and obs-text.  All
/// other controls and DEL are rejected so downstream parsers cannot disagree
/// with the serializer about a field boundary.
pub open spec fn header_value_byte_ok(b: u8) -> bool {
    b == b'\t' || (b >= 0x20 && b != 0x7f)
}

pub open spec fn header_value_ok(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> header_value_byte_ok(s[i])
}

pub open spec fn hex_val(b: u8) -> Option<u8> {
    if b >= b'0' && b <= b'9' {
        Some((b - b'0') as u8)
    } else if b >= b'a' && b <= b'f' {
        Some((b - b'a' + 10) as u8)
    } else if b >= b'A' && b <= b'F' {
        Some((b - b'A' + 10) as u8)
    } else {
        None
    }
}

fn hex_val_exec(b: u8) -> (v: Option<u8>)
    ensures v == hex_val(b),
{
    if b >= b'0' && b <= b'9' {
        Some((b - b'0') as u8)
    } else if b >= b'a' && b <= b'f' {
        Some((b - b'a' + 10) as u8)
    } else if b >= b'A' && b <= b'F' {
        Some((b - b'A' + 10) as u8)
    } else {
        None
    }
}

fn tchar_ok(b: u8) -> (ok: bool)
    ensures ok == is_tchar(b),
{
    (b >= b'a' && b <= b'z')
        || (b >= b'A' && b <= b'Z')
        || (b >= b'0' && b <= b'9')
        || b == b'!' || b == b'#' || b == b'$' || b == b'%' || b == b'&'
        || b == b'\'' || b == b'*' || b == b'+' || b == b'-' || b == b'.'
        || b == b'^' || b == b'_' || b == b'`' || b == b'|' || b == b'~'
}
// ---------------------------------------------------------------------------
// Header sanitization
// ---------------------------------------------------------------------------

/// Validate a header value before it is written to the wire.
///
/// Rejects every control byte except HTAB, plus DEL.  This is the single choke
/// point for every header the daemon emits, including headers derived from
/// file names and CGI output, which is how response-splitting vulnerabilities
/// usually enter.
pub fn sanitize_header_value(input: &[u8]) -> (out: Option<Vec<u8>>)
    ensures
        match out {
            Some(v) => {
                &&& no_crlf_nul(v@)
                &&& header_value_ok(v@)
                &&& v@.len() == input@.len()
                &&& forall|i: int| 0 <= i < v@.len() ==> v@[i] == input@[i]
            }
            None => true,
        },
{
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|k: int| 0 <= k < i ==> #[trigger] header_value_byte_ok(input@[k]),
            forall|k: int| 0 <= k < i ==> #[trigger] input@[k] != 0
                && input@[k] != b'\r' && input@[k] != b'\n',
        decreases input.len() - i,
    {
        let b = input[i];
        if !(b == b'\t' || (b >= 0x20 && b != 0x7f)) {
            return None;
        }
        i = i + 1;
    }
    assert(header_value_ok(input@));
    assert(no_crlf_nul(input@));
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut j: usize = 0;
    while j < input.len()
        invariant
            j <= input.len(),
            out@.len() == j,
            forall|k: int| 0 <= k < j ==> out@[k] == input@[k],
            header_value_ok(out@),
            no_crlf_nul(out@),
            no_crlf_nul(input@),
            header_value_ok(input@),
        decreases input.len() - j,
    {
        out.push(input[j]);
        j = j + 1;
    }
    Some(out)
}

/// HTTP token characters (RFC 9110 `tchar`).  Header names and methods are
/// tokens; using an allow-list prevents request smuggling via exotic
/// whitespace and control characters.
pub open spec fn is_tchar(b: u8) -> bool {
    ||| (b >= b'a' && b <= b'z')
    ||| (b >= b'A' && b <= b'Z')
    ||| (b >= b'0' && b <= b'9')
    ||| b == b'!' || b == b'#' || b == b'$' || b == b'%' || b == b'&'
    ||| b == b'\'' || b == b'*' || b == b'+' || b == b'-' || b == b'.'
    ||| b == b'^' || b == b'_' || b == b'`' || b == b'|' || b == b'~'
}

pub open spec fn all_tchars(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> is_tchar(s[i])
}

proof fn lemma_all_tchars_index(s: Seq<u8>, i: int)
    requires all_tchars(s), 0 <= i < s.len(),
    ensures is_tchar(s[i]),
{
}

pub fn valid_token(input: &[u8]) -> (ok: bool)
    ensures ok == (input@.len() > 0 && all_tchars(input@)),
{
    if input.len() == 0 {
        return false;
    }
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] is_tchar(input@[j]),
        decreases input.len() - i,
    {
        if !tchar_ok(input[i]) {
            return false;
        }
        i = i + 1;
    }
    assert(all_tchars(input@));
    true
}
// ---------------------------------------------------------------------------
// HTTP/1.1 request head parsing and framing
// ---------------------------------------------------------------------------

/// HTTP versions accepted on the wire.  HTTP/2 is framed by the `h2` crate,
/// so this parser only ever produces the two HTTP/1.x versions.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpVersion {
    Http10,
    Http11,
}

/// Why a request head was rejected.  The server maps these variants to the
/// same status codes and messages it used before the parser moved here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HeadError {
    NulByte,
    TooManyEmptyLines,
    UnterminatedRequestLine,
    RequestLineTooLong,
    MissingMethod,
    MissingTarget,
    MissingVersion,
    WhitespaceInRequestLine,
    InvalidMethod,
    InvalidTargetByte,
    InvalidVersion,
    VersionNotSupported,
    UnterminatedHeaders,
    UnterminatedHeader,
    HeaderLineTooLong,
    ObsoleteFolding,
    MissingColon,
    InvalidHeaderName,
    InvalidHeaderValue,
    TooManyHeaders,
    DuplicateHost,
    MissingHost,
    InvalidHost,
    InvalidAuthority,
    NotOriginForm,
    FragmentInTarget,
    BothTransferEncodingAndContentLength,
    DuplicateTransferEncoding,
    DuplicateContentLength,
    TransferEncodingInHttp10,
    UnsupportedTransferCoding,
    InvalidContentLength,
    ConflictingContentLength,
    DuplicateConnection,
    ForbiddenProxyConnection,
    InvalidConnection,
    DuplicateExpect,
    UnsupportedExpectation,
    InvalidTe,
}

/// How the body of a request is delimited.  `Chunked` is only produced for
/// HTTP/1.1 and only when there is no `Content-Length` header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BodyFraming {
    None,
    Length(u64),
    Chunked,
}

/// The result of parsing one complete request head.  Header names are
/// lowercased; values are trimmed of leading/trailing OWS.
#[derive(Debug)]
pub struct ParsedHead {
    pub method: Vec<u8>,
    pub target: Vec<u8>,
    pub raw_path: Vec<u8>,
    pub query: Vec<u8>,
    pub version: HttpVersion,
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub expect_continue: bool,
}

pub open spec fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

pub open spec fn lower_byte(b: u8) -> u8 {
    if b >= b'A' && b <= b'Z' { ((b as int) + 32) as u8 } else { b }
}

pub open spec fn eq_ignore_ascii_case_spec(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len()
        && forall|i: int| 0 <= i < a.len() ==> lower_byte(a[i]) == lower_byte(b[i])
}

pub open spec fn all_target_bytes(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] >= 0x21 && s[i] != 0x7f
}

pub open spec fn valid_method(s: Seq<u8>) -> bool {
    s.len() > 0 && s.len() <= 64 && all_tchars(s)
}

pub open spec fn valid_target(s: Seq<u8>) -> bool {
    s.len() > 0 && all_target_bytes(s)
}
pub open spec fn valid_header_name(s: Seq<u8>) -> bool {
    s.len() > 0 && all_tchars(s)
}

/// Header values may contain HTAB and any byte above SP, except DEL.  Bytes
/// below SP other than HTAB (including CR, LF and NUL) are rejected.
pub open spec fn valid_header_value(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> is_ows(s[i]) || (s[i] >= 0x20 && s[i] != 0x7f)
}

pub open spec fn trimmed_header_value(s: Seq<u8>) -> bool {
    s.len() == 0 || (!is_ows(s[0]) && !is_ows(s[s.len() - 1]))
}

pub open spec fn header_ok(h: (Vec<u8>, Vec<u8>)) -> bool {
    &&& valid_header_name(h.0@)
    &&& valid_header_value(h.1@)
    &&& trimmed_header_value(h.1@)
}

pub open spec fn headers_ok(hs: Seq<(Vec<u8>, Vec<u8>)>) -> bool {
    forall|i: int| 0 <= i < hs.len() ==> #[trigger] header_ok(hs[i])
}
/// Admission for one HTTP header field.  Names must be tokens and
/// values may contain only HTAB, SP and visible bytes; CR, LF, NUL and other
/// CTLs cannot be serialized into an HTTP head.
pub fn header_field_admit(name: &[u8], value: &[u8]) -> (ok: bool)
    ensures ok == (valid_header_name(name@) && valid_header_value(value@)),
{
    if !valid_token(name) {
        return false;
    }
    assert(valid_header_name(name@));
    let mut i: usize = 0;
    while i < value.len()
        invariant
            i <= value.len(),
            forall|j: int| 0 <= j < i ==> #[trigger] is_ows(value@[j])
                || (value@[j] >= 0x20 && value@[j] != 0x7f),
        decreases value.len() - i,
    {
        let b = value[i];
        if !(is_ows_exec(b) || (b >= 0x20 && b != 0x7f)) {
            assert(!valid_header_value(value@));
            return false;
        }
        i = i + 1;
    }
    assert(valid_header_value(value@));
    true
}
pub open spec fn is_hex_byte(b: u8) -> bool {
    (b >= b'0' && b <= b'9') || (b >= b'a' && b <= b'f') || (b >= b'A' && b <= b'F')
}

pub open spec fn hex_digit_nat(b: u8) -> int {
    match hex_val(b) {
        Some(value) => value as int,
        None => 0,
    }
}

/// Mathematical value of the first `end` hexadecimal digits.  The executable
/// parser refines this unbounded-integer fold whenever the result fits u64.
pub open spec fn hex_prefix_value_spec(input: Seq<u8>, end: int) -> int
    recommends 0 <= end <= input.len(),
    decreases end,
{
    if end <= 0 {
        0
    } else {
        hex_prefix_value_spec(input, end - 1) * 16 + hex_digit_nat(input[end - 1])
    }
}

/// Checked hexadecimal parser used for HTTP chunk sizes. An accepted value
/// cannot wrap u64 and every consumed byte is an ASCII hexadecimal digit.
pub fn parse_chunk_size_hex(input: &[u8]) -> (out: Option<u64>)
    ensures
        match out {
            Some(value) => input@.len() > 0
                && (forall|i: int| 0 <= i < input@.len() ==> is_hex_byte(input@[i]))
                && value as int == hex_prefix_value_spec(input@, input@.len() as int),
            None => true,
        },
{
    if input.len() == 0 {
        return None;
    }
    let mut value: u64 = 0;
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            forall|j: int| 0 <= j < i ==> is_hex_byte(input@[j]),
            value as int == hex_prefix_value_spec(input@, i as int),
        decreases input.len() - i,
    {
        let digit = match hex_val_exec(input[i]) {
            Some(digit) => digit as u64,
            None => return None,
        };
        if value > (u64::MAX - digit) / 16 {
            return None;
        }
        assert(value <= (u64::MAX - digit) / 16);
        assert(value * 16 <= u64::MAX - digit);
        assert(digit as int == hex_digit_nat(input@[i as int]));
        value = value * 16 + digit;
        i = i + 1;
    }
    Some(value)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ChunkExtensionState {
    AfterSize,
    BeforeSemicolon,
    BeforeName,
    Name,
    AfterName,
    BeforeValue,
    TokenValue,
    AfterValue,
    Quoted,
    QuotedEscape,
}

pub open spec fn chunk_qdtext_byte(b: u8) -> bool {
    b == b'\t' || b == b' ' || b == b'!' || (b >= 0x23 && b <= 0x5b)
        || (b >= 0x5d && b <= 0x7e) || b >= 0x80
}

pub open spec fn chunk_quoted_pair_byte(b: u8) -> bool {
    b == b'\t' || b == b' ' || (b >= 0x21 && b <= 0x7e) || b >= 0x80
}

pub open spec fn chunk_extension_accepting(state: ChunkExtensionState) -> bool {
    match state {
        ChunkExtensionState::AfterSize
        | ChunkExtensionState::Name
        | ChunkExtensionState::TokenValue
        | ChunkExtensionState::AfterValue => true,
        _ => false,
    }
}

pub open spec fn chunk_extension_step_spec(
    state: ChunkExtensionState,
    byte: u8,
) -> Option<ChunkExtensionState> {
    match state {
        ChunkExtensionState::AfterSize => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeSemicolon => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeName => {
            if is_ows(byte) { Some(ChunkExtensionState::BeforeName) }
            else if is_tchar(byte) { Some(ChunkExtensionState::Name) }
            else { None }
        }
        ChunkExtensionState::Name => {
            if is_tchar(byte) { Some(ChunkExtensionState::Name) }
            else if is_ows(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterName => {
            if is_ows(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::BeforeValue => {
            if is_ows(byte) { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b'"' { Some(ChunkExtensionState::Quoted) }
            else if is_tchar(byte) { Some(ChunkExtensionState::TokenValue) }
            else { None }
        }
        ChunkExtensionState::TokenValue => {
            if is_tchar(byte) { Some(ChunkExtensionState::TokenValue) }
            else if is_ows(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterValue => {
            if is_ows(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::Quoted => {
            if byte == b'"' { Some(ChunkExtensionState::AfterValue) }
            else if byte == b'\\' { Some(ChunkExtensionState::QuotedEscape) }
            else if chunk_qdtext_byte(byte) { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
        ChunkExtensionState::QuotedEscape => {
            if chunk_quoted_pair_byte(byte) { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
    }
}

fn chunk_extension_step_exec(
    state: ChunkExtensionState,
    byte: u8,
) -> (next: Option<ChunkExtensionState>)
    ensures next == chunk_extension_step_spec(state, byte),
{
    match state {
        ChunkExtensionState::AfterSize => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeSemicolon => {
            if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeSemicolon) }
            else { None }
        }
        ChunkExtensionState::BeforeName => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeName) }
            else if tchar_ok(byte) { Some(ChunkExtensionState::Name) }
            else { None }
        }
        ChunkExtensionState::Name => {
            if tchar_ok(byte) { Some(ChunkExtensionState::Name) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterName => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::AfterName) }
            else if byte == b'=' { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::BeforeValue => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::BeforeValue) }
            else if byte == b'"' { Some(ChunkExtensionState::Quoted) }
            else if tchar_ok(byte) { Some(ChunkExtensionState::TokenValue) }
            else { None }
        }
        ChunkExtensionState::TokenValue => {
            if tchar_ok(byte) { Some(ChunkExtensionState::TokenValue) }
            else if is_ows_exec(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::AfterValue => {
            if is_ows_exec(byte) { Some(ChunkExtensionState::AfterValue) }
            else if byte == b';' { Some(ChunkExtensionState::BeforeName) }
            else { None }
        }
        ChunkExtensionState::Quoted => {
            if byte == b'"' { Some(ChunkExtensionState::AfterValue) }
            else if byte == b'\\' { Some(ChunkExtensionState::QuotedEscape) }
            else if byte == b'\t' || byte == b' ' || byte == b'!'
                || (byte >= 0x23 && byte <= 0x5b)
                || (byte >= 0x5d && byte <= 0x7e) || byte >= 0x80
            { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
        ChunkExtensionState::QuotedEscape => {
            if byte == b'\t' || byte == b' ' || (byte >= 0x21 && byte <= 0x7e)
                || byte >= 0x80
            { Some(ChunkExtensionState::Quoted) }
            else { None }
        }
    }
}

pub open spec fn chunk_extension_walk_spec(
    input: Seq<u8>,
    i: int,
    state: ChunkExtensionState,
) -> bool
    decreases input.len() - i,
{
    if i >= input.len() {
        chunk_extension_accepting(state)
    } else {
        match chunk_extension_step_spec(state, input[i]) {
            Some(next) => chunk_extension_walk_spec(input, i + 1, next),
            None => false,
        }
    }
}

fn chunk_extension_walk_exec(
    input: &[u8],
    i: usize,
    state: ChunkExtensionState,
) -> (ok: bool)
    requires i <= input.len(),
    ensures ok == chunk_extension_walk_spec(input@, i as int, state),
    decreases input.len() - i,
{
    if i >= input.len() {
        return match state {
            ChunkExtensionState::AfterSize
            | ChunkExtensionState::Name
            | ChunkExtensionState::TokenValue
            | ChunkExtensionState::AfterValue => true,
            _ => false,
        };
    }
    match chunk_extension_step_exec(state, input[i]) {
        Some(next) => chunk_extension_walk_exec(input, i + 1, next),
        None => false,
    }
}

pub fn chunk_extension_admit(input: &[u8]) -> (ok: bool)
    ensures
        ok == chunk_extension_walk_spec(input@, 0, ChunkExtensionState::AfterSize),
{
    chunk_extension_walk_exec(input, 0, ChunkExtensionState::AfterSize)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ChunkFramingState {
    pub chunks: u64,
    pub bytes: u64,
}

/// One overflow-free transition of the chunk framing budget. The runtime
/// consumes this transition for both request bodies and proxy responses.
pub fn chunk_framing_budget_step(
    state: ChunkFramingState,
    line_len: u64,
    data_chunk: bool,
    max_chunks: u64,
    max_bytes: u64,
) -> (next: Option<ChunkFramingState>)
    ensures
        match next {
            Some(out) => out.chunks <= max_chunks && out.bytes <= max_bytes
                && out.chunks == state.chunks + 1
                && out.bytes >= state.bytes,
            None => true,
        },
{
    let chunks = match state.chunks.checked_add(1) {
        Some(value) => value,
        None => return None,
    };
    let mut framing = match line_len.checked_add(2) {
        Some(value) => value,
        None => return None,
    };
    if data_chunk {
        framing = match framing.checked_add(2) {
            Some(value) => value,
            None => return None,
        };
    }
    let bytes = match state.bytes.checked_add(framing) {
        Some(value) => value,
        None => return None,
    };
    if chunks > max_chunks || bytes > max_bytes {
        None
    } else {
        Some(ChunkFramingState { chunks, bytes })
    }
}

pub open spec fn trailer_name_forbidden_spec(name: Seq<u8>) -> bool {
    eq_ignore_ascii_case_spec(name, b"content-length"@)
        || eq_ignore_ascii_case_spec(name, b"transfer-encoding"@)
        || eq_ignore_ascii_case_spec(name, b"host"@)
        || eq_ignore_ascii_case_spec(name, b"trailer"@)
}

fn trailer_name_forbidden(name: &[u8]) -> (forbidden: bool)
    ensures
        forbidden == trailer_name_forbidden_spec(name@),
{
    eq_ignore_ascii_case(name, b"content-length")
        || eq_ignore_ascii_case(name, b"transfer-encoding")
        || eq_ignore_ascii_case(name, b"host")
        || eq_ignore_ascii_case(name, b"trailer")
}

/// Trailer fields share one verified syntax gate. Message-framing and routing
/// fields are forbidden because applying them after the body would create a
/// second interpretation of the request or response.
pub fn http_trailer_field_admit(line: &[u8]) -> (ok: bool)
    ensures
        ok ==> exists|colon: int| 0 < colon < line@.len()
            && valid_header_name(line@.subrange(0, colon))
            && !trailer_name_forbidden_spec(line@.subrange(0, colon))
            && valid_header_value(line@.subrange(colon + 1, line@.len() as int)),
{
    let mut colon: usize = 0;
    while colon < line.len() && line[colon] != b':'
        invariant
            colon <= line.len(),
            forall|i: int| 0 <= i < colon ==> line@[i] != b':',
        decreases line.len() - colon,
    {
        colon = colon + 1;
    }
    if colon == line.len() {
        return false;
    }
    let name = &line[..colon];
    let value = &line[colon + 1..];
    if trailer_name_forbidden(name) {
        return false;
    }
    if !header_field_admit(name, value) {
        return false;
    }
    assert(0 < colon);
    true
}
pub open spec fn no_byte(s: Seq<u8>, b: u8) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] != b
}

pub open spec fn is_asterisk_path(s: Seq<u8>) -> bool {
    s.len() == 1 && s[0] == b'*'
}

pub open spec fn split_target_ok(target: Seq<u8>, path: Seq<u8>, query: Seq<u8>) -> bool {
    &&& path.len() > 0
    &&& (is_asterisk_path(path) || (path[0] == b'/' && no_byte(path, b'?')
        && no_byte(path, b'#')))
    &&& no_byte(query, b'#')
}

pub open spec fn name_transfer_encoding() -> Seq<u8> {
    b"transfer-encoding"@
}

pub open spec fn name_content_length() -> Seq<u8> {
    b"content-length"@
}

pub open spec fn has_header_range(
    hs: Seq<(Vec<u8>, Vec<u8>)>,
    lo: int,
    hi: int,
    name: Seq<u8>,
) -> bool {
    exists|i: int| lo <= i < hi && #[trigger] hs[i].0@ == name
}

pub open spec fn has_header(hs: Seq<(Vec<u8>, Vec<u8>)>, name: Seq<u8>) -> bool {
    has_header_range(hs, 0, hs.len() as int, name)
}

proof fn lemma_has_header_range_snoc(
    hs: Seq<(Vec<u8>, Vec<u8>)>,
    lo: int,
    hi: int,
    name: Seq<u8>,
)
    requires 0 <= lo <= hi < hs.len(),
    ensures
        has_header_range(hs, lo, hi + 1, name) == (has_header_range(hs, lo, hi, name)
            || hs[hi].0@ == name),
{
    assert(has_header_range(hs, lo, hi + 1, name) ==> (has_header_range(hs, lo, hi, name)
        || hs[hi].0@ == name)) by {
        if has_header_range(hs, lo, hi + 1, name) {
            let i = choose|i: int| lo <= i < hi + 1 && hs[i].0@ == name;
            if i < hi {
                assert(has_header_range(hs, lo, hi, name));
            } else {
                assert(i == hi);
                assert(hs[hi].0@ == name);
            }
        }
    }
    assert((has_header_range(hs, lo, hi, name) || hs[hi].0@ == name)
        ==> has_header_range(hs, lo, hi + 1, name)) by {
        if has_header_range(hs, lo, hi, name) {
            let i = choose|i: int| lo <= i < hi && hs[i].0@ == name;
            assert(lo <= i < hi + 1);
        } else {
            assert(lo <= hi < hi + 1);
        }
    }
}

pub open spec fn parsed_head_ok(h: ParsedHead) -> bool {
    &&& valid_method(h.method@)
    &&& valid_target(h.target@)
    &&& headers_ok(h.headers@)
    &&& split_target_ok(h.target@, h.raw_path@, h.query@)
    &&& !(has_header(h.headers@, name_transfer_encoding())
        && has_header(h.headers@, name_content_length()))
    &&& (h.framing == BodyFraming::Chunked ==> h.version == HttpVersion::Http11)
}

fn is_ows_exec(b: u8) -> (r: bool)
    ensures r == is_ows(b),
{
    b == b' ' || b == b'\t'
}

fn lower_byte_exec(b: u8) -> (l: u8)
    ensures l == lower_byte(b),
{
    if b >= b'A' && b <= b'Z' { (b + 32) as u8 } else { b }
}

proof fn lemma_lower_tchar(b: u8)
    requires is_tchar(b),
    ensures is_tchar(lower_byte(b)),
{
    if b >= b'A' && b <= b'Z' {
        assert(lower_byte(b) == b + 32);
        assert(lower_byte(b) >= b'a' && lower_byte(b) <= b'z');
    } else {
        assert(lower_byte(b) == b);
    }
}

fn trim_range(input: &[u8]) -> (r: (usize, usize))
    ensures
        0 <= r.0 <= r.1 <= input.len(),
        r.0 == input.len() || !is_ows(input@[r.0 as int]),
        r.1 == r.0 || !is_ows(input@[r.1 as int - 1]),
        forall|i: int| 0 <= i < r.0 ==> is_ows(input@[i]),
        forall|i: int| r.1 <= i < input.len() ==> is_ows(input@[i]),
{
    let mut start: usize = 0;
    while start < input.len() && is_ows_exec(input[start])
        invariant
            start <= input.len(),
            forall|i: int| 0 <= i < start ==> is_ows(input@[i]),
        decreases input.len() - start,
    {
        start = start + 1;
    }
    let mut end: usize = input.len();
    while end > start && is_ows_exec(input[end - 1])
        invariant
            start <= end <= input.len(),
            forall|i: int| end <= i < input.len() ==> is_ows(input@[i]),
        decreases end - start,
    {
        end = end - 1;
    }
    (start, end)
}

fn copy_range(input: &[u8], start: usize, end: usize) -> (out: Vec<u8>)
    requires start <= end <= input.len(),
    ensures out@ == input@.subrange(start as int, end as int),
{
    let mut out: Vec<u8> = Vec::with_capacity(end - start);
    out.extend_from_slice(&input[start..end]);
    out
}

fn copy_slice(input: &[u8]) -> (out: Vec<u8>)
    ensures out@ == input@,
{
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    out.extend_from_slice(input);
    out
}

/// Copy a header value while trimming surrounding optional whitespace.
fn trim_ows_copy(input: &[u8]) -> (out: Vec<u8>)
    requires valid_header_value(input@),
    ensures
        valid_header_value(out@),
        trimmed_header_value(out@),
        out@.len() <= input@.len(),
{
    let (start, end) = trim_range(input);
    let out = copy_range(input, start, end);
    proof {
        assert forall|i: int| 0 <= i < out@.len() implies is_ows(out@[i])
            || (out@[i] >= 0x20 && out@[i] != 0x7f) by {
            assert(out@[i] == input@[start as int + i]);
        }
        if out@.len() > 0 {
            assert(start < end);
            assert(!is_ows(input@[start as int]));
            assert(out@[0] == input@[start as int]);
            assert(!is_ows(out@[0]));
            assert(!is_ows(input@[end as int - 1]));
            assert(out@[out@.len() - 1] == input@[end as int - 1]);
            assert(!is_ows(out@[out@.len() - 1]));
        }
        assert(trimmed_header_value(out@));
    }
    out
}

fn find_crlf(input: &[u8], start: usize) -> (out: Option<usize>)
    requires start <= input.len(),
    ensures
        match out {
            Some(i) => {
                &&& start <= i
                &&& i + 1 < input.len()
                &&& input@[i as int] == b'\r'
                &&& input@[i as int + 1] == b'\n'
            }
            None => true,
        },
{
    let mut i: usize = start;
    while i < input.len()
        invariant start <= i <= input.len(),
        decreases input.len() - i,
    {
        if input[i] == b'\r' && i < input.len() - 1 && input[i + 1] == b'\n' {
            assert(i + 1 < input.len());
            return Some(i);
        }
        i = i + 1;
    }
    None
}

fn bytes_eq(a: &[u8], b: &[u8]) -> (ok: bool)
    ensures ok == (a@ == b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> a@[j] == b@[j],
        decreases a.len() - i,
    {
        if a[i] != b[i] {
            return false;
        }
        i = i + 1;
    }
    assert(a@ =~= b@);
    true
}

/// P14-D: choose the unique policy-visible slot for a canonicalized HTTP/1
/// field name. The bridge uses this verified lookup to merge duplicate field
/// lines in arrival order before constructing `Request::headers`.
pub fn header_merge_index(
    headers: &[(Vec<u8>, Vec<u8>)],
    name: &[u8],
) -> (found: Option<usize>)
    ensures
        match found {
            Some(i) => {
                &&& i < headers@.len()
                &&& headers@[i as int].0@ == name@
                &&& forall|j: int| 0 <= j < i ==> headers@[j].0@ != name@
            }
            None => forall|j: int| 0 <= j < headers@.len() ==> headers@[j].0@ != name@,
        },
{
    let mut i: usize = 0;
    while i < headers.len()
        invariant
            i <= headers.len(),
            forall|j: int| 0 <= j < i ==> headers@[j].0@ != name@,
        decreases headers.len() - i,
    {
        if bytes_eq(&headers[i].0, name) {
            return Some(i);
        }
        i = i + 1;
    }
    None
}

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> (ok: bool)
    ensures ok == eq_ignore_ascii_case_spec(a@, b@),
{
    if a.len() != b.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < a.len()
        invariant
            i <= a.len(),
            a.len() == b.len(),
            forall|j: int| 0 <= j < i ==> lower_byte(a@[j]) == lower_byte(b@[j]),
        decreases a.len() - i,
    {
        if lower_byte_exec(a[i]) != lower_byte_exec(b[i]) {
            return false;
        }
        i = i + 1;
    }
    assert(eq_ignore_ascii_case_spec(a@, b@));
    true
}

fn lower_ascii(input: &[u8]) -> (out: Vec<u8>)
    requires all_tchars(input@),
    ensures
        out@.len() == input@.len(),
        all_tchars(out@),
        forall|i: int| 0 <= i < out@.len() ==> out@[i] == lower_byte(input@[i]),
{
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            out@.len() == i,
            all_tchars(out@),
            all_tchars(input@),
            forall|j: int| 0 <= j < i ==> out@[j] == lower_byte(input@[j]),
        decreases input.len() - i,
    {
        proof {
            assert(i < input.len());
            lemma_all_tchars_index(input@, i as int);
            lemma_lower_tchar(input@[i as int]);
        }
        let l = lower_byte_exec(input[i]);
        out.push(l);
        i = i + 1;
    }
    out
}

pub open spec fn parse_decimal_u64_from_spec(
    input: Seq<u8>,
    index: int,
    value: int,
) -> Option<int>
    recommends 0 <= index <= input.len(), 0 <= value <= u64::MAX,
    decreases input.len() - index,
{
    if index >= input.len() {
        Some(value)
    } else if input[index] < b'0' || input[index] > b'9' {
        None
    } else {
        let digit = (input[index] - b'0') as int;
        if value > (u64::MAX as int - digit) / 10 {
            None
        } else {
            parse_decimal_u64_from_spec(input, index + 1, value * 10 + digit)
        }
    }
}

pub open spec fn parse_decimal_u64_spec(input: Seq<u8>) -> Option<int> {
    if input.len() == 0 {
        None
    } else {
        parse_decimal_u64_from_spec(input, 0, 0)
    }
}

/// Decimal parser shared by HTTP framing and configuration payload sealing.
/// A successful result is non-empty, digit-only, and equals the mathematical
/// base-10 value of every input digit; overflow is rejected rather than
/// wrapped.
pub fn parse_decimal_u64(input: &[u8]) -> (out: Option<u64>)
    ensures
        match out {
            Some(value) => parse_decimal_u64_spec(input@) == Some(value as int),
            None => parse_decimal_u64_spec(input@).is_none(),
        },
        match out {
            Some(_) => input@.len() > 0
                && forall|i: int| 0 <= i < input@.len() ==> b'0' <= input@[i] && input@[i] <= b'9',
            None => true,
        },
{
    if input.len() == 0 {
        return None;
    }
    let mut v: u64 = 0;
    let mut i: usize = 0;
    while i < input.len()
        invariant
            i <= input.len(),
            input.len() > 0,
            v <= u64::MAX,
            parse_decimal_u64_from_spec(input@, i as int, v as int)
                == parse_decimal_u64_spec(input@),
            forall|j: int| 0 <= j < i ==> b'0' <= input@[j] && input@[j] <= b'9',
        decreases input.len() - i,
    {
        let b = input[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        let d = (b - b'0') as u64;
        if v > (u64::MAX - d) / 10 {
            return None;
        }
        assert(v <= (u64::MAX - d) / 10);
        assert(v * 10 <= u64::MAX - d);
        v = v * 10 + d;
        i = i + 1;
    }
    Some(v)
}

pub open spec fn no_byte_range(s: Seq<u8>, b: u8, lo: int, hi: int) -> bool {
    forall|i: int| lo <= i < hi ==> s[i] != b
}

proof fn lemma_no_byte_range_to_seq(s: Seq<u8>, b: u8, lo: int, hi: int)
    requires
        no_byte_range(s, b, lo, hi),
        0 <= lo <= hi <= s.len(),
    ensures no_byte(s.subrange(lo, hi), b),
{
    assert forall|i: int| 0 <= i < hi - lo implies s.subrange(lo, hi)[i] != b by {
        assert(s.subrange(lo, hi)[i] == s[lo + i]);
    }
}

proof fn lemma_split_root_ok()
    ensures split_target_ok(seq![b'/'], seq![b'/'], Seq::<u8>::empty()),
{
    assert(seq![b'/'].len() == 1);
    assert(!is_asterisk_path(seq![b'/']));
    assert(no_byte(seq![b'/'], b'?'));
    assert(no_byte(seq![b'/'], b'#'));
}

fn split_target(target: &[u8]) -> (res: Result<(Vec<u8>, Vec<u8>), HeadError>)
    requires valid_target(target@),
    ensures
        match res {
            Ok(pair) => split_target_ok(target@, pair.0@, pair.1@),
            Err(_) => true,
        },
{
    if target.len() == 1 && target[0] == b'*' {
        assert(target@ == seq![b'*']);
        assert(split_target_ok(target@, seq![b'*'], seq![]));
        return Ok((copy_slice(target), Vec::new()));
    }
    let mut start: usize = 0;
    if target.len() >= 7 && bytes_eq(&target[..7], b"http://") {
        start = 7;
    } else if target.len() >= 8 && bytes_eq(&target[..8], b"https://") {
        start = 8;
    }
    if start > 0 {
        let mut slash: usize = start;
        while slash < target.len() && target[slash] != b'/'
            invariant start <= slash <= target.len(),
            decreases target.len() - slash,
        {
            slash = slash + 1;
        }
        if slash == start {
            return Err(HeadError::InvalidAuthority);
        }
        let mut ai: usize = start;
        while ai < slash
            invariant start <= ai <= slash <= target.len(),
            decreases slash - ai,
        {
            if target[ai] == b'@' {
                return Err(HeadError::InvalidAuthority);
            }
            ai = ai + 1;
        }
        start = slash;
        if start == target.len() {
            let mut path: Vec<u8> = Vec::new();
            path.push(b'/');
            let query: Vec<u8> = Vec::new();
            proof {
                assert(path@ == seq![b'/']);
                assert(query@ == Seq::<u8>::empty());
                lemma_split_root_ok();
                assert(split_target_ok(target@, path@, query@));
            }
            return Ok((path, query));
        }
    }
    if target[start] != b'/' {
        return Err(HeadError::NotOriginForm);
    }
    let mut hash_i: usize = start;
    while hash_i < target.len()
        invariant
            start <= hash_i <= target.len(),
            no_byte_range(target@, b'#', start as int, hash_i as int),
        decreases target.len() - hash_i,
    {
        if target[hash_i] == b'#' {
            return Err(HeadError::FragmentInTarget);
        }
        hash_i = hash_i + 1;
    }
    assert(no_byte_range(target@, b'#', start as int, target.len() as int));

    let mut qpos: usize = start;
    while qpos < target.len() && target[qpos] != b'?'
        invariant
            start <= qpos <= target.len(),
            no_byte_range(target@, b'?', start as int, qpos as int),
        decreases target.len() - qpos,
    {
        qpos = qpos + 1;
    }
    assert(target@[start as int] == b'/');
    assert(qpos > start);
    let path = copy_range(target, start, qpos);
    let query = if qpos < target.len() {
        copy_range(target, qpos + 1, target.len())
    } else {
        Vec::new()
    };
    proof {
        assert(no_byte_range(target@, b'#', start as int, qpos as int));
        assert(no_byte_range(target@, b'?', start as int, qpos as int));
        lemma_no_byte_range_to_seq(target@, b'#', start as int, qpos as int);
        lemma_no_byte_range_to_seq(target@, b'?', start as int, qpos as int);
        assert(path@ == target@.subrange(start as int, qpos as int));
        assert(path@.len() > 0);
        assert(path@[0] == b'/');
        assert(no_byte(path@, b'?'));
        assert(no_byte(path@, b'#'));
        if qpos < target.len() {
            assert(no_byte_range(target@, b'#', (qpos + 1) as int, target.len() as int));
            lemma_no_byte_range_to_seq(target@, b'#', (qpos + 1) as int, target.len() as int);
            assert(query@ == target@.subrange((qpos + 1) as int, target.len() as int));
            assert(no_byte(query@, b'#'));
        } else {
            assert(query@.len() == 0);
        }
        assert(split_target_ok(target@, path@, query@));
    }
    Ok((path, query))
}

fn parse_connection_options(
    value: &[u8],
    keep_alive: bool,
) -> (out: Result<(bool, bool), HeadError>) {
    // Strictly validate the entire comma list. Silently ignoring an empty or
    // malformed member lets adjacent hops select different connection state.
    // The second result records whether the TE field was nominated for this
    // hop, as RFC 9110 requires.
    let mut saw_close = false;
    let mut saw_keep_alive = false;
    let mut saw_te = false;
    let mut saw_upgrade = false;
    let mut i: usize = 0;
    while i <= value.len()
        invariant i <= value.len(),
        decreases value.len() + 1 - i,
    {
        let mut e: usize = i;
        while e < value.len() && value[e] != b','
            invariant i <= e <= value.len(),
            decreases value.len() - e,
        {
            e = e + 1;
        }
        let sub = &value[i..e];
        let (ts, te) = trim_range(sub);
        let tok = &sub[ts..te];
        if te == ts || !valid_token(tok) {
            return Err(HeadError::InvalidConnection);
        }
        if eq_ignore_ascii_case(tok, b"close") {
            if saw_close {
                return Err(HeadError::InvalidConnection);
            }
            saw_close = true;
        } else if eq_ignore_ascii_case(tok, b"keep-alive") {
            if saw_keep_alive {
                return Err(HeadError::InvalidConnection);
            }
            saw_keep_alive = true;
        } else if eq_ignore_ascii_case(tok, b"te") {
            if saw_te {
                return Err(HeadError::InvalidConnection);
            }
            saw_te = true;
        } else if eq_ignore_ascii_case(tok, b"upgrade") {
            if saw_upgrade {
                return Err(HeadError::InvalidConnection);
            }
            saw_upgrade = true;
        } else {
            // httpd-rs implements only persistence, WebSocket Upgrade and TE.
            // Accepting an arbitrary field nomination would let an adjacent
            // intermediary erase a security field (Authorization,
            // X-Forwarded-*, etc.) that httpd-rs still interprets, or vice
            // versa. Unknown connection extensions therefore fail closed.
            return Err(HeadError::InvalidConnection);
        }
        if e == value.len() {
            break;
        }
        i = e + 1;
    }
    if saw_close && saw_keep_alive {
        return Err(HeadError::InvalidConnection);
    }
    let persistent = if saw_close {
        false
    } else if saw_keep_alive {
        true
    } else {
        keep_alive
    };
    Ok((persistent, saw_te))
}

/// Determine how a request body is framed, rejecting every ambiguous
/// `Transfer-Encoding`/`Content-Length` combination.  This is the kernel that
/// prevents HTTP request smuggling.  Header names must already be lowercase;
/// `parse_request_head` is the only caller and canonicalizes them first.
fn request_framing(
    version: HttpVersion,
    headers: &[(Vec<u8>, Vec<u8>)],
) -> (res: Result<BodyFraming, HeadError>)
    ensures
        match res {
            Ok(f) => {
                &&& !(has_header(headers@, name_transfer_encoding())
                    && has_header(headers@, name_content_length()))
                &&& (f == BodyFraming::Chunked ==> version == HttpVersion::Http11)
                &&& (has_header(headers@, name_transfer_encoding())
                    ==> f == BodyFraming::Chunked)
            }
            Err(_) => true,
        },
{
    let mut te_seen: bool = false;
    let mut i: usize = 0;
    while i < headers.len()
        invariant
            i <= headers.len(),
            te_seen == has_header_range(headers@, 0, i as int, name_transfer_encoding()),
        decreases headers.len() - i,
    {
        let te_here = bytes_eq(&headers[i].0, b"transfer-encoding");
        proof {
            lemma_has_header_range_snoc(headers@, 0, i as int, name_transfer_encoding());
        }
        if te_here {
            if te_seen {
                return Err(HeadError::DuplicateTransferEncoding);
            }
            assert(headers@[i as int].0@ == b"transfer-encoding"@);
            assert(headers@[i as int].0@ == name_transfer_encoding());
            te_seen = true;
        } else {
            assert(headers@[i as int].0@ != b"transfer-encoding"@);
            assert(headers@[i as int].0@ != name_transfer_encoding());
        }
        i = i + 1;
    }
    assert(has_header(headers@, name_transfer_encoding()) == te_seen);

    let mut cl_seen: bool = false;
    let mut j: usize = 0;
    while j < headers.len()
        invariant
            j <= headers.len(),
            cl_seen == has_header_range(headers@, 0, j as int, name_content_length()),
        decreases headers.len() - j,
    {
        let cl_here = bytes_eq(&headers[j].0, b"content-length");
        proof {
            lemma_has_header_range_snoc(headers@, 0, j as int, name_content_length());
        }
        if cl_here {
            if cl_seen {
                return Err(HeadError::DuplicateContentLength);
            }
            assert(headers@[j as int].0@ == b"content-length"@);
            assert(headers@[j as int].0@ == name_content_length());
            cl_seen = true;
        } else {
            assert(headers@[j as int].0@ != b"content-length"@);
            assert(headers@[j as int].0@ != name_content_length());
        }
        j = j + 1;
    }
    assert(has_header(headers@, name_content_length()) == cl_seen);

    if te_seen {
        if cl_seen {
            return Err(HeadError::BothTransferEncodingAndContentLength);
        }
        match version {
            HttpVersion::Http10 => return Err(HeadError::TransferEncodingInHttp10),
            HttpVersion::Http11 => {}
        }
        assert(version == HttpVersion::Http11);
        let mut coding_count: usize = 0;
        let mut only_chunked: bool = true;
        let mut valid_coding_list: bool = true;
        let mut hi: usize = 0;
        while hi < headers.len()
            invariant hi <= headers.len(),
            decreases headers.len() - hi,
        {
            if bytes_eq(&headers[hi].0, b"transfer-encoding") {
                let value = &headers[hi].1;
                let mut vi: usize = 0;
                while vi <= value.len()
                    invariant vi <= value.len(),
                    decreases value.len() + 1 - vi,
                {
                    let mut ve: usize = vi;
                    while ve < value.len() && value[ve] != b','
                        invariant vi <= ve <= value.len(),
                        decreases value.len() - ve,
                    {
                        ve = ve + 1;
                    }
                    let sub = &value[vi..ve];
                    let (ts, te) = trim_range(sub);
                    let tok = &sub[ts..te];
                    if te == ts {
                        // Empty list members (`chunked,`, `,chunked`, `,,`)
                        // are not transfer-codings. Accepting them creates a
                        // parser differential with stricter intermediaries.
                        valid_coding_list = false;
                    } else {
                        if coding_count == 0 {
                            coding_count = 1;
                        } else {
                            coding_count = 2;
                        }
                        if !eq_ignore_ascii_case(tok, b"chunked") {
                            only_chunked = false;
                        }
                    }
                    if ve == value.len() {
                        break;
                    }
                    vi = ve + 1;
                }
            }
            hi = hi + 1;
        }
        if coding_count != 1 || !only_chunked || !valid_coding_list {
            return Err(HeadError::UnsupportedTransferCoding);
        }
        assert(te_seen);
        assert(has_header(headers@, name_transfer_encoding()));
        assert(!cl_seen);
        assert(!has_header(headers@, name_content_length()));
        return Ok(BodyFraming::Chunked);
    }
    if !cl_seen {
        assert(!has_header(headers@, name_transfer_encoding()));
        return Ok(BodyFraming::None);
    }
    let mut value: Option<u64> = None;
    let mut ci: usize = 0;
    while ci < headers.len()
        invariant ci <= headers.len(),
        decreases headers.len() - ci,
    {
        if bytes_eq(&headers[ci].0, b"content-length") {
            let (ts, te) = trim_range(&headers[ci].1);
            let n = match parse_decimal_u64(&headers[ci].1[ts..te]) {
                Some(n) => n,
                None => return Err(HeadError::InvalidContentLength),
            };
            match value {
                None => value = Some(n),
                Some(prev) => {
                    if prev != n {
                        return Err(HeadError::ConflictingContentLength);
                    }
                }
            }
        }
        ci = ci + 1;
    }
    assert(!has_header(headers@, name_transfer_encoding()));
    match value {
        Some(n) => {
            if n == 0 {
                Ok(BodyFraming::None)
            } else {
                Ok(BodyFraming::Length(n))
            }
        }
        None => Err(HeadError::InvalidContentLength),
    }
}

/// Parse and validate a complete HTTP/1.x request head (request line plus
/// header fields, including the terminating empty line).
///
/// The postcondition is the security contract: the method is a bounded token,
/// every header name is a token, every header value is free of CTLs/CR/LF/NUL
/// and surrounding OWS, the request target and split path are well formed, and
/// a `Transfer-Encoding` header can never coexist with `Content-Length`.
pub fn parse_request_head(
    head: &[u8],
    max_request_line: usize,
    max_fields: usize,
    max_field_size: usize,
) -> (res: Result<ParsedHead, HeadError>)
    ensures
        match res {
            Ok(h) => {
                &&& parsed_head_ok(h)
                &&& h.target@.len() <= max_request_line as int
                &&& h.headers@.len() <= max_fields as int
            }
            Err(_) => true,
        },
{
    let mut z: usize = 0;
    while z < head.len()
        invariant z <= head.len(),
        decreases head.len() - z,
    {
        if head[z] == 0 {
            return Err(HeadError::NulByte);
        }
        z = z + 1;
    }

    // RFC 9112 permits recipients to ignore one leading empty line, but that
    // tolerance is not safe at a proxy boundary: many adjacent parsers reject
    // it or assign it to the preceding message. httpd-rs accepts only the
    // canonical request-line-at-byte-zero representation.
    if head.len() >= 2 && head[0] == b'\r' && head[1] == b'\n' {
        return Err(HeadError::TooManyEmptyLines);
    }
    let pos: usize = 0;

    let line_end = match find_crlf(head, pos) {
        Some(i) => i,
        None => return Err(HeadError::UnterminatedRequestLine),
    };
    if line_end - pos > max_request_line {
        return Err(HeadError::RequestLineTooLong);
    }
    let line = &head[pos..line_end];

    let mut sp1: Option<usize> = None;
    let mut sp2: Option<usize> = None;
    let mut extra_space: bool = false;
    let mut si: usize = 0;
    while si < line.len()
        invariant
            si <= line.len(),
            sp1.is_none() ==> sp2.is_none(),
            match sp1 {
                Some(a) => a < si,
                None => true,
            },
            match sp2 {
                Some(b) => b < si,
                None => true,
            },
            match sp1 {
                Some(a) => a < line.len(),
                None => true,
            },
            match sp2 {
                Some(b) => b < line.len(),
                None => true,
            },
            match (sp1, sp2) {
                (Some(a), Some(b)) => a < b,
                _ => true,
            },
        decreases line.len() - si,
    {
        if line[si] == b' ' {
            if sp1.is_none() {
                sp1 = Some(si);
            } else if sp2.is_none() {
                sp2 = Some(si);
                match sp1 {
                    Some(_a) => assert(_a < si),
                    None => {}
                }
            } else {
                extra_space = true;
            }
        }
        si = si + 1;
    }

    let method_start: usize = 0;
    let method_end: usize;
    let target_start: usize;
    let target_end: usize;
    let version_start: usize;
    match sp1 {
        None => {
            if line.len() == 0 {
                return Err(HeadError::MissingMethod);
            }
            return Err(HeadError::MissingTarget);
        }
        Some(a) => {
            if a == 0 {
                return Err(HeadError::MissingMethod);
            }
            assert(a < line.len());
            method_end = a;
            target_start = a + 1;
            match sp2 {
                None => {
                    if target_start >= line.len() {
                        return Err(HeadError::MissingTarget);
                    }
                    return Err(HeadError::MissingVersion);
                }
                Some(b) => {
                    assert(b < line.len());
                    assert(a < b);
                    if b == target_start {
                        return Err(HeadError::MissingTarget);
                    }
                    target_end = b;
                    version_start = b + 1;
                }
            }
        }
    }
    if extra_space {
        return Err(HeadError::WhitespaceInRequestLine);
    }

    let method = &line[method_start..method_end];
    let target = &line[target_start..target_end];
    let version_b = &line[version_start..];
    if !valid_token(method) || method.len() > 64 {
        return Err(HeadError::InvalidMethod);
    }
    if target.len() > max_request_line {
        return Err(HeadError::RequestLineTooLong);
    }
    let mut ti: usize = 0;
    while ti < target.len()
        invariant
            ti <= target.len(),
            forall|j: int| 0 <= j < ti ==> target@[j] >= 0x21 && target@[j] != 0x7f,
        decreases target.len() - ti,
    {
        let b = target[ti];
        if b < 0x21 || b == 0x7f {
            return Err(HeadError::InvalidTargetByte);
        }
        ti = ti + 1;
    }
    assert(valid_target(target@));
    let version = if bytes_eq(version_b, b"HTTP/1.1") {
        HttpVersion::Http11
    } else if bytes_eq(version_b, b"HTTP/1.0") {
        HttpVersion::Http10
    } else if version_b.len() >= 5 && bytes_eq(&version_b[..5], b"HTTP/") {
        return Err(HeadError::VersionNotSupported);
    } else {
        return Err(HeadError::InvalidVersion);
    };
    let method_v = copy_range(line, method_start, method_end);
    let target_v = copy_range(line, target_start, target_end);

    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut count: usize = 0;
    let mut cur: usize = line_end + 2;
    loop
        invariant
            cur <= head.len(),
            count as int == headers@.len(),
            headers_ok(headers@),
            count <= max_fields,
        decreases head.len() - cur,
    {
        if cur >= head.len() {
            return Err(HeadError::UnterminatedHeaders);
        }
        if cur < head.len() - 1 && head[cur] == b'\r' && head[cur + 1] == b'\n' {
            break;
        }
        let end = match find_crlf(head, cur) {
            Some(i) => i,
            None => return Err(HeadError::UnterminatedHeader),
        };
        assert(end < head.len());
        if end - cur > max_field_size {
            return Err(HeadError::HeaderLineTooLong);
        }
        if head[cur] == b' ' || head[cur] == b'\t' {
            return Err(HeadError::ObsoleteFolding);
        }
        assert(end < head.len());
        let mut colon: usize = cur;
        while colon < end && head[colon] != b':'
            invariant
                cur <= colon <= end,
                end < head.len(),
            decreases end - colon,
        {
            colon = colon + 1;
        }
        if colon == end {
            return Err(HeadError::MissingColon);
        }
        let name = &head[cur..colon];
        if !valid_token(name) {
            return Err(HeadError::InvalidHeaderName);
        }
        assert(all_tchars(name@));
        assert(name.len() > 0);
        let mut vi: usize = colon + 1;
        assert(vi <= end);
        while vi < end
            invariant
                colon < vi <= end,
                end < head.len(),
                forall|j: int| colon + 1 <= j < vi ==> is_ows(head@[j])
                    || (head@[j] >= 0x20 && head@[j] != 0x7f),
            decreases end - vi,
        {
            let b = head[vi];
            if (b < 0x20 && b != b'\t') || b == 0x7f {
                return Err(HeadError::InvalidHeaderValue);
            }
            vi = vi + 1;
        }
        assert(valid_header_value(head@.subrange((colon + 1) as int, end as int)));
        let value = trim_ows_copy(&head[colon + 1..end]);
        let lname = lower_ascii(name);
        assert(valid_header_name(lname@));
        assert(header_ok((lname, value)));
        if count >= max_fields {
            return Err(HeadError::TooManyHeaders);
        }
        headers.push((lname, value));
        count = count + 1;
        assert(headers_ok(headers@));
        cur = end + 2;
    }
    assert(headers_ok(headers@));

    let mut host_idx: Option<usize> = None;
    let mut hi: usize = 0;
    while hi < headers.len()
        invariant
            hi <= headers.len(),
            match host_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
        decreases headers.len() - hi,
    {
        if bytes_eq(&headers[hi].0, b"host") {
            if host_idx.is_some() {
                return Err(HeadError::DuplicateHost);
            }
            host_idx = Some(hi);
        }
        hi = hi + 1;
    }
    match host_idx {
        None => {
            if version == HttpVersion::Http11 {
                return Err(HeadError::MissingHost);
            }
        }
        Some(idx) => {
            let h = &headers[idx].1;
            if h.len() == 0 {
                return Err(HeadError::InvalidHost);
            }
            let mut hj: usize = 0;
            while hj < h.len()
                invariant hj <= h.len(),
                decreases h.len() - hj,
            {
                let b = h[hj];
                if b < 0x21 || b == 0x7f || b == b'/' || b == b'\\' || b == b'@' {
                    return Err(HeadError::InvalidHost);
                }
                hj = hj + 1;
            }
        }
    }

    let (raw_path, query) = match split_target(target) {
        Ok(pair) => pair,
        Err(e) => return Err(e),
    };

    let mut conn_idx: Option<usize> = None;
    let mut expect_idx: Option<usize> = None;
    let mut te_idx: Option<usize> = None;
    let mut fi: usize = 0;
    while fi < headers.len()
        invariant
            fi <= headers.len(),
            match conn_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
            match expect_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
            match te_idx {
                Some(i) => i < headers.len(),
                None => true,
            },
        decreases headers.len() - fi,
    {
        if bytes_eq(&headers[fi].0, b"connection") {
            if conn_idx.is_some() {
                return Err(HeadError::DuplicateConnection);
            }
            conn_idx = Some(fi);
        }
        if bytes_eq(&headers[fi].0, b"proxy-connection") {
            return Err(HeadError::ForbiddenProxyConnection);
        }
        if bytes_eq(&headers[fi].0, b"expect") {
            if expect_idx.is_some() {
                return Err(HeadError::DuplicateExpect);
            }
            expect_idx = Some(fi);
        }
        if bytes_eq(&headers[fi].0, b"te") {
            if te_idx.is_some() {
                return Err(HeadError::InvalidTe);
            }
            te_idx = Some(fi);
        }
        fi = fi + 1;
    }
    let mut keep_alive = version == HttpVersion::Http11;
    let mut connection_has_te = false;
    match conn_idx {
        Some(idx) => {
            match parse_connection_options(&headers[idx].1, keep_alive) {
                Ok((persistent, has_te)) => {
                    keep_alive = persistent;
                    connection_has_te = has_te;
                }
                Err(e) => return Err(e),
            }
        }
        None => {}
    }
    match te_idx {
        Some(idx) => {
            let (ts, te) = trim_range(&headers[idx].1);
            if !connection_has_te
                || !eq_ignore_ascii_case(&headers[idx].1[ts..te], b"trailers")
            {
                return Err(HeadError::InvalidTe);
            }
        }
        None => {}
    }

    let framing = match request_framing(version, &headers) {
        Ok(f) => f,
        Err(e) => return Err(e),
    };

    let expect_continue = match expect_idx {
        Some(idx) => {
            let (es, ee) = trim_range(&headers[idx].1);
            if version != HttpVersion::Http11
                || framing == BodyFraming::None
                || !eq_ignore_ascii_case(&headers[idx].1[es..ee], b"100-continue")
            {
                return Err(HeadError::UnsupportedExpectation);
            }
            true
        }
        None => false,
    };

    Ok(ParsedHead {
        method: method_v,
        target: target_v,
        raw_path,
        query,
        version,
        headers,
        framing,
        keep_alive,
        expect_continue,
    })
}

} // verus!

