# Test vectors

Plain text, one case per block. Every language implementation of silkroad-net reads these files and
must pass every case. No JSON or other parser is needed.

## Files

| File            | Content                                                                    |
|-----------------|----------------------------------------------------------------------------|
| `blowfish.txt`  | Published Blowfish known answers, plus the Silkroad buffer byte order       |
| `md5.txt`       | The RFC 1321 test suite and padding edge cases                              |
| `handshake.txt` | Handshake setup bodies, full server and client transcripts, refusals        |
| `framing.txt`   | Count and crc bytes, plain, stamped, encrypted, relayed and massive frames  |

## Format

- UTF-8 text with LF line endings.
- Blank lines and lines that start with `#` are ignored.
- A case starts with `case <name>` and ends with `end`. Names are unique inside a file.
- Between them are `key = value` lines. The first `=` splits the line. Spaces around it are ignored.
- Every case has a `kind` field. The comment block at the top of each file says which fields a kind has.

Field values:

- Bytes are lower case hex digits without spaces, in wire order. `-` is an empty byte string.
- A field whose name ends in `_u8`, `_u16` or `_u32` is a number. It is written as hex digits, most
  significant digit first, with 2, 4 or 8 digits. Example: `opcode_u16 = 2001` is the number 0x2001
  and travels on the wire as the bytes `01 20`.
- A field whose name ends in `_ok`, or the field `complete`, is `1` or `0`.
- Other fields are plain words (`kind`, `mode`, `result`, `note`) or decimal counts (`frames`).

## Writing a test runner

1. Read the file, build a list of cases, each a map from field name to value.
2. For each case, switch on `kind` and run the check named in the file header.
3. Fail on an unknown `kind`, a missing field, or a file that holds no cases.

Do not skip a case because it looks odd. The refusal cases are part of the contract: an
implementation that is more lenient or stricter than the vectors is not compatible.

## Where the values come from

- `blowfish.txt` and `md5.txt` come from published test tables and independent implementations.
- Rows in `handshake.txt` and `framing.txt` that mention a known value were checked against the
  original unit tests of the C++ code. The rest were produced with fixed inputs by the C++ library
  and then read back by its tests. None of it comes from a real connection or a real account.
