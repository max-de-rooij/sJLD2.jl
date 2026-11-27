# Binary formats (all integers little-endian). See DESIGN.md §4.

const DATA_MAGIC    = UInt8['s', 'J', 'L', 'D', '2', 0x00, 'D', 0x00]
const KEYFILE_MAGIC = UInt8['s', 'J', 'L', 'D', '2', 0x00, 'K', 0x00]
const FORMAT_VERSION = UInt16(1)

# data algorithms
const ALG_XCHACHA20POLY1305 = 0x01   # libsodium secretstream
const ALG_AES256GCM         = 0x02   # libsodium AES-256-GCM, STREAM construction
const ALG_AES256GCM_FIPS    = 0x03   # OpenSSL (FIPS provider) AES-256-GCM, module-generated IVs
const ALG_IDS   = Dict(:xchacha20poly1305 => ALG_XCHACHA20POLY1305, :aes256gcm => ALG_AES256GCM,
                       :aes256gcm_fips => ALG_AES256GCM_FIPS)
const ALG_NAMES = Dict(v => k for (k, v) in ALG_IDS)
const AES_NONCE_PREFIX_BYTES = 7
stream_header_bytes(alg::UInt8) =
    alg == ALG_XCHACHA20POLY1305 ? Sodium.SS_HEADERBYTES :
    alg == ALG_AES256GCM         ? AES_NONCE_PREFIX_BYTES :
    alg == ALG_AES256GCM_FIPS    ? 0 : throw(FormatError("unknown algorithm id $alg"))
# per-chunk overhead: alg 3 stores the 12-byte module-generated IV before each chunk
chunk_abytes(alg::UInt8) =
    alg == ALG_XCHACHA20POLY1305 ? Sodium.SS_ABYTES :
    alg == ALG_AES256GCM         ? Sodium.AES_ABYTES :
    alg == ALG_AES256GCM_FIPS    ? OSSL.GCM_IVBYTES + OSSL.GCM_TAGBYTES : throw(FormatError("unknown algorithm id $alg"))

# key-file suites: passphrase KDF + key-wrapping AEAD + permitted data algorithms
const SUITE_SODIUM = 0x01   # Argon2id + XChaCha20-Poly1305 (libsodium); data alg 1 or 2
const SUITE_FIPS   = 0x02   # PBKDF2-HMAC-SHA-256 + AES-256-GCM (OpenSSL FIPS); data alg 3
const SUITE_IDS   = Dict(:sodium => SUITE_SODIUM, :fips => SUITE_FIPS)
const SUITE_NAMES = Dict(v => k for (k, v) in SUITE_IDS)
const SUITE_ALGS  = Dict(SUITE_SODIUM => (ALG_XCHACHA20POLY1305, ALG_AES256GCM),
                         SUITE_FIPS   => (ALG_AES256GCM_FIPS,))
const SUITE_DEFAULT_ALG = Dict(SUITE_SODIUM => ALG_XCHACHA20POLY1305, SUITE_FIPS => ALG_AES256GCM_FIPS)
kdf_salt_bytes(suite::UInt8) = suite == SUITE_SODIUM ? Sodium.PWHASH_SALTBYTES : 32
wrap_nonce_bytes(suite::UInt8) = suite == SUITE_SODIUM ? Sodium.XAEAD_NPUBBYTES : OSSL.GCM_IVBYTES

# sanity limits (reject implausible headers before allocating or running a KDF)
const MAX_HEADER_LEN   = 1024
const MIN_CHUNK_SIZE   = 4096
const MAX_CHUNK_SIZE   = 64 * 1024 * 1024
const DEFAULT_CHUNK_SIZE = 1024 * 1024
const MAX_KDF_OPSLIMIT = 64
const MAX_KDF_MEMLIMIT = 4 * 1024^3
const MIN_PBKDF2_ITER  = 1_000          # SP 800-132 floor (OpenSSL enforces it too)
const MAX_PBKDF2_ITER  = 50_000_000
const SALT_BYTES = 32

# ---- key identifier ------------------------------------------------------------------------

"""
    KeyID

16-byte random identifier of a master key. Not secret; stored in data and key files.
"""
struct KeyID
    bytes::NTuple{16,UInt8}
end
KeyID(v::AbstractVector{UInt8}) =
    length(v) == 16 ? KeyID(NTuple{16,UInt8}(v)) : throw(ArgumentError("KeyID needs 16 bytes"))
KeyID(s::AbstractString) = KeyID(hex2bytes(s))
Base.string(k::KeyID) = bytes2hex(collect(k.bytes))
Base.show(io::IO, k::KeyID) = print(io, "KeyID(\"", string(k), "\")")
Base.collect(k::KeyID) = collect(k.bytes)
new_key_id() = KeyID(Sodium.randombytes(16))

# ---- byte reader with bounds checks --------------------------------------------------------

mutable struct Reader
    data::Vector{UInt8}
    pos::Int          # next byte (1-based)
    limit::Int        # last readable byte
end
Reader(data::Vector{UInt8}) = Reader(data, 1, length(data))

function next_bytes!(r::Reader, n::Integer, what)
    r.pos + n - 1 <= r.limit || throw(FormatError("truncated while reading $what"))
    v = r.data[r.pos:r.pos+n-1]
    r.pos += n
    return v
end
read_le(r::Reader, ::Type{T}, what) where {T<:Union{UInt8,UInt16,UInt32,UInt64,Int64}} =
    ltoh(reinterpret(T, next_bytes!(r, sizeof(T), what))[1])

function read_label(r::Reader)
    n = read_le(r, UInt8, "label length")
    s = String(next_bytes!(r, n, "label"))
    isvalid(s) || throw(FormatError("key label is not valid UTF-8"))
    return s
end

put_le!(io::IO, x::Union{UInt8,UInt16,UInt32,UInt64,Int64}) = write(io, htol(x))
function put_label!(io::IO, label::AbstractString)
    b = codeunits(label)
    length(b) <= 255 || throw(ArgumentError("key label longer than 255 bytes"))
    write(io, UInt8(length(b)))
    write(io, b)
end

function validate_label(label::AbstractString)
    isvalid(label) || throw(ArgumentError("label must be valid UTF-8"))
    1 <= ncodeunits(label) <= 255 || throw(ArgumentError("label must be 1–255 bytes"))
    any(iscntrl, label) && throw(ArgumentError("label must not contain control characters"))
    return String(label)
end

function check_magic_version(r::Reader, magic, kind)
    next_bytes!(r, length(magic), "magic") == magic ||
        throw(FormatError("not an sJLD2 $kind (bad magic bytes)"))
    v = read_le(r, UInt16, "format version")
    v == FORMAT_VERSION ||
        throw(FormatError("unsupported $kind format version $v (this sJLD2 supports $FORMAT_VERSION)"))
    return v
end

# ---- data file header ----------------------------------------------------------------------

"""
    DataHeader

Parsed, authenticated-on-decryption header of a `.sjld2` file. Inspecting it does not
require a key; its integrity is only guaranteed once the file has been decrypted.
"""
struct DataHeader
    alg::UInt8
    key_id::KeyID
    key_label::String
    file_salt::Vector{UInt8}
    stream_header::Vector{UInt8}
    chunk_size::UInt32
    created::Int64
end

algorithm(h::DataHeader) = ALG_NAMES[h.alg]

function Base.show(io::IO, h::DataHeader)
    print(io, "DataHeader(", algorithm(h), ", key \"", h.key_label, "\" ", string(h.key_id),
          ", chunk ", h.chunk_size, " B, created ", h.created, ")")
end

"""
    encode_header(h::DataHeader) -> Vector{UInt8}

Bytes from the magic up to the end of the header block. These bytes are the associated
data of every encrypted chunk.
"""
function encode_header(h::DataHeader)
    blk = IOBuffer()
    put_le!(blk, h.alg)
    write(blk, collect(h.key_id))
    put_label!(blk, h.key_label)
    length(h.file_salt) == SALT_BYTES || throw(ArgumentError("file salt must be $SALT_BYTES bytes"))
    write(blk, h.file_salt)
    length(h.stream_header) == stream_header_bytes(h.alg) || throw(ArgumentError("bad stream header length"))
    put_le!(blk, UInt8(length(h.stream_header)))
    write(blk, h.stream_header)
    put_le!(blk, h.chunk_size)
    put_le!(blk, h.created)
    block = Base.take!(blk)
    io = IOBuffer()
    write(io, DATA_MAGIC)
    put_le!(io, FORMAT_VERSION)
    put_le!(io, UInt32(length(block)))
    write(io, block)
    return Base.take!(io)
end

"""
    decode_header(bytes) -> (DataHeader, prefix_len)

Parse and validate a data-file header. `prefix_len` is the number of bytes covered by
the header (and used as associated data).
"""
function decode_header(bytes::Vector{UInt8})
    r = Reader(bytes)
    check_magic_version(r, DATA_MAGIC, "data file")
    hlen = read_le(r, UInt32, "header length")
    hlen <= MAX_HEADER_LEN || throw(FormatError("header length $hlen exceeds limit"))
    start = r.pos
    r.limit = min(length(bytes), start + Int(hlen) - 1)
    start + Int(hlen) - 1 <= length(bytes) || throw(FormatError("truncated header"))
    alg = read_le(r, UInt8, "algorithm id")
    haskey(ALG_NAMES, alg) || throw(FormatError("unknown algorithm id $alg"))
    kid = KeyID(next_bytes!(r, 16, "key id"))
    label = read_label(r)
    salt = next_bytes!(r, SALT_BYTES, "file salt")
    shlen = read_le(r, UInt8, "stream header length")
    shlen == stream_header_bytes(alg) || throw(FormatError("stream header length $shlen invalid for algorithm"))
    sh = next_bytes!(r, shlen, "stream header")
    cs = read_le(r, UInt32, "chunk size")
    MIN_CHUNK_SIZE <= cs <= MAX_CHUNK_SIZE || throw(FormatError("implausible chunk size $cs"))
    created = read_le(r, Int64, "creation time")
    r.pos == start + Int(hlen) || throw(FormatError("unexpected bytes at end of header"))
    return DataHeader(alg, kid, label, salt, sh, cs, created), r.pos - 1
end

# ---- key file ------------------------------------------------------------------------------

"""
    KeyFile

Parsed contents of a `.sjld2key` file. Holds only the *wrapped* master key; use
[`unlock_keyfile`](@ref) with the passphrase to obtain a [`MasterKey`](@ref).

Suite-dependent fields:

| field      | suite 1 (`:sodium`)               | suite 2 (`:fips`)                          |
|:-----------|:----------------------------------|:-------------------------------------------|
| `kdf_cost` | Argon2id opslimit                 | PBKDF2-HMAC-SHA-256 iterations             |
| `kdf_mem`  | Argon2id memlimit (bytes)         | 0 (not stored)                             |
| `kdf_salt` | 16 bytes                          | 32 bytes                                   |
| `nonce`    | 24-byte XChaCha20 nonce (in AD)   | 12-byte module-generated GCM IV (not in AD)|
| `wrapped`  | 32 B key + 16 B Poly1305 tag      | 32 B key + 16 B GCM tag                    |
"""
struct KeyFile
    key_id::KeyID
    label::String
    created::Int64
    suite::UInt8
    kdf_cost::UInt64
    kdf_mem::UInt64
    kdf_salt::Vector{UInt8}
    nonce::Vector{UInt8}
    wrapped::Vector{UInt8}
end

suite(k::KeyFile) = SUITE_NAMES[k.suite]

Base.show(io::IO, k::KeyFile) = k.suite == SUITE_SODIUM ?
    print(io, "KeyFile(\"", k.label, "\" ", string(k.key_id), ", sodium: Argon2id ops=", k.kdf_cost,
          " mem=", k.kdf_mem ÷ 1024, " KiB)") :
    print(io, "KeyFile(\"", k.label, "\" ", string(k.key_id), ", fips: PBKDF2-HMAC-SHA-256 iter=", k.kdf_cost, ")")

const WRAPPED_BYTES = Sodium.KEYBYTES + 16     # both suites: 32-byte key + 16-byte tag

# Associated data. Suite 1: every field before `wrapped` (the nonce is chosen before
# encryption). Suite 2: every field before the IV, because the FIPS module generates the IV
# during encryption; GCM authenticates the IV implicitly.
function keyfile_ad(k::KeyFile)
    io = IOBuffer()
    write(io, KEYFILE_MAGIC)
    put_le!(io, FORMAT_VERSION)
    write(io, collect(k.key_id))
    put_label!(io, k.label)
    put_le!(io, k.created)
    put_le!(io, k.suite)
    put_le!(io, k.kdf_cost)
    k.suite == SUITE_SODIUM && put_le!(io, k.kdf_mem)
    write(io, k.kdf_salt)
    k.suite == SUITE_SODIUM && write(io, k.nonce)
    return Base.take!(io)
end

encode_keyfile(k::KeyFile) =
    k.suite == SUITE_SODIUM ? vcat(keyfile_ad(k), k.wrapped) : vcat(keyfile_ad(k), k.nonce, k.wrapped)

function validate_kdf_params(suite::UInt8, cost, mem)
    if suite == SUITE_SODIUM
        Sodium.OPSLIMIT_MIN <= cost <= MAX_KDF_OPSLIMIT ||
            throw(FormatError("implausible Argon2id opslimit $cost"))
        Sodium.MEMLIMIT_MIN <= mem <= MAX_KDF_MEMLIMIT ||
            throw(FormatError("implausible Argon2id memlimit $mem"))
    elseif suite == SUITE_FIPS
        MIN_PBKDF2_ITER <= cost <= MAX_PBKDF2_ITER ||
            throw(FormatError("implausible PBKDF2 iteration count $cost"))
        mem == 0 || throw(FormatError("unexpected memory parameter for PBKDF2"))
    else
        throw(FormatError("unknown key-file suite $suite"))
    end
end

function decode_keyfile(bytes::Vector{UInt8})
    r = Reader(bytes)
    check_magic_version(r, KEYFILE_MAGIC, "key file")
    kid = KeyID(next_bytes!(r, 16, "key id"))
    label = read_label(r)
    created = read_le(r, Int64, "creation time")
    st = read_le(r, UInt8, "suite id")
    haskey(SUITE_NAMES, st) || throw(FormatError("unknown key-file suite $st"))
    cost = read_le(r, UInt64, "KDF cost")
    mem = st == SUITE_SODIUM ? read_le(r, UInt64, "KDF memory") : UInt64(0)
    validate_kdf_params(st, cost, mem)
    salt = next_bytes!(r, kdf_salt_bytes(st), "KDF salt")
    nonce = next_bytes!(r, wrap_nonce_bytes(st), "nonce")
    wrapped = next_bytes!(r, WRAPPED_BYTES, "wrapped key")
    r.pos == length(bytes) + 1 || throw(FormatError("unexpected trailing bytes in key file"))
    return KeyFile(kid, label, created, st, cost, mem, salt, nonce, wrapped)
end
