# Whole-buffer authenticated encryption in fixed-size chunks. See DESIGN.md §3–§4.1.
#
# File key (32 bytes), derived from the master key with a domain-separated KDF:
#   alg 1, 2 (suite :sodium): BLAKE2b-256(key = master, msg = "sJLD2 file key v1" ‖ alg ‖ salt)
#   alg 3    (suite :fips)  : KBKDF-HMAC-SHA-256 counter mode (SP 800-108),
#                             label = "sJLD2 file key v1", context = alg ‖ salt
#
# Chunks (every chunk's AD starts with the full header prefix: magic … end of header block):
#   alg 1 :xchacha20poly1305 — libsodium secretstream; TAG_MESSAGE …, last chunk TAG_FINAL.
#   alg 2 :aes256gcm         — libsodium AES-256-GCM, STREAM nonces
#                              prefix(7) ‖ uint32_be(i) ‖ last-flag; AD = header.
#   alg 3 :aes256gcm_fips    — OpenSSL (FIPS provider) AES-256-GCM. The provider generates a
#                              random 96-bit IV per chunk; stored as iv(12) ‖ ct ‖ tag(16).
#                              AD = header ‖ uint64_be(i) ‖ last-flag (position bound via AD).
#
# All three reject reordering, dropping, truncation (at or between chunk boundaries) and
# appended data.

const KDF_CONTEXT = Vector{UInt8}("sJLD2 file key v1")

function derive_file_key(master::MasterKey, alg::UInt8, salt::Vector{UInt8})
    fk = SecureBytes(Sodium.KEYBYTES)
    try
        with_access(master.secret) do mp
            with_access(fk; write = true) do fp
                if alg == ALG_AES256GCM_FIPS
                    OSSL.kbkdf!(fp, Sodium.KEYBYTES, mp, Sodium.KEYBYTES, KDF_CONTEXT, vcat(alg, salt))
                else
                    input = vcat(KDF_CONTEXT, alg, salt)
                    Sodium.generichash!(fp, Sodium.KEYBYTES, input, mp, Sodium.KEYBYTES) == 0 ||
                        error("file key derivation failed")
                end
            end
        end
    catch
        wipe!(fk)
        rethrow()
    end
    return fk
end

alg_id(alg::Symbol) = get(ALG_IDS, alg) do
    throw(ArgumentError("unknown algorithm :$alg (use :xchacha20poly1305, :aes256gcm or :aes256gcm_fips)"))
end

function check_alg_available(alg::UInt8)
    alg == ALG_AES256GCM && !Sodium.aes256gcm_is_available() &&
        throw(AlgorithmUnavailableError(:aes256gcm))
    alg == ALG_AES256GCM_FIPS && OSSL.state()      # throws FIPSUnavailableError
    return nothing
end

function check_alg_for_key(alg::UInt8, key::MasterKey)
    alg in SUITE_ALGS[key.suite] && return nothing
    allowed = join((ALG_NAMES[a] for a in SUITE_ALGS[key.suite]), ", ")
    throw(ArgumentError("algorithm :$(ALG_NAMES[alg]) cannot be used with a :$(SUITE_NAMES[key.suite]) key " *
                        "(allowed: $allowed)"))
end

function aes_nonce(prefix::Vector{UInt8}, i::Integer, last::Bool)
    i < 2^32 || throw(ArgumentError("too many chunks"))
    n = Vector{UInt8}(undef, Sodium.AES_NPUBBYTES)
    n[1:7] .= prefix
    n[8:11] .= reinterpret(UInt8, [hton(UInt32(i))])
    n[12] = last ? 0x01 : 0x00
    return n
end

fips_chunk_ad(prefix::Vector{UInt8}, i::Integer, last::Bool) =
    vcat(prefix, reinterpret(UInt8, [hton(UInt64(i))]), last ? 0x01 : 0x00)

"""
    algorithms() -> Vector{Symbol}

Data-encryption algorithms usable on this machine. `:aes256gcm_fips` is listed only when
the OpenSSL FIPS backend initialises (see [`fips_status`](@ref)).
"""
function algorithms()
    a = [:xchacha20poly1305]
    Sodium.aes256gcm_is_available() && push!(a, :aes256gcm)
    OSSL.available() && push!(a, :aes256gcm_fips)
    return a
end

"""
    seal(plain::Vector{UInt8}, key::MasterKey; alg=<suite default>, chunk_size=1 MiB) -> Vector{UInt8}

Encrypt `plain` into a complete `.sjld2` file image. The default algorithm follows the key's
suite: `:xchacha20poly1305` for `:sodium` keys, `:aes256gcm_fips` for `:fips` keys. The
output buffer is allocated once at its final size. `plain` is not modified or wiped.
"""
function seal(plain::Vector{UInt8}, key::MasterKey;
              alg::Union{Symbol,Nothing} = nothing, chunk_size::Integer = DEFAULT_CHUNK_SIZE,
              created::Int64 = round(Int64, time()))
    iswiped(key) && throw(KeyLockedError())
    a = alg === nothing ? SUITE_DEFAULT_ALG[key.suite] : alg_id(alg)
    check_alg_for_key(a, key)
    check_alg_available(a)
    MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE ||
        throw(ArgumentError("chunk_size must be between $MIN_CHUNK_SIZE and $MAX_CHUNK_SIZE"))
    cs = Int(chunk_size)
    salt = a == ALG_AES256GCM_FIPS ? OSSL.rand(SALT_BYTES) : Sodium.randombytes(SALT_BYTES)
    fk = derive_file_key(key, a, salt)
    state = a == ALG_XCHACHA20POLY1305 ? SecureBytes(Sodium.SS_STATEBYTES) : nothing
    try
        sh = Vector{UInt8}(undef, stream_header_bytes(a))
        if a == ALG_XCHACHA20POLY1305
            with_access(fk) do kp
                with_access(state; write = true) do sp
                    Sodium.ss_init_push!(sp, sh, kp) == 0 || error("secretstream init failed")
                end
            end
        elseif a == ALG_AES256GCM
            Sodium.randombytes!(sh)
        end
        hdr = DataHeader(a, key.id, key.label, salt, sh, UInt32(cs), created)
        prefix = encode_header(hdr)
        n = length(plain)
        nchunks = max(1, cld(n, cs))
        A = chunk_abytes(a)
        out = Vector{UInt8}(undef, length(prefix) + n + nchunks * A)
        copyto!(out, prefix)
        GC.@preserve plain out begin
            pin, pout = pointer(plain), pointer(out)
            with_access(fk) do kp
                for i in 0:nchunks-1
                    last = i == nchunks - 1
                    off = i * cs
                    mlen = min(cs, n - off)
                    m = pin + off
                    c = pout + length(prefix) + i * (cs + A)
                    if a == ALG_XCHACHA20POLY1305
                        tag = last ? Sodium.SS_TAG_FINAL : Sodium.SS_TAG_MESSAGE
                        rc = with_access(sp -> Sodium.ss_push!(sp, c, m, mlen, prefix, tag), state; write = true)
                        rc == 0 || error("encryption failed")
                    elseif a == ALG_AES256GCM
                        Sodium.aes_encrypt!(c, m, mlen, prefix, aes_nonce(sh, i, last), kp) == 0 ||
                            error("encryption failed")
                    else
                        iv = c; ct = c + OSSL.GCM_IVBYTES; tg = ct + mlen
                        OSSL.gcm_encrypt!(iv, ct, tg, m, mlen, fips_chunk_ad(prefix, i, last), kp)
                    end
                end
            end
        end
        return out
    finally
        wipe!(fk)
        state === nothing || wipe!(state)
    end
end

"""
    read_header(bytes::Vector{UInt8}) -> DataHeader
    read_header(path::AbstractString) -> DataHeader

Parse the (not yet authenticated) header of a `.sjld2` file image, without a key.
"""
read_header(bytes::Vector{UInt8}) = first(decode_header(bytes))
function read_header(path::AbstractString)
    bytes = open(io -> read(io, 14 + MAX_HEADER_LEN), path)
    # decode_header only needs the prefix; it reports truncation if the file is too short
    return first(decode_header(bytes))
end

# chunk layout from the ciphertext length; throws DecryptionError if impossible
function chunk_layout(clen::Int, cs::Int, A::Int)
    full = cs + A
    clen >= A || throw(DecryptionError("file is truncated"))
    nfull, rem = divrem(clen, full)
    if rem == 0
        nchunks = nfull
    elseif rem >= A
        nchunks = nfull + 1
    else
        throw(DecryptionError("file is truncated or has trailing data"))
    end
    return nchunks, clen - nchunks * A
end

"""
    unseal(bytes::Vector{UInt8}, key::MasterKey) -> Vector{UInt8}

Authenticate and decrypt a `.sjld2` file image. Throws [`KeyMismatchError`](@ref) if the
file names a different key, [`DecryptionError`](@ref) on any tampering, truncation or
extension, [`KeyLockedError`](@ref) if the key has been locked. On failure, any partially
decrypted plaintext is zeroed before throwing. The returned plaintext is owned by the
caller, who should `Sodium.memzero!` it after use.
"""
function unseal(bytes::Vector{UInt8}, key::MasterKey)
    iswiped(key) && throw(KeyLockedError())
    hdr, plen = decode_header(bytes)
    hdr.key_id == key.id ||
        throw(KeyMismatchError(hdr.key_label, string(hdr.key_id), key.label, string(key.id)))
    a = hdr.alg
    a in SUITE_ALGS[key.suite] ||
        throw(FormatError("file uses :$(ALG_NAMES[a]), which a :$(SUITE_NAMES[key.suite]) key never produces"))
    check_alg_available(a)
    prefix = bytes[1:plen]
    cs = Int(hdr.chunk_size)
    A = chunk_abytes(a)
    nchunks, n = chunk_layout(length(bytes) - plen, cs, A)
    out = Vector{UInt8}(undef, n)
    fk = derive_file_key(key, a, hdr.file_salt)
    state = a == ALG_XCHACHA20POLY1305 ? SecureBytes(Sodium.SS_STATEBYTES) : nothing
    ok = false
    try
        if a == ALG_XCHACHA20POLY1305
            rc = with_access(fk) do kp
                with_access(sp -> Sodium.ss_init_pull!(sp, hdr.stream_header, kp), state; write = true)
            end
            rc == 0 || throw(DecryptionError("invalid stream header"))
        end
        tag = Ref{UInt8}(0xff)
        GC.@preserve bytes out begin
            pin, pout = pointer(bytes), pointer(out)
            with_access(fk) do kp
                for i in 0:nchunks-1
                    last = i == nchunks - 1
                    c = pin + plen + i * (cs + A)
                    clen = last ? (length(bytes) - plen - i * (cs + A)) : cs + A
                    m = pout + i * cs
                    fail() = throw(DecryptionError("authentication failed in chunk $(i+1) of $nchunks: " *
                                                   "file modified, truncated, corrupted or wrong key"))
                    if a == ALG_XCHACHA20POLY1305
                        rc = with_access(sp -> Sodium.ss_pull!(sp, m, tag, c, clen, prefix), state; write = true)
                        rc == 0 || fail()
                        expected = last ? Sodium.SS_TAG_FINAL : Sodium.SS_TAG_MESSAGE
                        tag[] == expected || throw(DecryptionError("unexpected stream tag in chunk $(i+1): file truncated or reordered"))
                    elseif a == ALG_AES256GCM
                        Sodium.aes_decrypt!(m, c, clen, prefix, aes_nonce(hdr.stream_header, i, last), kp) == 0 || fail()
                    else
                        mlen = clen - A
                        iv = c; ct = c + OSSL.GCM_IVBYTES; tg = ct + mlen
                        OSSL.gcm_decrypt!(m, ct, mlen, tg, iv, fips_chunk_ad(prefix, i, last), kp) || fail()
                    end
                end
            end
        end
        ok = true
        return out
    finally
        ok || Sodium.memzero!(out)
        wipe!(fk)
        state === nothing || wipe!(state)
    end
end
