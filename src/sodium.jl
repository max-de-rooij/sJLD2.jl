# Thin ccall bindings to libsodium. Only the functions sJLD2 needs.
#
# Conventions:
#  * Functions taking `Ptr{UInt8}` expect the caller to keep the backing memory alive
#    (`GC.@preserve`) — these are used for secure (sodium_malloc) memory and for offsets
#    into large buffers.
#  * Return codes are returned as-is (`Cint`) for operations that can fail for
#    cryptographic reasons (decryption); callers translate them into exceptions.
module Sodium

using libsodium_jll: libsodium

# ---- constants (checked against the library in `init()`) ---------------------------------
const KEYBYTES             = 32
const SS_STATEBYTES        = 52
const SS_HEADERBYTES       = 24
const SS_ABYTES            = 17
const SS_TAG_MESSAGE       = 0x00
const SS_TAG_FINAL         = 0x03
const XAEAD_NPUBBYTES      = 24
const XAEAD_ABYTES         = 16
const AES_NPUBBYTES        = 12
const AES_ABYTES           = 16
const PWHASH_SALTBYTES     = 16
const PWHASH_ALG_ARGON2ID13 = Cint(2)
const OPSLIMIT_MIN         = 1
const MEMLIMIT_MIN         = 8192
const OPSLIMIT_INTERACTIVE = 2
const MEMLIMIT_INTERACTIVE = 67_108_864
const OPSLIMIT_MODERATE    = 3
const MEMLIMIT_MODERATE    = 268_435_456
const OPSLIMIT_SENSITIVE   = 4
const MEMLIMIT_SENSITIVE   = 1_073_741_824

function init()
    ccall((:sodium_init, libsodium), Cint, ()) < 0 && error("libsodium initialisation failed")
    checks = (
        KEYBYTES             => ccall((:crypto_secretstream_xchacha20poly1305_keybytes, libsodium), Csize_t, ()),
        SS_STATEBYTES        => ccall((:crypto_secretstream_xchacha20poly1305_statebytes, libsodium), Csize_t, ()),
        SS_HEADERBYTES       => ccall((:crypto_secretstream_xchacha20poly1305_headerbytes, libsodium), Csize_t, ()),
        SS_ABYTES            => ccall((:crypto_secretstream_xchacha20poly1305_abytes, libsodium), Csize_t, ()),
        SS_TAG_MESSAGE       => ccall((:crypto_secretstream_xchacha20poly1305_tag_message, libsodium), UInt8, ()),
        SS_TAG_FINAL         => ccall((:crypto_secretstream_xchacha20poly1305_tag_final, libsodium), UInt8, ()),
        KEYBYTES             => ccall((:crypto_aead_xchacha20poly1305_ietf_keybytes, libsodium), Csize_t, ()),
        XAEAD_NPUBBYTES      => ccall((:crypto_aead_xchacha20poly1305_ietf_npubbytes, libsodium), Csize_t, ()),
        XAEAD_ABYTES         => ccall((:crypto_aead_xchacha20poly1305_ietf_abytes, libsodium), Csize_t, ()),
        KEYBYTES             => ccall((:crypto_aead_aes256gcm_keybytes, libsodium), Csize_t, ()),
        AES_NPUBBYTES        => ccall((:crypto_aead_aes256gcm_npubbytes, libsodium), Csize_t, ()),
        AES_ABYTES           => ccall((:crypto_aead_aes256gcm_abytes, libsodium), Csize_t, ()),
        PWHASH_SALTBYTES     => ccall((:crypto_pwhash_saltbytes, libsodium), Csize_t, ()),
        PWHASH_ALG_ARGON2ID13 => ccall((:crypto_pwhash_alg_argon2id13, libsodium), Cint, ()),
        OPSLIMIT_MIN         => ccall((:crypto_pwhash_opslimit_min, libsodium), Csize_t, ()),
        MEMLIMIT_MIN         => ccall((:crypto_pwhash_memlimit_min, libsodium), Csize_t, ()),
        OPSLIMIT_INTERACTIVE => ccall((:crypto_pwhash_opslimit_interactive, libsodium), Csize_t, ()),
        MEMLIMIT_INTERACTIVE => ccall((:crypto_pwhash_memlimit_interactive, libsodium), Csize_t, ()),
        OPSLIMIT_MODERATE    => ccall((:crypto_pwhash_opslimit_moderate, libsodium), Csize_t, ()),
        MEMLIMIT_MODERATE    => ccall((:crypto_pwhash_memlimit_moderate, libsodium), Csize_t, ()),
        OPSLIMIT_SENSITIVE   => ccall((:crypto_pwhash_opslimit_sensitive, libsodium), Csize_t, ()),
        MEMLIMIT_SENSITIVE   => ccall((:crypto_pwhash_memlimit_sensitive, libsodium), Csize_t, ()),
    )
    for (i, (expected, actual)) in enumerate(checks)
        expected == actual || error("libsodium constant mismatch (#$i): expected $expected, library has $actual")
    end
    return nothing
end

# ---- randomness and wiping ----------------------------------------------------------------
randombytes!(p::Ptr{UInt8}, n::Integer) =
    ccall((:randombytes_buf, libsodium), Cvoid, (Ptr{UInt8}, Csize_t), p, n)
function randombytes!(b::Vector{UInt8})
    ccall((:randombytes_buf, libsodium), Cvoid, (Ptr{UInt8}, Csize_t), b, length(b))
    return b
end
randombytes(n::Integer) = randombytes!(Vector{UInt8}(undef, n))

memzero!(p::Ptr{UInt8}, n::Integer) =
    ccall((:sodium_memzero, libsodium), Cvoid, (Ptr{UInt8}, Csize_t), p, n)
function memzero!(b::Vector{UInt8})
    ccall((:sodium_memzero, libsodium), Cvoid, (Ptr{UInt8}, Csize_t), b, length(b))
    return b
end

# ---- guarded heap ---------------------------------------------------------------------------
malloc(n::Integer)           = ccall((:sodium_malloc, libsodium), Ptr{UInt8}, (Csize_t,), n)
free(p::Ptr{UInt8})          = ccall((:sodium_free, libsodium), Cvoid, (Ptr{UInt8},), p)
mprotect_noaccess(p::Ptr{UInt8})  = ccall((:sodium_mprotect_noaccess, libsodium), Cint, (Ptr{UInt8},), p)
mprotect_readonly(p::Ptr{UInt8})  = ccall((:sodium_mprotect_readonly, libsodium), Cint, (Ptr{UInt8},), p)
mprotect_readwrite(p::Ptr{UInt8}) = ccall((:sodium_mprotect_readwrite, libsodium), Cint, (Ptr{UInt8},), p)

# ---- Argon2id -------------------------------------------------------------------------------
pwhash!(out::Ptr{UInt8}, outlen, pw::Ptr{UInt8}, pwlen, salt::Vector{UInt8}, ops, mem) =
    ccall((:crypto_pwhash, libsodium), Cint,
          (Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, Csize_t, Cint),
          out, outlen, pw, pwlen, salt, ops, mem, PWHASH_ALG_ARGON2ID13)

# ---- BLAKE2b (keyed) ------------------------------------------------------------------------
generichash!(out::Ptr{UInt8}, outlen, input::Vector{UInt8}, key::Ptr{UInt8}, keylen) =
    ccall((:crypto_generichash, libsodium), Cint,
          (Ptr{UInt8}, Csize_t, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Csize_t),
          out, outlen, input, length(input), key, keylen)

# ---- XChaCha20-Poly1305 AEAD (key wrapping) -------------------------------------------------
xaead_encrypt!(c::Vector{UInt8}, m::Ptr{UInt8}, mlen, ad::Vector{UInt8}, npub::Vector{UInt8}, k::Ptr{UInt8}) =
    ccall((:crypto_aead_xchacha20poly1305_ietf_encrypt, libsodium), Cint,
          (Ptr{UInt8}, Ptr{Culonglong}, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, Ptr{Cvoid}, Ptr{UInt8}, Ptr{UInt8}),
          c, C_NULL, m, mlen, ad, length(ad), C_NULL, npub, k)

xaead_decrypt!(m::Ptr{UInt8}, c::Vector{UInt8}, ad::Vector{UInt8}, npub::Vector{UInt8}, k::Ptr{UInt8}) =
    ccall((:crypto_aead_xchacha20poly1305_ietf_decrypt, libsodium), Cint,
          (Ptr{UInt8}, Ptr{Culonglong}, Ptr{Cvoid}, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Ptr{UInt8}),
          m, C_NULL, C_NULL, c, length(c), ad, length(ad), npub, k)

# ---- AES-256-GCM AEAD (data chunks, alg 2) --------------------------------------------------
aes256gcm_is_available() = ccall((:crypto_aead_aes256gcm_is_available, libsodium), Cint, ()) == 1

aes_encrypt!(c::Ptr{UInt8}, m::Ptr{UInt8}, mlen, ad::Vector{UInt8}, npub::Vector{UInt8}, k::Ptr{UInt8}) =
    ccall((:crypto_aead_aes256gcm_encrypt, libsodium), Cint,
          (Ptr{UInt8}, Ptr{Culonglong}, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, Ptr{Cvoid}, Ptr{UInt8}, Ptr{UInt8}),
          c, C_NULL, m, mlen, ad, length(ad), C_NULL, npub, k)

aes_decrypt!(m::Ptr{UInt8}, c::Ptr{UInt8}, clen, ad::Vector{UInt8}, npub::Vector{UInt8}, k::Ptr{UInt8}) =
    ccall((:crypto_aead_aes256gcm_decrypt, libsodium), Cint,
          (Ptr{UInt8}, Ptr{Culonglong}, Ptr{Cvoid}, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Ptr{UInt8}),
          m, C_NULL, C_NULL, c, clen, ad, length(ad), npub, k)

# ---- secretstream XChaCha20-Poly1305 (data chunks, alg 1) -----------------------------------
ss_init_push!(state::Ptr{UInt8}, header::Vector{UInt8}, k::Ptr{UInt8}) =
    ccall((:crypto_secretstream_xchacha20poly1305_init_push, libsodium), Cint,
          (Ptr{UInt8}, Ptr{UInt8}, Ptr{UInt8}), state, header, k)

ss_push!(state::Ptr{UInt8}, c::Ptr{UInt8}, m::Ptr{UInt8}, mlen, ad::Vector{UInt8}, tag::UInt8) =
    ccall((:crypto_secretstream_xchacha20poly1305_push, libsodium), Cint,
          (Ptr{UInt8}, Ptr{UInt8}, Ptr{Culonglong}, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong, UInt8),
          state, c, C_NULL, m, mlen, ad, length(ad), tag)

ss_init_pull!(state::Ptr{UInt8}, header::Vector{UInt8}, k::Ptr{UInt8}) =
    ccall((:crypto_secretstream_xchacha20poly1305_init_pull, libsodium), Cint,
          (Ptr{UInt8}, Ptr{UInt8}, Ptr{UInt8}), state, header, k)

ss_pull!(state::Ptr{UInt8}, m::Ptr{UInt8}, tag::Ref{UInt8}, c::Ptr{UInt8}, clen, ad::Vector{UInt8}) =
    ccall((:crypto_secretstream_xchacha20poly1305_pull, libsodium), Cint,
          (Ptr{UInt8}, Ptr{UInt8}, Ptr{Culonglong}, Ref{UInt8}, Ptr{UInt8}, Culonglong, Ptr{UInt8}, Culonglong),
          state, m, C_NULL, tag, c, clen, ad, length(ad))

end # module Sodium
