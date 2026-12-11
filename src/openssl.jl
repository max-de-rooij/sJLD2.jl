# OpenSSL 3 backend for the FIPS suite (key-file suite 2, data algorithm 3).
#
# All operations run in a *private* OSSL_LIB_CTX, so nothing here changes OpenSSL behaviour
# for the rest of the process (libcurl, libgit2, other packages).
#
# Modes
#   :validated    (default) — the context is configured from an OpenSSL config file that
#                 activates a FIPS provider; every algorithm is fetched with "fips=yes".
#                 If no FIPS provider can be loaded, every FIPS operation throws
#                 FIPSUnavailableError. There is no silent fallback.
#   :nonvalidated — OpenSSL's default provider, same algorithms and file format, but NOT a
#                 FIPS-validated module. Only selectable by an explicit configure_fips! call
#                 (tests, or recovering files on a machine without the FIPS module).
module OSSL

using OpenSSL_jll: libcrypto
import ..SJLD2Error

"""
    FIPSUnavailableError(msg)

The FIPS suite cannot be used: no FIPS provider configured or loadable, or its self-tests
failed. sJLD2 never falls back to a non-validated implementation silently.
"""
struct FIPSUnavailableError <: SJLD2Error
    msg::String
end
Base.showerror(io::IO, e::FIPSUnavailableError) = print(io, "sJLD2 FIPSUnavailableError: ", e.msg)

# ---- OSSL_PARAM ----------------------------------------------------------------------------
struct Param                      # mirrors C struct OSSL_PARAM (40 bytes on 64-bit)
    key::Ptr{UInt8}
    data_type::Cuint
    data::Ptr{Cvoid}
    data_size::Csize_t
    return_size::Csize_t
end
const P_INTEGER, P_UNSIGNED, P_UTF8_STRING, P_OCTET_STRING, P_UTF8_PTR = Cuint(1), Cuint(2), Cuint(4), Cuint(5), Cuint(6)
const UNMODIFIED = typemax(Csize_t)
const PARAM_END = Param(C_NULL, 0, C_NULL, 0, 0)
param(key::String, type, data::Ptr, size) =
    Param(Base.unsafe_convert(Ptr{UInt8}, key), type, Ptr{Cvoid}(data), size, UNMODIFIED)
# String constants used as param keys/values must stay rooted: keep them as globals.
const K_MODE, K_MAC, K_DIGEST, K_KEY, K_SALT, K_INFO, K_PASS, K_ITER, K_PKCS5 =
    "mode", "mac", "digest", "key", "salt", "info", "pass", "iter", "pkcs5"
const V_COUNTER, V_HMAC, V_SHA256 = "counter", "HMAC", "SHA256"
const K_IV_GENERATED, K_NAME, K_VERSION, K_STATUS = "iv-generated", "name", "version", "status"

# ---- state ---------------------------------------------------------------------------------
Base.@kwdef mutable struct Config
    mode::Symbol = :validated
    config::Union{Nothing,String} = nothing       # OpenSSL config that activates the fips provider
    module_dir::Union{Nothing,String} = nothing   # directory containing fips.dll / fips.so
end

mutable struct State
    libctx::Ptr{Cvoid}
    mode::Symbol
    props::String
    gcm::Ptr{Cvoid}
    kbkdf::Ptr{Cvoid}
    pbkdf2::Ptr{Cvoid}
    provider::String
    version::String
end

# FENCE: the FIPS suite is ongoing work (DESIGN.md §3a, "Status"). Every FIPS operation goes
# through `state()`, which refuses unless this is switched on explicitly.
const EXPERIMENTAL_ENABLED = Ref(false)
const FENCE_ERROR = FIPSUnavailableError(
    "the FIPS suite (:fips keys, :aes256gcm_fips) is experimental and disabled in this version — " *
    "ongoing work, see DESIGN.md §3a. To try it anyway: sJLD2.enable_experimental_fips!()")

const CONFIG = Ref(Config())
const STATE = Ref{Union{Nothing,State}}(nothing)
const INIT_ERROR = Ref{Union{Nothing,FIPSUnavailableError}}(nothing)
const LOCK = ReentrantLock()

function errors()
    msgs = String[]
    buf = zeros(UInt8, 256)
    while (e = ccall((:ERR_get_error, libcrypto), Culong, ())) != 0
        ccall((:ERR_error_string_n, libcrypto), Cvoid, (Culong, Ptr{UInt8}, Csize_t), e, buf, length(buf))
        push!(msgs, unsafe_string(pointer(buf)))
    end
    join(msgs, "; ")
end

function provider_info(prov::Ptr{Cvoid})
    name = Ref{Ptr{UInt8}}(C_NULL); ver = Ref{Ptr{UInt8}}(C_NULL); status = Ref{Cint}(-1)
    ps = [param(K_NAME, P_UTF8_PTR, Base.unsafe_convert(Ptr{Ptr{UInt8}}, name), sizeof(Ptr)),
          param(K_VERSION, P_UTF8_PTR, Base.unsafe_convert(Ptr{Ptr{UInt8}}, ver), sizeof(Ptr)),
          param(K_STATUS, P_INTEGER, Base.unsafe_convert(Ptr{Cint}, status), sizeof(Cint)),
          PARAM_END]
    GC.@preserve name ver status ps K_NAME K_VERSION K_STATUS begin
        ccall((:OSSL_PROVIDER_get_params, libcrypto), Cint, (Ptr{Cvoid}, Ptr{Param}), prov, ps)
    end
    s(p) = p[] == C_NULL ? "?" : unsafe_string(p[])
    return s(name), s(ver), status[]
end

function fail(libctx, msg)
    detail = errors()
    full = detail == "" ? msg : msg * " (OpenSSL: " * detail * ")"
    libctx == C_NULL || ccall((:OSSL_LIB_CTX_free, libcrypto), Cvoid, (Ptr{Cvoid},), libctx)
    throw(FIPSUnavailableError(full))
end

function init_state(cfg::Config)
    libctx = ccall((:OSSL_LIB_CTX_new, libcrypto), Ptr{Cvoid}, ())
    libctx == C_NULL && throw(FIPSUnavailableError("OSSL_LIB_CTX_new failed"))
    if cfg.mode === :validated
        conf = cfg.config
        conf === nothing && fail(libctx,
            "no FIPS configuration: call sJLD2.configure_fips!(config=..., module_dir=...) or set " *
            "SJLD2_OPENSSL_CONF (and SJLD2_OPENSSL_MODULES) — see DESIGN.md §3a")
        isfile(conf) || fail(libctx, "OpenSSL config file not found: $conf")
        if cfg.module_dir !== nothing
            ccall((:OSSL_PROVIDER_set_default_search_path, libcrypto), Cint, (Ptr{Cvoid}, Cstring),
                  libctx, cfg.module_dir) == 1 || fail(libctx, "cannot set module search path")
        end
        ccall((:OSSL_LIB_CTX_load_config, libcrypto), Cint, (Ptr{Cvoid}, Cstring), libctx, conf) == 1 ||
            fail(libctx, "loading OpenSSL config $conf failed")
        ccall((:OSSL_PROVIDER_available, libcrypto), Cint, (Ptr{Cvoid}, Cstring), libctx, "fips") == 1 ||
            fail(libctx, "config $conf did not activate a FIPS provider")
        prov = ccall((:OSSL_PROVIDER_load, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid}, Cstring), libctx, "fips")
        prov == C_NULL && fail(libctx, "FIPS provider failed to load (self-test failure?)")
        pname, pver, pstatus = provider_info(prov)
        pstatus == 1 || fail(libctx, "FIPS provider status is $pstatus (self-tests not passed)")
        ccall((:EVP_set_default_properties, libcrypto), Cint, (Ptr{Cvoid}, Cstring), libctx, "fips=yes") == 1 ||
            fail(libctx, "cannot set default properties fips=yes")
        props = "fips=yes"
    elseif cfg.mode === :nonvalidated
        prov = ccall((:OSSL_PROVIDER_load, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid}, Cstring), libctx, "default")
        prov == C_NULL && fail(libctx, "OpenSSL default provider failed to load")
        pname, pver, _ = provider_info(prov)
        props = "provider=default"
    else
        fail(libctx, "unknown mode $(cfg.mode)")
    end
    gcm = ccall((:EVP_CIPHER_fetch, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid}, Cstring, Cstring), libctx, "AES-256-GCM", props)
    kb  = ccall((:EVP_KDF_fetch, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid}, Cstring, Cstring), libctx, "KBKDF", props)
    pb  = ccall((:EVP_KDF_fetch, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid}, Cstring, Cstring), libctx, "PBKDF2", props)
    (gcm == C_NULL || kb == C_NULL || pb == C_NULL) &&
        fail(libctx, "provider lacks AES-256-GCM, KBKDF or PBKDF2")
    if cfg.mode === :nonvalidated
        @warn "sJLD2: FIPS suite running on OpenSSL's *default* provider — NOT a FIPS-validated module. " *
              "Use only for testing or recovery." maxlog = 1
    end
    return State(libctx, cfg.mode, props, gcm, kb, pb, pname, pver)
end

"""
    state() -> State

Initialised backend; initialises lazily on first use. Throws `FIPSUnavailableError`.
A failed initialisation is remembered until `configure!` is called again.
"""
function state()
    EXPERIMENTAL_ENABLED[] || throw(FENCE_ERROR)
    st = STATE[]
    st === nothing || return st
    lock(LOCK) do
        STATE[] === nothing || return STATE[]
        INIT_ERROR[] === nothing || throw(INIT_ERROR[])
        try
            STATE[] = init_state(CONFIG[])
        catch e
            e isa FIPSUnavailableError && (INIT_ERROR[] = e)
            rethrow()
        end
        return STATE[]
    end
end

function with_state(f)
    lock(LOCK) do
        f(state())
    end
end

function free_state!(st::State)
    ccall((:EVP_CIPHER_free, libcrypto), Cvoid, (Ptr{Cvoid},), st.gcm)
    ccall((:EVP_KDF_free, libcrypto), Cvoid, (Ptr{Cvoid},), st.kbkdf)
    ccall((:EVP_KDF_free, libcrypto), Cvoid, (Ptr{Cvoid},), st.pbkdf2)
    ccall((:OSSL_LIB_CTX_free, libcrypto), Cvoid, (Ptr{Cvoid},), st.libctx)
end

function configure!(cfg::Config)
    lock(LOCK) do
        STATE[] === nothing || free_state!(STATE[])
        STATE[] = nothing
        INIT_ERROR[] = nothing
        CONFIG[] = cfg
    end
end

# Called from the package __init__: reset runtime state and read environment configuration.
function __init_runtime__()
    STATE[] = nothing
    INIT_ERROR[] = nothing
    CONFIG[] = Config(mode = :validated,
                      config = get(ENV, "SJLD2_OPENSSL_CONF", nothing),
                      module_dir = get(ENV, "SJLD2_OPENSSL_MODULES", nothing))
end

available() = try
    with_state(_ -> true)
catch e
    e isa FIPSUnavailableError || rethrow()
    false
end

# ---- primitives ----------------------------------------------------------------------------

function rand!(p::Ptr{UInt8}, n::Integer)
    with_state() do st
        ccall((:RAND_bytes_ex, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Cuint), st.libctx, p, n, 0) == 1 ||
            error("OpenSSL DRBG failed: " * errors())
        nothing
    end
end
rand(n::Integer) = (v = Vector{UInt8}(undef, n); GC.@preserve v rand!(pointer(v), n); v)

function kdf_derive!(kdf::Ptr{Cvoid}, out::Ptr{UInt8}, outlen, params::Vector{Param}, what)
    kctx = ccall((:EVP_KDF_CTX_new, libcrypto), Ptr{Cvoid}, (Ptr{Cvoid},), kdf)
    kctx == C_NULL && throw(OutOfMemoryError())
    try
        ccall((:EVP_KDF_derive, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t, Ptr{Param}),
              kctx, out, outlen, params) == 1 || error("$what failed: " * errors())
    finally
        ccall((:EVP_KDF_CTX_free, libcrypto), Cvoid, (Ptr{Cvoid},), kctx)   # cleanses internal key copies
    end
end

"""
    kbkdf!(out, outlen, key, keylen, label, context)

SP 800-108 KDF in counter mode with HMAC-SHA-256 (OpenSSL "KBKDF", 32-bit counter, with
separator and L field): K(i) = HMAC(key, [i]₃₂ ‖ label ‖ 0x00 ‖ context ‖ [L]₃₂).
"""
function kbkdf!(out::Ptr{UInt8}, outlen, key::Ptr{UInt8}, keylen, label::Vector{UInt8}, context::Vector{UInt8})
    with_state() do st
        ps = [param(K_MODE, P_UTF8_STRING, pointer(V_COUNTER), sizeof(V_COUNTER)),
              param(K_MAC, P_UTF8_STRING, pointer(V_HMAC), sizeof(V_HMAC)),
              param(K_DIGEST, P_UTF8_STRING, pointer(V_SHA256), sizeof(V_SHA256)),
              param(K_KEY, P_OCTET_STRING, key, keylen),
              param(K_SALT, P_OCTET_STRING, pointer(label), length(label)),
              param(K_INFO, P_OCTET_STRING, pointer(context), length(context)),
              PARAM_END]
        GC.@preserve label context ps kdf_derive!(st.kbkdf, out, outlen, ps, "KBKDF")
    end
end

"""
    pbkdf2!(out, outlen, pass, passlen, salt, iterations)

PBKDF2-HMAC-SHA-256 with SP 800-132 lower-bound checks enabled (pkcs5 = 0).
"""
function pbkdf2!(out::Ptr{UInt8}, outlen, pass::Ptr{UInt8}, passlen, salt::Vector{UInt8}, iter::UInt64)
    with_state() do st
        it = Ref(iter); pk = Ref(Cint(0))
        ps = [param(K_PASS, P_OCTET_STRING, pass, passlen),
              param(K_SALT, P_OCTET_STRING, pointer(salt), length(salt)),
              param(K_ITER, P_UNSIGNED, Base.unsafe_convert(Ptr{UInt64}, it), sizeof(UInt64)),
              param(K_DIGEST, P_UTF8_STRING, pointer(V_SHA256), sizeof(V_SHA256)),
              param(K_PKCS5, P_INTEGER, Base.unsafe_convert(Ptr{Cint}, pk), sizeof(Cint)),
              PARAM_END]
        GC.@preserve salt it pk ps kdf_derive!(st.pbkdf2, out, outlen, ps, "PBKDF2")
    end
end

const GCM_IVBYTES = 12
const GCM_TAGBYTES = 16
const CTRL_AEAD_GET_TAG = Cint(0x10)
const CTRL_AEAD_SET_TAG = Cint(0x11)

function iv_generated(cc::Ptr{Cvoid})
    flag = Ref{Cuint}(0)
    ps = [param(K_IV_GENERATED, P_UNSIGNED, Base.unsafe_convert(Ptr{Cuint}, flag), sizeof(Cuint)), PARAM_END]
    GC.@preserve flag ps K_IV_GENERATED begin
        ccall((:EVP_CIPHER_CTX_get_params, libcrypto), Cint, (Ptr{Cvoid}, Ptr{Param}), cc, ps) == 1 || return false
    end
    return flag[] == 1
end

"""
    gcm_encrypt!(iv, c, tag, m, mlen, aad, key)

AES-256-GCM encryption with the IV generated *inside* the provider (96-bit, from the
provider's DRBG — FIPS 140-3 IG C.H, scenario 2). The generated IV is written to `iv`
(12 bytes) and must be stored alongside the ciphertext. `c` receives `mlen` bytes,
`tag` 16 bytes.
"""
function gcm_encrypt!(iv::Ptr{UInt8}, c::Ptr{UInt8}, tag::Ptr{UInt8}, m::Ptr{UInt8}, mlen::Integer,
                      aad::Vector{UInt8}, key::Ptr{UInt8})
    with_state() do st
        mlen <= typemax(Cint) || throw(ArgumentError("chunk too large"))
        cc = ccall((:EVP_CIPHER_CTX_new, libcrypto), Ptr{Cvoid}, ())
        cc == C_NULL && throw(OutOfMemoryError())
        try
            outl = Ref{Cint}(0)
            ok = ccall((:EVP_EncryptInit_ex2, libcrypto), Cint, (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{UInt8}, Ptr{UInt8}, Ptr{Cvoid}),
                       cc, st.gcm, key, C_NULL, C_NULL) == 1
            ok = ok && ccall((:EVP_EncryptUpdate, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Ref{Cint}, Ptr{UInt8}, Cint),
                             cc, C_NULL, outl, aad, length(aad)) == 1
            if ok && mlen > 0
                ok = ccall((:EVP_EncryptUpdate, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Ref{Cint}, Ptr{UInt8}, Cint),
                           cc, c, outl, m, mlen) == 1 && outl[] == mlen
            end
            ok = ok && ccall((:EVP_EncryptFinal_ex, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Ref{Cint}),
                             cc, c + mlen, outl) == 1 && outl[] == 0
            ok = ok && ccall((:EVP_CIPHER_CTX_ctrl, libcrypto), Cint, (Ptr{Cvoid}, Cint, Cint, Ptr{UInt8}),
                             cc, CTRL_AEAD_GET_TAG, GCM_TAGBYTES, tag) == 1
            ok = ok && ccall((:EVP_CIPHER_CTX_get_updated_iv, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Csize_t),
                             cc, iv, GCM_IVBYTES) == 1
            ok || error("OpenSSL AES-256-GCM encryption failed: " * errors())
            iv_generated(cc) || error("OpenSSL did not generate the GCM IV internally; refusing to continue")
        finally
            ccall((:EVP_CIPHER_CTX_free, libcrypto), Cvoid, (Ptr{Cvoid},), cc)   # cleanses key schedule
        end
        nothing
    end
end

"""
    gcm_decrypt!(m, c, clen, tag, iv, aad, key) -> Bool

AES-256-GCM decryption; `false` if authentication fails (the caller must then discard and
wipe whatever was written to `m`).
"""
function gcm_decrypt!(m::Ptr{UInt8}, c::Ptr{UInt8}, clen::Integer, tag::Ptr{UInt8}, iv::Ptr{UInt8},
                      aad::Vector{UInt8}, key::Ptr{UInt8})
    with_state() do st
        clen <= typemax(Cint) || return false
        cc = ccall((:EVP_CIPHER_CTX_new, libcrypto), Ptr{Cvoid}, ())
        cc == C_NULL && throw(OutOfMemoryError())
        try
            outl = Ref{Cint}(0)
            ok = ccall((:EVP_DecryptInit_ex2, libcrypto), Cint, (Ptr{Cvoid}, Ptr{Cvoid}, Ptr{UInt8}, Ptr{UInt8}, Ptr{Cvoid}),
                       cc, st.gcm, key, iv, C_NULL) == 1
            ok = ok && ccall((:EVP_DecryptUpdate, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Ref{Cint}, Ptr{UInt8}, Cint),
                             cc, C_NULL, outl, aad, length(aad)) == 1
            if ok && clen > 0
                ok = ccall((:EVP_DecryptUpdate, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Ref{Cint}, Ptr{UInt8}, Cint),
                           cc, m, outl, c, clen) == 1 && outl[] == clen
            end
            ok = ok && ccall((:EVP_CIPHER_CTX_ctrl, libcrypto), Cint, (Ptr{Cvoid}, Cint, Cint, Ptr{UInt8}),
                             cc, CTRL_AEAD_SET_TAG, GCM_TAGBYTES, tag) == 1
            ok = ok && ccall((:EVP_DecryptFinal_ex, libcrypto), Cint, (Ptr{Cvoid}, Ptr{UInt8}, Ref{Cint}),
                             cc, m + clen, outl) == 1
            ok || ccall((:ERR_clear_error, libcrypto), Cvoid, ())
            return ok
        finally
            ccall((:EVP_CIPHER_CTX_free, libcrypto), Cvoid, (Ptr{Cvoid},), cc)
        end
    end
end

end # module OSSL
