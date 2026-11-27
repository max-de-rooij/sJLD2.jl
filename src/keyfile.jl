# Key files: create, read, unlock, change passphrase. See DESIGN.md §3, §4.2.

"""
    MasterKey

An unlocked master key: its public identity (`id`, `label`), the key-file `suite` it belongs
to, and the 32 secret bytes in [`SecureBytes`](@ref). Never printed.

Every `MasterKey` is registered for locking: [`lock_keys!`](@ref), the idle timeout
([`set_lock_timeout!`](@ref)) and process exit wipe it; afterwards it throws
[`KeyLockedError`](@ref).
"""
struct MasterKey
    id::KeyID
    label::String
    suite::UInt8
    secret::SecureBytes
    function MasterKey(id::KeyID, label::String, suite::UInt8, secret::SecureBytes)
        haskey(SUITE_NAMES, suite) || throw(ArgumentError("unknown suite $suite"))
        k = new(id, label, suite, secret)
        register_key!(secret, label)
        return k
    end
end
Base.show(io::IO, k::MasterKey) =
    print(io, "MasterKey(\"", k.label, "\" ", string(k.id), ", ", SUITE_NAMES[k.suite],
          iswiped(k.secret) ? ", locked)" : ")")
wipe!(k::MasterKey) = wipe!(k.secret)
iswiped(k::MasterKey) = iswiped(k.secret)
suite(k::MasterKey) = SUITE_NAMES[k.suite]

const KDF_PRESETS = Dict(
    SUITE_SODIUM => Dict(
        :interactive => (ops = Sodium.OPSLIMIT_INTERACTIVE, mem = Sodium.MEMLIMIT_INTERACTIVE),
        :moderate    => (ops = Sodium.OPSLIMIT_MODERATE,    mem = Sodium.MEMLIMIT_MODERATE),
        :sensitive   => (ops = Sodium.OPSLIMIT_SENSITIVE,   mem = Sodium.MEMLIMIT_SENSITIVE)),
    SUITE_FIPS => Dict(                       # PBKDF2-HMAC-SHA-256 iterations (OWASP 2023: 600k)
        :interactive => (iter = 300_000,),
        :moderate    => (iter = 600_000,),
        :sensitive   => (iter = 1_200_000,)),
)
const MIN_PASSPHRASE_BYTES = 12

# Tests set this to allow tiny KDF parameters and short passphrases. Never in real use.
const _ALLOW_WEAK_KDF = Ref(false)

suite_id(s::Symbol) = get(SUITE_IDS, s) do
    throw(ArgumentError("unknown suite :$s (use :sodium or :fips)"))
end

# -> (cost, mem) for the key-file fields
function kdf_params(st::UInt8, kdf)
    presets = KDF_PRESETS[st]
    p = kdf isa Symbol ? get(presets, kdf) do
            throw(ArgumentError("unknown KDF preset :$kdf (use :interactive, :moderate or :sensitive)"))
        end : kdf
    floor = presets[:interactive]
    if st == SUITE_SODIUM
        cost, mem = UInt64(p.ops), UInt64(p.mem)
        weak = cost < floor.ops || mem < floor.mem
    else
        cost, mem = UInt64(p.iter), UInt64(0)
        weak = cost < floor.iter
    end
    weak && !_ALLOW_WEAK_KDF[] &&
        throw(ArgumentError("KDF parameters below the :interactive preset are not allowed"))
    validate_kdf_params(st, cost, mem)
    return cost, mem
end

# Pointer/length of a SecretBuffer's contents (Base offers no public accessor).
function with_passphrase(f, pw::Base.SecretBuffer)
    data = pw.data
    GC.@preserve data f(pointer(data), pw.size)
end

function check_passphrase_strength(pw::Base.SecretBuffer)
    _ALLOW_WEAK_KDF[] && return
    pw.size >= MIN_PASSPHRASE_BYTES ||
        throw(ArgumentError("passphrase must be at least $MIN_PASSPHRASE_BYTES bytes"))
end

# Random secret bytes from the suite's approved RNG: libsodium, or the OpenSSL (FIPS) DRBG.
function suite_random_secret(st::UInt8, n::Integer)
    st == SUITE_SODIUM && return secure_random(n)
    s = SecureBytes(n)
    with_access(p -> OSSL.rand!(p, n), s; write = true)
    return s
end
suite_random_bytes(st::UInt8, n::Integer) = st == SUITE_SODIUM ? Sodium.randombytes(n) : OSSL.rand(n)

function derive_kek(st::UInt8, pw::Base.SecretBuffer, salt::Vector{UInt8}, cost, mem)
    kek = SecureBytes(Sodium.KEYBYTES)
    try
        with_access(kek; write = true) do kp
            with_passphrase(pw) do pp, plen
                if st == SUITE_SODIUM
                    # libsodium only fails here when the memlimit can't be allocated
                    Sodium.pwhash!(kp, Sodium.KEYBYTES, pp, plen, salt, cost, mem) == 0 ||
                        throw(OutOfMemoryError())
                else
                    OSSL.pbkdf2!(kp, Sodium.KEYBYTES, pp, plen, salt, UInt64(cost))
                end
            end
        end
    catch
        wipe!(kek)
        rethrow()
    end
    return kek
end

# Wrap `master` under a fresh salt (+ nonce) derived from `pw`; returns the KeyFile record.
function wrap_master(master::MasterKey, pw::Base.SecretBuffer, created::Int64, cost, mem)
    st = master.suite
    salt = suite_random_bytes(st, kdf_salt_bytes(st))
    nonce = st == SUITE_SODIUM ? Sodium.randombytes(Sodium.XAEAD_NPUBBYTES) : zeros(UInt8, OSSL.GCM_IVBYTES)
    stub = KeyFile(master.id, master.label, created, st, cost, mem, salt, nonce, zeros(UInt8, WRAPPED_BYTES))
    ad = keyfile_ad(stub)
    wrapped = Vector{UInt8}(undef, WRAPPED_BYTES)
    kek = derive_kek(st, pw, salt, cost, mem)
    try
        with_access(kek) do kp
            with_access(master.secret) do mp
                if st == SUITE_SODIUM
                    Sodium.xaead_encrypt!(wrapped, mp, Sodium.KEYBYTES, ad, nonce, kp) == 0 ||
                        error("key wrapping failed")
                else
                    GC.@preserve nonce wrapped OSSL.gcm_encrypt!(pointer(nonce), pointer(wrapped),
                        pointer(wrapped) + Sodium.KEYBYTES, mp, Sodium.KEYBYTES, ad, kp)
                end
            end
        end
    finally
        wipe!(kek)
    end
    return KeyFile(master.id, master.label, created, st, cost, mem, salt, nonce, wrapped)
end

"""
    create_keyfile(path, label, passphrase::Base.SecretBuffer; suite=:sodium, kdf=:moderate) -> MasterKey

Generate a new random master key, wrap it with `passphrase` and write it to `path`.
Refuses to overwrite an existing file. Returns the unlocked key.

* `suite=:sodium` — Argon2id + XChaCha20-Poly1305 (libsodium); data algorithms
  `:xchacha20poly1305` (default) and `:aes256gcm`.
* `suite=:fips` — PBKDF2-HMAC-SHA-256 + AES-256-GCM in the OpenSSL FIPS provider; data
  algorithm `:aes256gcm_fips`. Key generation uses the FIPS DRBG. Requires a configured
  FIPS provider (see [`configure_fips!`](@ref)).

`kdf` is `:interactive`, `:moderate` or `:sensitive`. The caller keeps ownership of
`passphrase` (shred it after use).
"""
function create_keyfile(path::AbstractString, label::AbstractString, pw::Base.SecretBuffer;
                        suite::Symbol = :sodium, kdf = :moderate)
    label = validate_label(label)
    st = suite_id(suite)
    check_passphrase_strength(pw)
    cost, mem = kdf_params(st, kdf)
    ispath(path) && throw(ArgumentError("refusing to overwrite existing file: $path"))
    master = MasterKey(new_key_id(), label, st, suite_random_secret(st, Sodium.KEYBYTES))
    try
        kf = wrap_master(master, pw, round(Int64, time()), cost, mem)
        atomic_write(path, encode_keyfile(kf); overwrite = false)
    catch
        wipe!(master)
        rethrow()
    end
    return master
end

"""
    read_keyfile(path) -> KeyFile

Parse a key file without unlocking it.
"""
function read_keyfile(path::AbstractString)
    filesize(path) <= 4096 || throw(FormatError("file too large to be an sJLD2 key file: $path"))
    return decode_keyfile(read(path))
end

"""
    unlock_keyfile(kf::KeyFile, passphrase::Base.SecretBuffer) -> MasterKey
    unlock_keyfile(path, passphrase) -> MasterKey

Derive the wrapping key and decrypt the master key straight into secure memory.
Throws [`WrongPassphraseError`](@ref) on failure. The key is registered for locking.
"""
function unlock_keyfile(kf::KeyFile, pw::Base.SecretBuffer)
    validate_kdf_params(kf.suite, kf.kdf_cost, kf.kdf_mem)
    ad = keyfile_ad(kf)
    secret = SecureBytes(Sodium.KEYBYTES)
    kek = derive_kek(kf.suite, pw, kf.kdf_salt, kf.kdf_cost, kf.kdf_mem)
    ok = try
        with_access(kek) do kp
            with_access(secret; write = true) do sp
                if kf.suite == SUITE_SODIUM
                    Sodium.xaead_decrypt!(sp, kf.wrapped, ad, kf.nonce, kp) == 0
                else
                    w, n = kf.wrapped, kf.nonce
                    GC.@preserve w n OSSL.gcm_decrypt!(sp, pointer(w), Sodium.KEYBYTES,
                        pointer(w) + Sodium.KEYBYTES, pointer(n), ad, kp)
                end
            end
        end
    finally
        wipe!(kek)
    end
    if !ok
        wipe!(secret)
        throw(WrongPassphraseError(kf.label))
    end
    return MasterKey(kf.key_id, kf.label, kf.suite, secret)
end
unlock_keyfile(path::AbstractString, pw::Base.SecretBuffer) = unlock_keyfile(read_keyfile(path), pw)

"""
    change_passphrase(path, old::SecretBuffer, new::SecretBuffer; kdf=nothing)

Re-wrap the master key in `path` under a new passphrase (fresh salt and nonce/IV). Data
files are unaffected. `kdf=nothing` keeps the existing KDF cost. The file is replaced
atomically. The suite cannot be changed (that would require re-encrypting the data).
"""
function change_passphrase(path::AbstractString, old::Base.SecretBuffer, new::Base.SecretBuffer;
                           kdf = nothing)
    check_passphrase_strength(new)
    kf = read_keyfile(path)
    cost, mem = kdf === nothing ? (kf.kdf_cost, kf.kdf_mem) : kdf_params(kf.suite, kdf)
    master = unlock_keyfile(kf, old)
    try
        newkf = wrap_master(master, new, kf.created, cost, mem)
        atomic_write(path, encode_keyfile(newkf); overwrite = true)
    finally
        wipe!(master)
    end
    return nothing
end

# ---- atomic file writes --------------------------------------------------------------------

function fsync_stream(io::IOStream)
    fdn = Base.cconvert(Cint, fd(io))
    rc = Sys.iswindows() ? ccall(:_commit, Cint, (Cint,), fdn) : ccall(:fsync, Cint, (Cint,), fdn)
    rc == 0 || Base.systemerror("fsync", true)
end

"""
    atomic_write(path, bytes; overwrite)

Write to a temporary file in the same directory, flush and fsync, then rename over `path`
(atomic on NTFS and POSIX file systems). On failure the temporary file is removed.
"""
function atomic_write(path::AbstractString, bytes::AbstractVector{UInt8}; overwrite::Bool)
    path = abspath(path)
    !overwrite && ispath(path) && throw(ArgumentError("refusing to overwrite existing file: $path"))
    tmp = joinpath(dirname(path), "." * basename(path) * ".tmp-" * bytes2hex(Sodium.randombytes(6)))
    try
        open(tmp, "w") do io
            write(io, bytes)
            flush(io)
            fsync_stream(io)
        end
        if isdefined(Base.Filesystem, :rename)
            Base.Filesystem.rename(tmp, path)     # MoveFileEx(REPLACE_EXISTING) / rename(2)
        else
            mv(tmp, path; force = overwrite)      # Julia < 1.12: not atomic on Windows
        end
    catch
        rm(tmp; force = true)
        rethrow()
    end
    return path
end
