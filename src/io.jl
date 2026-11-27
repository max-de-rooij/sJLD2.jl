# JLD2-level API: save_encrypted / load_encrypted. See DESIGN.md §6, §7.
#
# Save:  data ──JLD2──▶ plaintext image in a Vector{UInt8} we own (pre-sized, never on disk)
#             ──seal──▶ ciphertext ──atomic_write──▶ path          (plaintext zeroed in `finally`)
# Load:  path ──read──▶ ciphertext ──unseal──▶ plaintext image (exact-size buffer)
#             ──JLD2 (reads the buffer in place)──▶ Julia objects (plaintext zeroed in `finally`)
#
# The key is resolved *before* any heavy work, so a passphrase prompt comes first.

using JLD2: JLD2, jldopen

const PLAINTEXT_SIZE_FACTOR = 1.5     # write-buffer estimate relative to Base.summarysize
const PLAINTEXT_SIZE_EXTRA = 1 << 20

# ---- helpers ---------------------------------------------------------------------------------

function dataset_name(k)
    name = k isa Symbol ? String(k) :
           k isa AbstractString ? String(k) :
           throw(ArgumentError("dataset names must be strings or symbols, got $(typeof(k))"))
    isempty(name) && throw(ArgumentError("empty dataset name"))
    return name
end

resolve_save_key(key) =
    key === nothing   ? default_key() :
    key isa MasterKey ? key : unlock_key(key)

resolve_load_key(key, hdr::DataHeader) =
    key === nothing   ? unlock_key(hdr.key_id) :
    key isa MasterKey ? key : unlock_key(key)

function is_sjld2_file(path)
    isfile(path) || return false
    head = open(io -> read(io, length(DATA_MAGIC)), path)
    return head == DATA_MAGIC
end

function check_target(path::AbstractString)
    isdir(path) && throw(ArgumentError("$path is a directory"))
    if isfile(path) && !is_sjld2_file(path)
        throw(ArgumentError("refusing to replace $path: it exists and is not an sJLD2 file"))
    end
    isdir(dirname(abspath(path))) || throw(ArgumentError("directory does not exist: $(dirname(abspath(path)))"))
end

# Zero the whole buffer, including spare capacity JLD2 may have written into before
# truncating (only when the buffer was not reallocated, i.e. capacity ≥ `hint` is known).
function wipe_buffer!(buf::Vector{UInt8}, hint::Int, moved::Bool)
    moved || length(buf) >= hint || resize!(buf, hint)       # within capacity: no reallocation
    Sodium.memzero!(buf)
    empty!(buf)
    return nothing
end

"""
    serialize_jld2(entries; compress=false) -> (buf, hint, moved)

Write `entries` (an iterable of name => value) as a JLD2 file image into a fresh
`Vector{UInt8}`, pre-sized with `sizehint!`. `moved` reports whether the buffer was
reallocated anyway (each reallocation leaves an unwiped copy in freed memory).
"""
function serialize_jld2(entries; compress = false)
    hint = round(Int, Base.summarysize(entries) * PLAINTEXT_SIZE_FACTOR) + PLAINTEXT_SIZE_EXTRA
    buf = UInt8[]
    sizehint!(buf, hint)
    p0 = pointer(buf)
    try
        f = jldopen(buf, "w"; compress)
        try
            for (k, v) in entries
                f[dataset_name(k)] = v
            end
        finally
            close(f)
        end
    catch
        wipe_buffer!(buf, hint, pointer(buf) != p0)
        rethrow()
    end
    moved = pointer(buf) != p0
    moved && @debug "sJLD2: JLD2 write buffer was reallocated; a stale plaintext copy may remain in freed memory" hint length(buf)
    return buf, hint, moved
end

# ---- save ------------------------------------------------------------------------------------

"""
    save_encrypted(path, data::AbstractDict; key=nothing, alg=nothing, compress=false) -> String
    save_encrypted(path, "name" => value, ...; key=nothing, ...) -> String

Serialise `data` with JLD2 **in memory**, encrypt it and write it atomically to `path`.
Names may be strings or symbols; `"group/name"` creates JLD2 groups. Plaintext never
touches the disk.

* `key`: a [`MasterKey`](@ref), a key label or key ID (unlocked via [`unlock_key`](@ref),
  prompting if needed), or `nothing` for the [`default_key`](@ref). There is no implicit
  fallback: without a key and without a default, saving fails.
* `alg`: `:xchacha20poly1305` (default) or `:aes256gcm` (needs hardware AES).
* `compress`: JLD2 compression of the plaintext before encryption.

An existing file at `path` is replaced only if it is itself an sJLD2 file.
Returns the absolute path written.
"""
function save_encrypted(path::AbstractString, data::AbstractDict; key = nothing, alg = nothing,
                        compress = false, chunk_size::Integer = DEFAULT_CHUNK_SIZE)
    check_target(path)
    names = [dataset_name(k) for k in keys(data)]
    allunique(names) || throw(ArgumentError("duplicate dataset names after converting symbols to strings"))
    k = resolve_save_key(key)                       # prompt (if any) before heavy work
    buf, hint, moved = serialize_jld2(data; compress)
    cipher = try
        seal(buf, k; alg, chunk_size)
    finally
        wipe_buffer!(buf, hint, moved)
    end
    return atomic_write(path, cipher; overwrite = true)
end

function save_encrypted(path::AbstractString, pairs::Pair...; kwargs...)
    isempty(pairs) && throw(ArgumentError("nothing to save"))
    names = [dataset_name(first(p)) for p in pairs]
    allunique(names) || throw(ArgumentError("duplicate dataset names: $(join(unique(filter(n -> count(==(n), names) > 1, names)), ", "))"))
    d = Dict{String,Any}(n => last(p) for (n, p) in zip(names, pairs))
    return save_encrypted(path, d; kwargs...)
end

# ---- load ------------------------------------------------------------------------------------

"""
    with_decrypted(f, path; key=nothing)

Decrypt `path` into an exact-size plaintext buffer, call `f(buffer)`, and zero the buffer
afterwards (also on error). Internal building block of [`load_encrypted`](@ref).
"""
function with_decrypted(f, path::AbstractString; key = nothing)
    isfile(path) || throw(ArgumentError("no such file: $path"))
    bytes = read(path)
    hdr = read_header(bytes)
    k = resolve_load_key(key, hdr)
    plain = unseal(bytes, k)
    try
        return f(plain)
    finally
        Sodium.memzero!(plain)
    end
end

function load_group!(d::Dict{String,Any}, g, prefix::String)
    for name in keys(g)
        v = g[name]
        if v isa JLD2.Group
            load_group!(d, v, prefix * name * "/")
        else
            d[prefix * name] = v
        end
    end
    return d
end

function read_entry(f, name::AbstractString)
    haskey(f, name) || throw(KeyError(name))
    v = f[name]
    # a group must be materialised now: it would otherwise point into the wiped buffer
    return v isa JLD2.Group ? load_group!(Dict{String,Any}(), v, "") : v
end

"""
    load_encrypted(path; key=nothing) -> Dict{String,Any}
    load_encrypted(path, name; key=nothing) -> value
    load_encrypted(path, name1, name2, ...; key=nothing) -> Tuple

Decrypt and read an sJLD2 file **in memory**. Without `key`, the key is found from the key ID
in the file header: session cache → key file on a USB drive / registered location →
passphrase prompt. Datasets inside groups appear as `"group/name"` in the Dict; asking for
a group by name returns a Dict of its contents.

The whole file is always decrypted and authenticated, even when only one name is
requested. Tampered, truncated or wrong-key files throw before any data is returned.
"""
function load_encrypted(path::AbstractString; key = nothing)
    with_decrypted(path; key) do plain
        f = jldopen(plain, "r")
        try
            load_group!(Dict{String,Any}(), f, "")
        finally
            close(f)
        end
    end
end

function load_encrypted(path::AbstractString, name::AbstractString; key = nothing)
    with_decrypted(path; key) do plain
        f = jldopen(plain, "r")
        try
            read_entry(f, name)
        finally
            close(f)
        end
    end
end

function load_encrypted(path::AbstractString, n1::AbstractString, n2::AbstractString,
                        more::AbstractString...; key = nothing)
    with_decrypted(path; key) do plain
        f = jldopen(plain, "r")
        try
            Tuple(read_entry(f, n) for n in (n1, n2, more...))
        finally
            close(f)
        end
    end
end
