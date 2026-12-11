# File utilities: encrypt_file, decrypt_file, verify_file, file_info. See DESIGN.md §6.

using Dates: Dates, DateTime

default_encrypted_name(src) = endswith(lowercase(src), ".jld2") ? src[1:end-5] * ".sjld2" : src * ".sjld2"
default_plain_name(src) = endswith(lowercase(src), ".sjld2") ? src[1:end-6] * ".jld2" : src * ".jld2"

# Throws FormatError unless `bytes` is a readable JLD2 file image (opened in place, no copy).
function validate_jld2(bytes::Vector{UInt8}, what::AbstractString)
    try
        f = jldopen(bytes, "r")
        try
            keys(f)
        finally
            close(f)
        end
    catch e
        e isa InterruptException && rethrow()
        throw(FormatError("$what is not a valid JLD2 file ($(sprint(showerror, e; context = :limit => true)))"))
    end
    return nothing
end

function check_new_target(dst, src, overwrite::Bool)
    normpath_key(dst) == normpath_key(src) && throw(ArgumentError("source and destination are the same file"))
    isdir(dst) && throw(ArgumentError("$dst is a directory"))
    ispath(dst) && !overwrite && throw(ArgumentError("$dst already exists (pass overwrite=true to replace it)"))
    isdir(dirname(abspath(dst))) || throw(ArgumentError("directory does not exist: $(dirname(abspath(dst)))"))
end

function verify_written_ciphertext(path::AbstractString, key::MasterKey, expected::Vector{UInt8})
    written = unseal(read(path), key)
    try
        written == expected || error("verification of the encrypted copy failed; source was NOT removed")
    finally
        Sodium.memzero!(written)
    end
    return nothing
end

"""
    shred_file(path; remove=true)

Best-effort secure deletion: overwrite the file's contents with zeros, flush and fsync, then
delete it. **Not a guarantee** on SSDs (wear levelling), copy-on-write or journaling file
systems, cloud-synced folders (OneDrive, Dropbox), or when backups/snapshots exist — copies
of the plaintext may survive there. Use full-disk encryption as well.
"""
function shred_file(path::AbstractString; remove::Bool = true)
    n = filesize(path)
    open(path, "r+") do io
        zero_block = zeros(UInt8, min(n, 1 << 20))
        left = n
        while left > 0
            m = min(left, length(zero_block))
            write(io, view(zero_block, 1:m))
            left -= m
        end
        flush(io)
        fsync_stream(io)
    end
    remove && rm(path)
    return nothing
end

"""
    encrypt_file(src, dst = <src with .sjld2>; key=nothing, alg=nothing, remove_source=false, overwrite=false) -> String

Encrypt an existing plain `.jld2` file. The file is read into memory, checked to be a valid
JLD2 file, encrypted and written atomically to `dst`. The plaintext buffer is zeroed
afterwards. `key` works as in [`save_encrypted`](@ref).

With `remove_source=true`, the new file is first verified to decrypt to exactly the original
bytes; only then is `src` overwritten with zeros and deleted ([`sJLD2.shred_file`](@ref) —
best effort, see its caveats). Returns the absolute path of `dst`.
"""
function encrypt_file(src::AbstractString, dst::AbstractString = default_encrypted_name(src);
                      key = nothing, alg = nothing, remove_source::Bool = false, overwrite::Bool = false)
    isfile(src) || throw(ArgumentError("no such file: $src"))
    is_sjld2_file(src) && throw(ArgumentError("$src is already an sJLD2 file"))
    check_new_target(dst, src, overwrite)
    ispath(dst) && !is_sjld2_file(dst) && throw(ArgumentError("refusing to replace $dst: it is not an sJLD2 file"))
    k = resolve_save_key(key)
    plain = read(src)
    try
        validate_jld2(plain, src)
        cipher = seal(plain, k; alg)
        atomic_write(dst, cipher; overwrite = true)
        remove_source && verify_written_ciphertext(dst, k, plain)
    finally
        Sodium.memzero!(plain)
    end
    if remove_source
        shred_file(src)
        @info "sJLD2: encrypted to $(abspath(dst)); the original was overwritten and deleted (best effort — " *
              "copies may remain in backups, cloud-sync history or SSD spare blocks)."
    end
    return abspath(dst)
end

"""
    decrypt_file(src, dst = <src with .jld2>; key=nothing, i_understand_plaintext=false, overwrite=false) -> String

Write the **unencrypted** JLD2 file to `dst`, e.g. to hand data to a tool that cannot read
sJLD2. Refuses unless `i_understand_plaintext=true`: the plaintext ends up on disk, outside
sJLD2's protection, and must be deleted (ideally with [`sJLD2.shred_file`](@ref)) when no
longer needed. Usually [`load_encrypted`](@ref) is the better choice.
"""
function decrypt_file(src::AbstractString, dst::AbstractString = default_plain_name(src);
                      key = nothing, i_understand_plaintext::Bool = false, overwrite::Bool = false)
    i_understand_plaintext || throw(ArgumentError(
        "decrypt_file writes UNENCRYPTED data to disk. If that is really intended, pass " *
        "i_understand_plaintext=true (and delete the file when done). To use the data in Julia, " *
        "use load_encrypted instead."))
    check_new_target(dst, src, overwrite)
    is_sjld2_file(dst) && throw(ArgumentError("refusing to replace the encrypted file $dst with plaintext"))
    with_decrypted(src; key) do plain
        validate_jld2(plain, "the decrypted content of $src")
        atomic_write(dst, plain; overwrite = true)
    end
    @warn "sJLD2: wrote UNENCRYPTED data to $(abspath(dst)). Delete it when done (sJLD2.shred_file)."
    return abspath(dst)
end

"""
    verify_file(path; key=nothing) -> true

Fully decrypt and authenticate `path` in memory, check that the content is a valid JLD2 file,
and discard it. Returns `true` or throws ([`DecryptionError`](@ref), [`FormatError`](@ref),
[`KeyMismatchError`](@ref), …). Needs the key (prompts if it is not unlocked).
"""
function verify_file(path::AbstractString; key = nothing)
    with_decrypted(path; key) do plain
        validate_jld2(plain, "the decrypted content of $path")
    end
    return true
end

"""
    file_info(path) -> NamedTuple

Header information of an sJLD2 file, without a key and without decrypting:
`(path, format_version, algorithm, key_label, key_id, key_unlocked, created, chunk_size,
file_size, plaintext_size)`. `key_unlocked` means the key is in this session's key ring, so
[`load_encrypted`](@ref) will not prompt. The header is only authenticated on decryption
([`verify_file`](@ref)); `plaintext_size` is `nothing` if the file length is impossible for
its chunk layout. A file cut short *inside* its last chunk still has a plausible length —
only [`verify_file`](@ref) detects that.
"""
function file_info(path::AbstractString)
    isfile(path) || throw(ArgumentError("no such file: $path"))
    bytes = open(io -> read(io, 14 + MAX_HEADER_LEN), path)
    hdr, plen = decode_header(bytes)
    fsize = filesize(path)
    psize = try
        last(chunk_layout(fsize - plen, Int(hdr.chunk_size), chunk_abytes(hdr.alg)))
    catch e
        e isa DecryptionError || rethrow()
        nothing
    end
    return (path = abspath(path), format_version = Int(FORMAT_VERSION), algorithm = algorithm(hdr),
            key_label = hdr.key_label, key_id = hdr.key_id, key_unlocked = cached(hdr.key_id) !== nothing,
            created = Dates.unix2datetime(hdr.created), chunk_size = Int(hdr.chunk_size),
            file_size = fsize, plaintext_size = psize)
end
