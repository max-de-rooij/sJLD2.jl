# Key ring: session cache, key-file discovery, passphrase prompt. See DESIGN.md §5.
#
# Resolution of a key (label, hex key ID or KeyID):
#   1. session cache — unlocked MasterKeys (dropped automatically once locked/wiped)
#   2. discovery     — registered key files/directories (Preferences), then the root and the
#                      `.sjld2keys/` folder of every removable drive; never recursive; only
#                      key-file headers are parsed
#   3. prompt        — hidden passphrase entry (Base.getpass → SecretBuffer, shredded after
#                      use), up to 3 attempts; every copy of the key file is tried, so a stale
#                      backup with an older passphrase still works

const KEYFILE_EXT = ".sjld2key"
const KEYDIR_NAME = ".sjld2keys"
const MAX_ATTEMPTS = 3

"""
    KeyFileEntry

A discovered key file: its `path` and parsed (still locked) [`KeyFile`](@ref).
"""
struct KeyFileEntry
    path::String
    keyfile::KeyFile
end
Base.show(io::IO, e::KeyFileEntry) = print(io, "KeyFileEntry(\"", e.keyfile.label, "\" @ ", e.path, ")")

# ---- passphrase prompt ---------------------------------------------------------------------

# Tests install a function msg -> SecretBuffer here instead of the terminal prompt.
const _PROMPT = Ref{Any}(nothing)

can_prompt() = isinteractive() || stdin isa Base.TTY

function ask(msg::AbstractString)
    f = _PROMPT[]
    f === nothing || return f(msg)::Base.SecretBuffer
    can_prompt() || throw(PassphraseUnavailableError(
        "a passphrase is needed but this Julia session has no interactive terminal; " *
        "unlock the key from an interactive session first (unlock_key)"))
    return Base.getpass(msg)                 # hidden input, appends ": "
end

# ---- registered locations (Preferences) -----------------------------------------------------

normpath_key(p) = Sys.iswindows() ? lowercase(normpath(abspath(p))) : normpath(abspath(p))

"""
    registered_keyfiles() -> Vector{String}

Key files and directories registered with [`register_keyfile`](@ref) (persisted with
Preferences.jl in the active project).
"""
registered_keyfiles() = String[p for p in pref("keyfile_paths", String[])]

"""
    register_keyfile(path)

Remember a key file, or a directory containing key files, as a place to look for keys.
Use this for key files on drives that are not detected as removable (e.g. USB hard disks,
network shares). Only the path is stored — never a secret.
"""
function register_keyfile(path::AbstractString)
    p = abspath(path)
    ispath(p) || throw(ArgumentError("no such file or directory: $p"))
    isfile(p) && try_read_keyfile(p) === nothing &&
        throw(ArgumentError("not a valid sJLD2 key file: $p"))
    regs = registered_keyfiles()
    any(r -> normpath_key(r) == normpath_key(p), regs) || setpref!("keyfile_paths", push!(regs, p))
    return p
end

"""
    unregister_keyfile(path)

Forget a registered key-file location. The file itself is not touched.
"""
function unregister_keyfile(path::AbstractString)
    k = normpath_key(path)
    setpref!("keyfile_paths", filter(r -> normpath_key(r) != k, registered_keyfiles()))
    return nothing
end

# ---- discovery -------------------------------------------------------------------------------

function try_read_keyfile(path)
    try
        isfile(path) && filesize(path) <= 4096 || return nothing
        return decode_keyfile(read(path))
    catch e
        @debug "sJLD2: skipping unreadable key file" path exception = e
        return nothing
    end
end

function scan_dir!(entries, dir)
    for d in (dir, joinpath(dir, KEYDIR_NAME))
        isdir(d) || continue
        for name in (try readdir(d) catch; String[] end)
            endswith(lowercase(name), KEYFILE_EXT) || continue
            p = joinpath(d, name)
            kf = try_read_keyfile(p)
            kf === nothing || push!(entries, KeyFileEntry(p, kf))
        end
    end
end

"""
    discover_keyfiles() -> Vector{KeyFileEntry}

All key files currently reachable: registered locations first, then removable drives
(root and `.sjld2keys/`). Only headers are read; nothing is decrypted.
"""
function discover_keyfiles()
    entries = KeyFileEntry[]
    with_quiet_drive_errors() do
        for p in registered_keyfiles()
            if isfile(p)
                kf = try_read_keyfile(p)
                kf === nothing || push!(entries, KeyFileEntry(p, kf))
            elseif isdir(p)
                scan_dir!(entries, p)
            end
        end
        for root in removable_roots()
            scan_dir!(entries, root)
        end
    end
    seen = Set{String}()
    return filter(e -> !(normpath_key(e.path) in seen) && (push!(seen, normpath_key(e.path)); true), entries)
end

searched_locations() = vcat(registered_keyfiles(), removable_roots())

on_removable(path) = any(r -> startswith(normpath_key(path), normpath_key(r)), removable_roots())

# ---- session cache ---------------------------------------------------------------------------

const RING_LOCK = ReentrantLock()
const CACHE = Dict{KeyID,MasterKey}()

function cached(id::KeyID)
    lock(RING_LOCK) do
        k = get(CACHE, id, nothing)
        if k !== nothing && iswiped(k)
            delete!(CACHE, id)
            return nothing
        end
        return k
    end
end

cached_keys() = lock(RING_LOCK) do
    filter!(kv -> !iswiped(kv.second), CACHE)
    collect(values(CACHE))
end

function cache!(k::MasterKey)
    lock(RING_LOCK) do
        existing = get(CACHE, k.id, nothing)
        if existing !== nothing && !iswiped(existing) && existing !== k
            wipe!(k)                      # lost a race with another task: keep one copy
            return existing
        end
        CACHE[k.id] = k
        return k
    end
end

# ---- resolution ------------------------------------------------------------------------------

const HEX_ID = r"^[0-9a-fA-F]{32}$"

describe(q::KeyID) = "key ID " * string(q)
describe(q::AbstractString) = occursin(HEX_ID, q) ? "key ID " * lowercase(q) : "key \"" * q * "\""

# -> KeyID, given a label/ID and (lazily) the discovered entries
resolve_id(q::KeyID, _entries) = q
function resolve_id(q::AbstractString, entries)
    occursin(HEX_ID, q) && return KeyID(lowercase(q))
    ids = unique(vcat([e.keyfile.key_id for e in entries() if e.keyfile.label == q],
                      [k.id for k in cached_keys() if k.label == q]))
    isempty(ids) && throw(KeyNotFoundError(describe(q), searched_locations()))
    length(ids) > 1 && throw(ArgumentError("label \"$q\" matches $(length(ids)) different keys " *
        "($(join(string.(ids), ", "))); pass the key ID instead"))
    return only(ids)
end

"""
    unlock_key(label_or_id) -> MasterKey

Return the unlocked master key, from the session cache if possible; otherwise find its key
file (registered locations, removable drives) and ask for the passphrase (hidden input,
up to $MAX_ATTEMPTS attempts). The key stays cached until [`lock_keys!`](@ref), the idle
timeout or exit. `label_or_id` is a label, a 32-hex-digit key ID or a [`KeyID`](@ref).
"""
function unlock_key(q::Union{AbstractString,KeyID})
    # fast path: cached, without touching the disk
    if q isa KeyID || occursin(HEX_ID, q)
        k = cached(q isa KeyID ? q : KeyID(lowercase(q)))
        k === nothing || return k
    else
        hits = [k for k in cached_keys() if k.label == q]
        length(hits) == 1 && return only(hits)
    end
    found = Ref{Union{Nothing,Vector{KeyFileEntry}}}(nothing)
    entries() = (found[] === nothing && (found[] = discover_keyfiles()); found[])
    id = resolve_id(q, entries)
    k = cached(id)
    k === nothing || return k
    copies = [e for e in entries() if e.keyfile.key_id == id]
    isempty(copies) && throw(KeyNotFoundError(describe(q), searched_locations()))
    # distinct wrappings (a backup may still use an older passphrase)
    wrappings = unique(e -> e.keyfile.kdf_salt, copies)
    label = first(copies).keyfile.label
    for attempt in 1:MAX_ATTEMPTS
        pw = ask("Passphrase for sJLD2 key \"$label\"")
        try
            for e in wrappings
                try
                    return cache!(unlock_keyfile(e.keyfile, pw))
                catch err
                    err isa WrongPassphraseError || rethrow()
                end
            end
        finally
            Base.shred!(pw)
        end
        attempt < MAX_ATTEMPTS && @warn "sJLD2: wrong passphrase for key \"$label\" (attempt $attempt of $MAX_ATTEMPTS)"
    end
    throw(WrongPassphraseError(label))
end

"""
    list_keys() -> Vector{NamedTuple}

Every key that is unlocked in this session or reachable as a key file, with
`(label, id, suite, unlocked, default, paths)`. Does not unlock anything.
"""
function list_keys()
    entries = discover_keyfiles()
    unlocked = Dict(k.id => k for k in cached_keys())
    dflt = pref("default_key", nothing)
    ids = unique(vcat([e.keyfile.key_id for e in entries], collect(keys(unlocked))))
    rows = map(ids) do id
        es = [e for e in entries if e.keyfile.key_id == id]
        label = isempty(es) ? unlocked[id].label : first(es).keyfile.label
        st = isempty(es) ? SUITE_NAMES[unlocked[id].suite] : suite(first(es).keyfile)
        (label = label, id = id, suite = st, unlocked = haskey(unlocked, id),
         default = dflt !== nothing && (dflt == label || lowercase(dflt) == string(id)),
         paths = [e.path for e in es])
    end
    return sort(rows; by = r -> (r.label, string(r.id)))
end

# ---- default key -----------------------------------------------------------------------------

"""
    set_default_key!(label_or_id)
    set_default_key!(nothing)

Persist (Preferences.jl) which key to use when none is given. Only the label/ID is stored.
"""
function set_default_key!(q::Union{AbstractString,KeyID,Nothing})
    if q === nothing
        delpref!("default_key")
    else
        s = q isa KeyID ? string(q) : String(q)
        isempty(s) && throw(ArgumentError("empty key label"))
        setpref!("default_key", s)
    end
    return q
end

"""
    default_key() -> MasterKey

The key set with [`set_default_key!`](@ref), unlocked via [`unlock_key`](@ref).
"""
function default_key()
    q = pref("default_key", nothing)
    q === nothing && throw(ArgumentError("no default key set; pass key=... or call set_default_key!(label)"))
    return unlock_key(q)
end

# ---- interactive key management ----------------------------------------------------------------

function ask_new_passphrase(label)
    pw1 = ask("New passphrase for sJLD2 key \"$label\" (at least $MIN_PASSPHRASE_BYTES characters)")
    pw2 = ask("Repeat the new passphrase")
    if pw1 != pw2
        Base.shred!(pw1); Base.shred!(pw2)
        throw(PassphraseUnavailableError("the passphrases do not match; nothing was changed"))
    end
    Base.shred!(pw2)
    return pw1
end

"""
    new_keyfile(path; label, suite=:sodium, kdf=:moderate) -> MasterKey

Create a new key file at `path` (e.g. on a USB stick: `"E:/projectX.sjld2key"`), asking for
the passphrase twice (hidden input). The new key is cached (unlocked) for this session. If
`path` is not on a removable drive it is registered with [`register_keyfile`](@ref).

Make a backup right away with [`backup_keyfile`](@ref): losing every copy of the key file
(or the passphrase) makes the data unrecoverable.
"""
function new_keyfile(path::AbstractString; label::AbstractString, suite::Symbol = :sodium, kdf = :moderate)
    ispath(path) && throw(ArgumentError("refusing to overwrite existing file: $path"))
    validate_label(label)
    endswith(lowercase(path), KEYFILE_EXT) ||
        throw(ArgumentError("key files must have the extension $KEYFILE_EXT so they can be discovered"))
    pw = ask_new_passphrase(label)
    k = try
        create_keyfile(path, label, pw; suite, kdf)
    finally
        Base.shred!(pw)
    end
    k = cache!(k)
    on_removable(path) || register_keyfile(path)
    @info """sJLD2: created key "$label" ($(string(k.id))) at $(abspath(path)).
             Make a backup on a second medium now, and store it separately:
                 backup_keyfile("$label", "<folder on another drive>")
             Without a key file AND its passphrase, data encrypted with this key cannot be recovered."""
    return k
end

function keyfile_copies(q)
    entries = discover_keyfiles()
    id = resolve_id(q, () -> entries)
    copies = [e for e in entries if e.keyfile.key_id == id]
    isempty(copies) && throw(KeyNotFoundError(describe(q), searched_locations()))
    return copies
end

"""
    backup_keyfile(label_or_id, dir) -> String

Copy the key file to `dir` (e.g. a second USB stick, kept in a different place). The copy is
written atomically and verified byte-for-byte. No passphrase is needed — the copy is just as
protected as the original. Returns the path of the copy.
"""
function backup_keyfile(q::Union{AbstractString,KeyID}, dir::AbstractString)
    isdir(dir) || throw(ArgumentError("not a directory: $dir"))
    src = first(keyfile_copies(q)).path
    dst = joinpath(abspath(dir), basename(src))
    normpath_key(dst) == normpath_key(src) && throw(ArgumentError("backup directory is the key file's own directory"))
    bytes = read(src)
    atomic_write(dst, bytes; overwrite = false)
    read(dst) == bytes || error("backup verification failed for $dst")
    @info "sJLD2: backed up key file to $dst — store this medium separately from the original."
    return dst
end

"""
    change_passphrase(label_or_id_or_path; kdf=nothing)

Interactive passphrase change: asks for the current passphrase and the new one (twice).
Only the chosen key-file copy is rewritten; other copies (backups) keep the old passphrase
and are listed in a warning.
"""
function change_passphrase(q::Union{AbstractString,KeyID}; kdf = nothing)
    path = q isa AbstractString && isfile(q) ? abspath(q) : first(keyfile_copies(q)).path
    kf = read_keyfile(path)
    old = ask("Current passphrase for sJLD2 key \"$(kf.label)\"")
    new = try
        ask_new_passphrase(kf.label)
    catch
        Base.shred!(old)
        rethrow()
    end
    try
        change_passphrase(path, old, new; kdf)
    finally
        Base.shred!(old); Base.shred!(new)
    end
    others = [e.path for e in discover_keyfiles()
              if e.keyfile.key_id == kf.key_id && normpath_key(e.path) != normpath_key(path)]
    isempty(others) || @warn "sJLD2: other copies of key \"$(kf.label)\" still use the OLD passphrase: " *
        join(others, ", ") * ". Replace them with a fresh backup_keyfile, or change them too."
    @info "sJLD2: passphrase changed for $path"
    return nothing
end
