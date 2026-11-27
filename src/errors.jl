abstract type SJLD2Error <: Exception end

"""
    FormatError(msg)

The bytes are not a valid sJLD2 data file or key file (wrong magic, unsupported version,
malformed or implausible header).
"""
struct FormatError <: SJLD2Error
    msg::String
end
Base.showerror(io::IO, e::FormatError) = print(io, "sJLD2 FormatError: ", e.msg)

"""
    DecryptionError(msg)

Authenticated decryption failed: the file was modified, truncated, extended or is corrupted,
or it was encrypted with a different key that happens to carry the same key ID.
No partial plaintext is ever returned.
"""
struct DecryptionError <: SJLD2Error
    msg::String
end
Base.showerror(io::IO, e::DecryptionError) = print(io, "sJLD2 DecryptionError: ", e.msg)

"""
    WrongPassphraseError(label)

The key file could not be unlocked: wrong passphrase, or the key file is damaged.
"""
struct WrongPassphraseError <: SJLD2Error
    label::String
end
Base.showerror(io::IO, e::WrongPassphraseError) =
    print(io, "sJLD2 WrongPassphraseError: could not unlock key \"", e.label,
          "\" — wrong passphrase, or the key file is damaged")

"""
    KeyMismatchError(file_label, file_id, key_label, key_id)

The data file was encrypted with a different key than the one supplied.
"""
struct KeyMismatchError <: SJLD2Error
    file_label::String
    file_id::String
    key_label::String
    key_id::String
end
Base.showerror(io::IO, e::KeyMismatchError) =
    print(io, "sJLD2 KeyMismatchError: file needs key \"", e.file_label, "\" (", e.file_id,
          ") but key \"", e.key_label, "\" (", e.key_id, ") was supplied")

"""
    AlgorithmUnavailableError(alg)

The requested algorithm is not supported on this CPU (AES-256-GCM in libsodium requires
hardware AES support).
"""
struct AlgorithmUnavailableError <: SJLD2Error
    alg::Symbol
end
Base.showerror(io::IO, e::AlgorithmUnavailableError) =
    print(io, "sJLD2 AlgorithmUnavailableError: ", e.alg,
          " is not available on this CPU (libsodium AES-256-GCM needs hardware AES support); ",
          "use :xchacha20poly1305 instead")

"""
    KeyLockedError()

The key was locked — by [`lock_keys!`](@ref), the idle timeout, or wiping — and its secret
is gone from memory. Unlock the key file again.
"""
struct KeyLockedError <: SJLD2Error end
Base.showerror(io::IO, ::KeyLockedError) =
    print(io, "sJLD2 KeyLockedError: the key has been locked (lock_keys!, idle timeout or wipe!); unlock it again")

"""
    KeyNotFoundError(query, searched)

No key file for `query` (a label or key ID) was found. `searched` lists the places looked in.
Insert the USB drive holding the key file, or register its location with
[`register_keyfile`](@ref).
"""
struct KeyNotFoundError <: SJLD2Error
    query::String
    searched::Vector{String}
end
function Base.showerror(io::IO, e::KeyNotFoundError)
    print(io, "sJLD2 KeyNotFoundError: no key file found for ", e.query, ". ")
    if isempty(e.searched)
        print(io, "No removable drives or registered key-file locations were available.")
    else
        print(io, "Searched: ", join(e.searched, ", "), ".")
    end
    print(io, " Insert the USB drive with the key file, or use register_keyfile(path).")
end

"""
    PassphraseUnavailableError(msg)

A passphrase was needed but cannot be asked for (no interactive terminal), or the entries
did not match.
"""
struct PassphraseUnavailableError <: SJLD2Error
    msg::String
end
Base.showerror(io::IO, e::PassphraseUnavailableError) = print(io, "sJLD2 PassphraseUnavailableError: ", e.msg)
