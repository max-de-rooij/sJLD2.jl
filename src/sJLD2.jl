"""
    sJLD2

Encrypted JLD2 files for sensitive data. See `DESIGN.md`.

```julia
using sJLD2
new_keyfile("E:/projectX.sjld2key"; label = "projectX")   # once; then backup_keyfile(...)
set_default_key!("projectX")
save_encrypted("data.sjld2", Dict("x" => x, "meta" => meta))
d = load_encrypted("data.sjld2")          # key found on the USB stick, passphrase prompted once
x = load_encrypted("data.sjld2", "x")
```

Data is serialised with JLD2 in memory and encrypted (XChaCha20-Poly1305); plaintext never
touches the disk. Keys live in passphrase-protected key files (Argon2id), are found on USB
drives or registered locations, and are locked after 30 min idle and at exit. `.sjld2`
files also work with `FileIO.load`/`save`.

An OpenSSL FIPS suite exists but is experimental and fenced off (DESIGN.md §3a).
"""
module sJLD2

include("sodium.jl")
include("errors.jl")
include("openssl.jl")
using .OSSL: FIPSUnavailableError
include("securebytes.jl")
include("format.jl")
include("prefs.jl")
include("keylife.jl")
include("keyfile.jl")
include("stream.jl")
include("fips.jl")              # fenced: experimental, not exported
include("drives.jl")
include("keyring.jl")
include("io.jl")
include("fileio.jl")
include("utils.jl")

export SJLD2Error, FormatError, DecryptionError, WrongPassphraseError, KeyMismatchError,
       AlgorithmUnavailableError, KeyLockedError, FIPSUnavailableError, KeyNotFoundError,
       PassphraseUnavailableError
export KeyID, MasterKey, KeyFile, KeyFileEntry, DataHeader, SecureBytes
# low-level key files and encryption
export create_keyfile, read_keyfile, unlock_keyfile, change_passphrase, wipe!, iswiped, suite
export seal, unseal, read_header, algorithm, algorithms
# key lifetime
export lock_keys!, set_lock_timeout!, lock_timeout, unlocked_keys
# key ring
export new_keyfile, backup_keyfile, unlock_key, list_keys, discover_keyfiles,
       register_keyfile, unregister_keyfile, registered_keyfiles, set_default_key!, default_key
# JLD2-level API
export save_encrypted, load_encrypted
# file utilities
export encrypt_file, decrypt_file, verify_file, file_info

function __init__()
    Sodium.init()
    OSSL.__init_runtime__()
    __init_keylife__()          # registers the lock-at-exit hook
    apply_persisted_lock_timeout!()
    register_fileio()           # .sjld2 for FileIO.load/save
end

end # module sJLD2
