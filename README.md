# sJLD2.jl — Encrypted JLD2 files

Store sensitive research data (personal, medical, confidential) in encrypted
[JLD2](https://github.com/JuliaIO/JLD2.jl) files. Data is serialised and encrypted **in
memory**, so plaintext never touches the disk. Keys live in passphrase-protected key files
on a USB stick, so no password ever appears in your code.

```julia
using sJLD2
save_encrypted("participants.sjld2", Dict("table" => df, "notes" => notes))
d = load_encrypted("participants.sjld2")   # finds the key on your USB stick, asks for the passphrase
```

> **Status:** pre-release (v0.1). Tested on Windows with Julia 1.13; CI is configured for
> Windows, macOS and Linux with Julia 1.10 and the latest release.
> Design and security rationale: [DESIGN.md](DESIGN.md).

## Installation

The package isn't registered yet. Install it from its repository or a local path:

```julia
using Pkg
Pkg.add(url = "<repository URL>")      # or: Pkg.develop(path = "path/to/sJLD2.jl")
```

Julia 1.10 or newer. All cryptography comes from [libsodium](https://doc.libsodium.org/),
installed automatically.

## Getting started

### 1. Create a key, once per project

Plug in a USB stick and run, in an interactive Julia session:

```julia
using sJLD2
new_keyfile("E:/projectX.sjld2key"; label = "projectX")   # asks for a passphrase twice
```

Choose a passphrase of at least 12 characters; a few random words work well. The key file
is useless without the passphrase, and the passphrase is useless without the key file.

### 2. Make a backup, immediately

```julia
backup_keyfile("projectX", "F:/")        # e.g. a second USB stick, stored somewhere else
```

**If you lose every copy of the key file, or forget the passphrase, the data cannot be
recovered.** Nobody can recover it, including the package authors. See [Recovery](#recovery).

### 3. Save and load

```julia
set_default_key!("projectX")             # remembered for this project (Preferences.jl)

save_encrypted("data.sjld2", Dict("x" => x, "meta/site" => "A"))   # "a/b" creates JLD2 groups
save_encrypted("data.sjld2", "x" => x, :y => y)                    # pairs work too

d = load_encrypted("data.sjld2")         # Dict{String,Any}
x = load_encrypted("data.sjld2", "x")    # one dataset
x, y = load_encrypted("data.sjld2", "x", "y")
```

When loading, sJLD2 reads the key ID from the file and looks for the key in this order:

1. Keys already unlocked in this session.
2. Key files on USB sticks: the drive root or a `.sjld2keys/` folder on it.
3. Locations you registered with `register_keyfile`.

If the key isn't unlocked yet, sJLD2 asks for the passphrase. You get three attempts. You
can also pass a key explicitly: `key = "projectX"`, a key ID, or a key returned by
`unlock_key`.

### 4. Lock when you are done

Keys are wiped from memory:

- automatically after **30 minutes** without use;
- when Julia exits;
- right away with `lock_keys!()`.

```julia
set_lock_timeout!(10; persist = true)    # change the idle timeout (minutes); `nothing` disables it
```

## Everyday reference

| Task | Command |
|---|---|
| Unlock a key now (asks for the passphrase) | `unlock_key("projectX")` |
| See keys found and unlocked | `list_keys()` |
| Key file on a USB *hard disk*, network share or other fixed drive | `register_keyfile("D:/keys")` (a file or a folder) |
| Change a passphrase | `change_passphrase("projectX")` (then refresh your backups) |
| Inspect a file without the key | `file_info("data.sjld2")` |
| Check a file is intact | `verify_file("data.sjld2")` |
| Encrypt an existing `.jld2` | `encrypt_file("old.jld2"; remove_source = true)` |
| Export to plain `.jld2` (writes plaintext!) | `decrypt_file("data.sjld2"; i_understand_plaintext = true)` |
| Use with FileIO | `using FileIO; save("d.sjld2", "x", x; key = "projectX"); load("d.sjld2")` |

Notes:

- **Overwrite protection.** `save_encrypted` only replaces an existing file if that file is
  already an sJLD2 file. It never overwrites your plain `.jld2` original.
- **`encrypt_file(...; remove_source = true)` deletes the original only after checking the
  encrypted copy.** Deletion overwrites the file with zeros first. That is *best effort*: on
  SSDs, in cloud-synced folders (OneDrive, Dropbox) and in backups, copies of the original
  may survive. Prefer never writing plaintext to disk in the first place.
- **Batch jobs.** A non-interactive session can't ask for a passphrase and fails with
  `PassphraseUnavailableError`. Unlock keys in an interactive session.
- **Settings** (registered paths, default key, timeout) are stored in your project's
  `LocalPreferences.toml`. Paths only, never secrets. Don't commit that file; the provided
  `.gitignore` excludes it.

## What it protects, and what it doesn't

**Protected:**

- Someone who obtains your `.sjld2` files (lost laptop, misplaced USB drive, backup, shared
  drive) learns nothing about their contents, including dataset names, apart from the
  approximate size.
- Any modification, truncation or swapping of files is detected; loading fails instead of
  returning wrong data.
- A key file on its own is protected by the passphrase. Argon2id makes guessing it slow and
  expensive.
- No secrets in scripts, notebooks, git history or REPL history.

**Not protected:**

- Malware or another person with access to your *running, unlocked* session, including
  keyloggers.
- Data you have loaded. Julia objects live in ordinary memory and can end up in swap,
  hibernation or crash-dump files. **Use full-disk encryption (BitLocker, FileVault, LUKS)
  as well.**
- Plaintext you write yourself, for example with `decrypt_file` or by exporting CSVs.
- Lost keys or forgotten passphrases. That is by design, so plan for recovery.

## Recovery

Before you store real data:

1. Keep **at least two copies of the key file** on separate media, in separate places, for
   example your own stick and one with your PI or in a safe (`backup_keyfile`).
2. Record the **passphrase** according to your institution's data-management plan, for
   example in a sealed envelope or an institutional password manager.
3. Write down where both are kept in your data-management or ethics documentation.

After `change_passphrase`, older backups still open with the *old* passphrase. sJLD2 warns
about this. Replace those backups, or keep a record of both passphrases.

## For your data-management plan

You can adapt this text:

> Research data are stored in files encrypted with sJLD2.jl. Each file is encrypted with
> XChaCha20-Poly1305 authenticated encryption (libsodium) under a per-file 256-bit key derived
> from a project master key. The master key is stored only in key files protected by a
> passphrase through Argon2id (256 MiB, 3 passes), kept on removable media, with a backup
> copy stored separately. Data are encrypted and decrypted in memory only, so unencrypted
> data are never written to disk. Unlocked keys are erased from memory after 30 minutes of
> inactivity and when the program exits. Workstations additionally use full-disk
> encryption.

The details are in [DESIGN.md](DESIGN.md) §2–§4 (threat model, key hierarchy, file
formats). A FIPS 140 mode (OpenSSL FIPS provider) exists but is **experimental and disabled**.
It isn't needed unless your organisation requires FIPS 140 validated cryptography (see
DESIGN.md §3a).

## Development

```julia
using Pkg; Pkg.test("sJLD2")
```

The test suite covers tampering of every header bit, truncation and reordering, wrong keys
and passphrases, key locking under concurrent use, the key ring with simulated USB drives,
and in-memory handling of plaintext. `test/fixtures/` holds files in the v1 format that must
keep decrypting, which guards against accidental format changes. The fixtures use a
published passphrase and protect nothing.
