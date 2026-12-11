# sJLD2.jl — Design

Encrypted JLD2 files for storing and handling sensitive research data.

Status: **draft**. Milestones 0–4 are done: crypto core, key locking, key ring, `save_encrypted`/`load_encrypted` with FileIO, and the utilities, README and CI configuration. CI currently targets Ubuntu with Julia 1.10 and the latest release. The FIPS suite is **fenced off: experimental, ongoing work** (§3a).

## 1. Requirements

| Topic | Decision |
|---|---|
| Threats in scope | Data at rest (lost or stolen laptop, USB drive, backup or network share); GDPR and ethics-board compliance |
| Users | A single user, possibly on several machines; no sharing in v1 |
| Granularity | Whole-file encryption: the entire JLD2 file, including its structure and dataset names, is encrypted |
| File size | Up to about 1 GB; decrypting fully into memory is acceptable |
| Plaintext on disk | **Never.** The package serializes and deserializes JLD2 through an in-memory buffer |
| Crypto backend | libsodium via `libsodium_jll`. (An OpenSSL FIPS suite exists but is fenced off as ongoing work; FIPS is not an organisational requirement, §3a) |
| Keys | A passphrase-wrapped key file on a USB drive, auto-detected; no secrets in code |
| API | Dict-style `save_encrypted`/`load_encrypted`, FileIO integration, command-style utilities |
| Hygiene | Keys in locked, guarded memory; buffers zeroed after use; passphrases read from a hidden prompt; keys locked after 30 min idle and at exit (§5a) |

### Non-goals (v1)

- Sharing with others, multiple recipients, public-key encryption
- Lazy or partial reads of large files
- Protection against malware on an unlocked, running machine
- OS keychain or cloud KMS integration

## 2. Threat model

**Protected:**

- An attacker who obtains `.sjld2` files (lost device, misplaced backup, network share) learns nothing about the contents. That includes dataset names, types and sizes, apart from the approximate total size.
- Any modification, truncation or header swap is detected, and the load fails rather than returning corrupted data.
- An attacker who obtains only the USB key file must still brute-force the passphrase, which Argon2id makes expensive.
- Secrets never appear in source code, notebooks, git history or REPL history.

**Not protected:**

- Malware or an attacker with access to the running session while keys are unlocked, including keyloggers.
- Loaded Julia objects (arrays, strings) live on the ordinary GC heap and can reach swap, hibernation files or crash dumps. **Use full-disk encryption (BitLocker or FileVault) as well.**
- Losing *both* the key file and every backup of it, or forgetting the passphrase: the data is then unrecoverable, by design. See §8.

## 3. Key hierarchy

Each key file belongs to one of two **suites**. The suite fixes the passphrase KDF, the key wrapping, the file-key KDF and the data algorithms allowed:

| | suite 1 `:sodium` (default) | suite 2 `:fips` |
|---|---|---|
| Backend | libsodium | OpenSSL 3, FIPS provider (§3a) |
| Passphrase → wrapping key | Argon2id | PBKDF2-HMAC-SHA-256 (SP 800-132) |
| Master-key wrapping | XChaCha20-Poly1305 | AES-256-GCM, module-generated IV |
| RNG for keys, salts, IVs | libsodium `randombytes` | FIPS provider DRBG (`RAND_bytes_ex`) |
| Master key → file key | keyed BLAKE2b-256 | KBKDF counter mode, HMAC-SHA-256 (SP 800-108) |
| Data algorithms | alg 1 `:xchacha20poly1305` (default), alg 2 `:aes256gcm` | alg 3 `:aes256gcm_fips` |

```
passphrase ──KDF(salt)──▶ wrapping key ──AEAD──▶ master key (32 B, random)
                                                   stored wrapped in .sjld2key
master key + alg_id + file_salt (32 B, random per file) ──file-key KDF──▶ file key
file key ──alg 1: secretstream XChaCha20-Poly1305
         ├─alg 2: AES-256-GCM (libsodium), STREAM construction
         └─alg 3: AES-256-GCM (OpenSSL FIPS), module-generated IVs ──▶ .sjld2 contents
```

A key from one suite can't be used with the other suite's algorithms. `seal` refuses, and `unseal` rejects such a file with a `FormatError`. Mixing them would break the compliance chain in either direction.

- **Master key:** one per project, generated with `randombytes_buf`. It exists unwrapped only in secure memory.
- **File key (suite 1):** derived per file as `crypto_generichash(out=32, in="sJLD2 file key v1" || alg_id || file_salt, key=master)`. **Suite 2:** KBKDF with label `"sJLD2 file key v1"` and context `alg_id || file_salt`. Each file therefore has its own key, and no per-file key material has to be stored. Including `alg_id` means a key is never shared between the two algorithms. Known-answer tests cross-check both KDFs, and PBKDF2, against Python's `hashlib`/`hmac`.
- **Data algorithm:** chosen per file with `alg`. The default follows the key's suite. Decryption reads it from the header.

### Algorithm 2: AES-256-GCM

libsodium has no streaming API for AES-GCM, so chunks use the STREAM construction (Hoang, Reyhanitabar, Rogaway & Vizár, 2015; the same one Google Tink uses):

- Chunk `i` (0-based) uses the 12-byte nonce `prefix(7 B, random, in header) ‖ uint32_be(i) ‖ (last ? 0x01 : 0x00)`.
- The counter prevents reordering and dropping chunks. The final flag prevents truncation at a chunk boundary: a truncated file's new last chunk was sealed with flag 0 and fails authentication.
- Nonces never repeat, because every file has its own random key (32-byte salt) and the counter is unique within a file. The random prefix is extra protection.
- libsodium only offers AES-256-GCM when the CPU has hardware AES (AES-NI or the ARMv8 crypto extensions). Otherwise sJLD2 throws `AlgorithmUnavailableError`, and `algorithms()` lists what this machine supports. This matters when moving files: a file encrypted with alg 2 can't be decrypted on a machine without hardware AES.
- **FIPS caveat:** AES-256-GCM is a FIPS-approved *algorithm*, but libsodium is not a FIPS 140-validated *module*, and suite 1 key files use Argon2id and XChaCha20-Poly1305. If a policy requires a validated module end to end, use suite 2 (§3a).
- **Changing the passphrase** re-wraps the master key in the key file only. Data files are untouched.

### 3a. Suite 2 `:fips`: OpenSSL FIPS provider (FENCED: ongoing work)

> **Status: experimental, disabled by default (decision 2026-11-26).** FIPS 140 is not an organisational requirement, so the suite is fenced off rather than finished.
>
> - **What the fence does.** The code stays in the package and in the test suite, so it doesn't rot. Every suite-2 operation goes through `OSSL.state()`, which throws `FIPSUnavailableError` ("experimental and disabled … see DESIGN.md §3a") unless `sJLD2.enable_experimental_fips!()` has been called. Even `configure_fips!(mode=:nonvalidated)` doesn't lift the fence.
> - **What stays usable.** `algorithms()` doesn't list `:aes256gcm_fips`, and `configure_fips!`, `fips_status` and `enable_experimental_fips!` aren't exported. Suite-2 key-file headers can still be parsed, for example by `list_keys`, but they can't be unlocked. Tests verify all of this ("FIPS suite is fenced off by default").
>
> **Open items before un-fencing** (from reading Security Policy #5586, OpenSSL FIPS Provider 3.5.9):
> 1. **PBKDF2 iteration count.** The module's PBKDF2 is CAVP-tested only for 1–10 000 iterations, and the current presets (300k/600k/1.2M) are outside that range. Cap the suite at ≤ 10 000 and require passphrases of at least 20 characters (the policy calls shorter passphrases "usually weak").
> 2. **Approved-service indicators.** Check the `fips-indicator` after PBKDF2, KBKDF and GCM operations, and refuse anything the module marks as non-approved.
> 3. **Smoke test with a real validated provider.** Build OpenSSL 3.5.9 with `enable-fips` (MSVC), run `openssl fipsinstall -pedantic` on the target machine, then check that `configure_fips!` gives `fips_status().validated == true`. Verify that Julia's MinGW-built libcrypto 3.5.8 loads an MSVC-built `fips.dll`; if not, point `OpenSSL_jll` at the self-built libcrypto.
> 4. **Operational environment.** The tested Windows platforms are Windows 10 Pro and Windows Server 2025. Running on Windows 11 needs a compliance sign-off.
> 5. Persist the FIPS configuration with Preferences.jl.
>
> The text below describes the design as implemented.

**Scope.** Every cryptographic operation for suite 2 runs inside an OpenSSL 3 provider: random numbers, PBKDF2, KBKDF and AES-256-GCM. sJLD2 uses a *private* `OSSL_LIB_CTX`, so the FIPS configuration doesn't change OpenSSL behaviour for the rest of the Julia process. Julia's package manager, libcurl and libgit2 are unaffected. libsodium is still used for secure memory (`sodium_malloc`, `mprotect`, `memzero`), which is memory management, not cryptography.

**Modes** (`configure_fips!`):

- `:validated` (default): the context loads an OpenSSL configuration that activates a FIPS provider. sJLD2 then checks that:
  - the `fips` provider is available;
  - its `status` parameter is 1, meaning its power-on self-tests passed;
  - the default properties are set to `fips=yes`.

  All algorithms are fetched with `fips=yes`. If any check fails, every suite-2 operation throws `FIPSUnavailableError`. **There is no silent fallback.** The libsodium suite keeps working.
- `:nonvalidated`: OpenSSL's *default* provider, with the same algorithms, code paths and file format. It warns once. It is meant only for tests, CI, and recovering suite-2 files on a machine without the FIPS module, for example after a hardware change. It can only be enabled with an explicit `configure_fips!(mode=:nonvalidated)`, never through an environment variable, so a compliance downgrade can't happen by accident.

**GCM IV generation (FIPS 140-3 IG C.H).** sJLD2 never supplies an encryption IV. It initialises AES-GCM without one, so the provider generates a 96-bit IV from its own DRBG (IG C.H scenario 2). sJLD2 reads the IV back with `EVP_CIPHER_CTX_get_updated_iv` for storage, and checks the provider's `iv-generated` indicator after every encryption. It refuses to continue if that indicator isn't set. Random 96-bit IVs are limited to 2³² encryptions per key. Each file has its own key, and a file with 2³² chunks would be 4 PiB at 1 MiB chunks, so the limit is unreachable.

**Configuration.** You supply an OpenSSL config file that activates the validated provider, following OpenSSL's `fips_module(7)`, for example:

```
config_diagnostics = 1
openssl_conf = openssl_init
.include /path/to/fipsmodule.cnf          # from: openssl fipsinstall -module …/fips.so -out fipsmodule.cnf

[openssl_init]
providers = provider_sect
alg_section = algorithm_sect

[provider_sect]
fips = fips_sect
base = base_sect

[base_sect]
activate = 1

[algorithm_sect]
default_properties = fips=yes
```

Pass it with `configure_fips!(config=path, module_dir=dir_containing_fips_module)`, or set the environment variables `SJLD2_OPENSSL_CONF` and `SJLD2_OPENSSL_MODULES`. Persisting this with Preferences.jl is planned for milestone 2. On Windows, use forward slashes in the config file.

**Which provider?** Validation belongs to a specific provider *build*, made from a validated source version according to its Security Policy, not to OpenSSL in general. Julia's bundled OpenSSL 3.5 and Git-for-Windows' OpenSSL 3.2 include **no** FIPS provider. Get one through your institution: a vendor build, an OS distribution in FIPS mode (RHEL, Ubuntu Pro), or an OpenSSL 3.0.x/3.1.x FIPS provider built per its Security Policy. OpenSSL supports loading an older validated FIPS provider into a newer libcrypto. `fips_status()` reports the provider name and version that are actually loaded; record these in your data-management documentation.

**Not yet verified with a real validated module.** The suite-2 code paths are tested only against OpenSSL's default provider, because no FIPS provider is available on the development machine. The validated-mode *failure* paths are tested: no configuration, a missing file, and a config that doesn't activate FIPS. A smoke test on a machine with the validated provider is still outstanding (§11).

## 4. File formats

All integers are little-endian. Every format carries a version number, so later versions can add fields without breaking existing files.

### 4.1 Data file `.sjld2`

```
offset  size  field
0       8     magic            "sJLD2\0D\0"
8       2     format_version   1
10      4     header_len       length of the header block below
14      n     header block
              ├─ alg_id          u8   1 = XChaCha20-Poly1305 secretstream, 2 = AES-256-GCM STREAM,
│                       3 = AES-256-GCM (OpenSSL FIPS), module-generated IVs
              ├─ key_id          16 B random identifier of the master key
              ├─ label_len u8 + key_label (UTF-8, ≤ 255 B)   informational only
              ├─ file_salt       32 B
              ├─ sh_len u8 + stream_header   alg 1: 24 B secretstream header
              │                              alg 2: 7 B random nonce prefix
│                              alg 3: empty (sh_len = 0)
              ├─ chunk_size      u32  plaintext bytes per chunk (default 1 MiB, 4 KiB–64 MiB)
              └─ created_unix    i64
14+n    ...   chunks: each is chunk_size + A ciphertext bytes (A = 17 for alg 1, 16 for alg 2,
28 for alg 3, laid out as iv(12) ‖ ciphertext ‖ tag(16));
              the last chunk may be shorter. An empty plaintext gives one chunk of A bytes.
```

- Bytes 0 to 14+n (magic, version and header) are the **associated data of every chunk**. Changing any of them causes decryption to fail.
- Alg 1: non-final chunks carry `TAG_MESSAGE` and the last carries `TAG_FINAL`. Any other tag sequence is rejected. Alg 2 uses the final flag in the nonce (see §3).
- Alg 3: the IV comes from the module, so a chunk's position is bound through the **associated data**: `header ‖ uint64_be(chunk index) ‖ final flag (0x00 or 0x01)`. Reordered, dropped or cut-off chunks fail authentication, as with STREAM.
- The chunk count is computed from the file length. A length that can't occur, truncation, or trailing bytes all lead to `DecryptionError`.
- Decryption writes into a buffer allocated once at its exact size. On any failure, that buffer is zeroed before the error is thrown, so partial plaintext is never returned.
- Header parsing enforces limits (header ≤ 1024 B, known alg, exact stream-header length, chunk size bounds) before anything is allocated.
- The plaintext is a complete JLD2 file image.

### 4.2 Key file `.sjld2key`

```
magic            8 B   "sJLD2\0K\0"
format_version   u16   1
key_id           16 B
label_len u8 + label
created_unix     i64
suite            u8    1 = :sodium, 2 = :fips
── suite 1 ─────────────────────────────────────────────
opslimit         u64   Argon2id
memlimit         u64
kdf_salt         16 B
nonce            24 B  XChaCha20-Poly1305
wrapped_key      48 B  (32 B master key + 16 B Poly1305 tag)
── suite 2 ─────────────────────────────────────────────
iterations       u64   PBKDF2-HMAC-SHA-256
kdf_salt         32 B  (from the FIPS DRBG)
iv               12 B  AES-256-GCM, generated by the FIPS module
wrapped_key      48 B  (32 B master key + 16 B GCM tag)
```

- Suite 1: all fields before `wrapped_key` are the AEAD additional data. The suite-1 layout is byte-identical to the original `kdf_id = 1` layout, so existing key files remain valid; the unchanged fixtures prove it.
- Suite 2: all fields before `iv` are the additional data. The IV can't be included because the module generates it during encryption, but GCM authenticates it implicitly.
- Suite 2 PBKDF2 presets: `:interactive` 300 000, `:moderate` (default) 600 000 (the OWASP 2023 recommendation), `:sensitive` 1 200 000 iterations. On read, the count must be between 1 000 (the SP 800-132 floor, which OpenSSL also enforces) and 50 000 000. Measured: `:interactive` takes 0.17 s on the development machine.
- Suite 1 KDF cost presets are `:interactive` (2, 64 MiB), `:moderate` (default; 3, 256 MiB, about 0.35 s measured) and `:sensitive` (4, 1 GiB). The cost is stored per file so it can be raised later with `change_passphrase(...; kdf=...)`. Anything weaker than `:interactive` is refused.
- When reading, opslimit must be ≤ 64 and memlimit ≤ 4 GiB, so a crafted key file can't make the machine hang or run out of memory.
- New passphrases must be at least 12 bytes long.
- The master key is decrypted directly into secure memory; it never exists on the GC heap.

## 5. Key resolution (key ring)

Implemented in `src/keyring.jl`, `src/drives.jl` and `src/prefs.jl` (milestone 2).

`unlock_key(label_or_id)` accepts a label, a 32-hex-digit key ID or a `KeyID`. `load_encrypted` will use the same function with the key ID from the file header. Resolution order:

1. **Session cache:** master keys already unlocked in this session. This check never touches the disk. A locked (wiped) key drops out of the cache automatically.
2. **Key-file discovery** (`discover_keyfiles()`): registered locations first, then removable drives.
   - **Registered locations** come from `register_keyfile(path)`: a single key file or a directory. They are persisted with Preferences.jl in the active project's `LocalPreferences.toml` (paths only, never secrets).
   - **Removable drives:** in each drive's root and its `.sjld2keys/` folder, sJLD2 looks for `*.sjld2key` files. The search is never recursive. Only headers are parsed; files that aren't valid key files are skipped silently.
     - Windows: drive letters where `GetDriveTypeW == DRIVE_REMOVABLE` and media is present. "No disk in drive" dialogs are suppressed while probing (`SetThreadErrorMode`). USB hard disks and SSDs usually report `DRIVE_FIXED`, so register those.
     - macOS: `/Volumes/*`, skipping symlinks (the boot volume).
     - Linux: `/media/$USER/*`, `/run/media/$USER/*` and `/media/*`.
3. **Passphrase prompt:** `Base.getpass` shows hidden input and returns a `SecretBuffer`, which is shredded in a `finally` block.
   - Up to **3 attempts**, with a warning after each wrong one.
   - Each attempt is tried against **every distinct copy** of the key file, so a backup still protected by an older passphrase also works.
   - Without an interactive terminal (a batch job), `PassphraseUnavailableError` is raised immediately instead of hanging.

Errors:
- `KeyNotFoundError` names the key and every location searched, and suggests inserting the USB drive or calling `register_keyfile`. There is never a fallback to a weaker mode.
- A label shared by several different keys raises an error that lists their key IDs; pass the ID instead.

Race safety: if two tasks unlock the same key at the same time, one copy is kept and the other is wiped.

Cache control: see §5a.

## 5a. Key lifetime: locking, idle timeout, exit

Implemented in `src/keylife.jl`.

- **Registry.** Every `MasterKey` registers its secret on construction: `create_keyfile`, `unlock_keyfile`, and later the key ring. The registry holds only `WeakRef`s, so it never keeps a key alive.
- **`lock_keys!()`** wipes *every* registered key, including keys still held in user variables. Using a key afterwards throws `KeyLockedError`. `unlocked_keys()` lists the labels of keys that are still unlocked.
- **Idle timeout, default 30 minutes.** Change it with `set_lock_timeout!(minutes)`, or disable it with `set_lock_timeout!(nothing)`; changes also apply to keys already unlocked.
  - Each `SecureBytes` records `last_used` at the start and end of every access.
  - A single repeating `Timer` exists only while unlocked keys exist. It checks every timeout/10, clamped between 0.05 s and 30 s, so a key locks at most about 10 % (at most 30 s) after its deadline.
  - The idle check is repeated *after acquiring the key's lock*. A key that is in use, or was used while the check waited, is never wiped mid-operation; a running operation always completes first.
  - Timer errors are logged and never raised to the user.
- **Lock at exit.** `__init__` registers an `atexit` hook that calls `lock_keys!()`. It runs on normal exit, at the end of a script, on `exit(n)`, and when leaving the REPL. The active timer doesn't keep the process alive; the test suite checks this.

Stability evidence:

- The full suite passes on 1, 2 and 4 threads.
- A stress test with 4 tasks, 600 unlock/seal/unseal cycles, a 0.3 s timeout and random `lock_keys!` calls produced 0 unexpected errors and 0 corruptions on both 1 and 4 threads. Each operation either succeeded or raised a clean `KeyLockedError`.
- Mutation checks confirm the tests detect a broken idle re-check and a missing exit hook.

Known limitations:

- **Non-yielding computations.** Julia timers fire only when the scheduler runs, that is during I/O, `sleep`, or while the REPL waits for input. A long computation that never yields delays the idle lock until it yields.
- **Hard kills.** On SIGKILL, a Windows Task Manager kill, closing the console window on Windows, or a power loss, `atexit` doesn't run. The key memory is `mlock`ed, so it wasn't swapped out, and it is released to the OS, which zeroes pages before giving them to another process. It is not explicitly wiped first.
- **Copies inside OpenSSL.** OpenSSL holds temporary copies of keys inside its cipher and KDF contexts during an operation. sJLD2 frees each context right after use, and OpenSSL cleanses key material on free.

## 6. Public API (v1)

```julia
# key management (implemented, milestone 2)
new_keyfile(path; label, kdf=:moderate)   # prompts the passphrase twice; registers path if not on a USB drive
backup_keyfile(label_or_id, dir)          # verified byte-for-byte copy; no passphrase needed
change_passphrase(label_or_id_or_path)    # prompts old + new twice; warns about copies still on the old passphrase
register_keyfile(path); unregister_keyfile(path); registered_keyfiles()
discover_keyfiles()                       # reachable key files (headers only)
list_keys()                               # label, id, suite, unlocked, default, paths
unlock_key(label_or_id)                   # cache → discovery → prompt
set_default_key!(label_or_id | nothing); default_key()
lock_keys!(); unlocked_keys()
set_lock_timeout!(minutes | nothing; persist=false); lock_timeout()

# FIPS backend: FENCED, not exported (§3a)
sJLD2.enable_experimental_fips!(); sJLD2.configure_fips!(...); sJLD2.fips_status()

# data (implemented, milestone 3)
save_encrypted(path, dict::AbstractDict; key=nothing, alg=:xchacha20poly1305, compress=false)  # -> abspath
save_encrypted(path, "name" => value, :name => value, ...; key=nothing, ...)
#   key: MasterKey | label | key ID | nothing (→ default_key(); error if none)
#   names: String or Symbol; "group/name" creates JLD2 groups
load_encrypted(path; key=nothing)              # -> Dict{String,Any}, groups flattened as "group/name"
load_encrypted(path, name; key=nothing)        # -> value (a group name → Dict of its contents)
load_encrypted(path, name1, name2, ...)        # -> Tuple
#   key=nothing: key ID from the file header → session cache → key file → passphrase prompt

# FileIO (implemented): .sjld2 registered at `using sJLD2`, detected by extension or magic bytes
FileIO.save("f.sjld2", Dict("x"=>x); key="projectX")
FileIO.save("f.sjld2", "x", x, "y", y; key=k)           # JLD2-style alternating names/values
FileIO.save("f.sjld2", "x" => x; key=k)
FileIO.load("f.sjld2"); FileIO.load("f.sjld2", "x"); FileIO.load("f.sjld2", "x", "y")

# utilities (implemented, milestone 4; renamed from verify/info to avoid generic-name clashes)
encrypt_file(src, dst=<.sjld2>; key=nothing, alg, remove_source=false, overwrite=false)
decrypt_file(src, dst=<.jld2>; key=nothing, i_understand_plaintext=false, overwrite=false)
verify_file(path; key=nothing)   # full authenticated decryption + JLD2 check, then discard → true or throws
file_info(path)                  # header only, no key: algorithm, key label/ID, key_unlocked, created,
                                 #   chunk size, file size, plaintext size (nothing if the length is impossible)
sJLD2.shred_file(path)           # best-effort overwrite with zeros + delete (not exported)
```

Utility rules:

- `encrypt_file` checks that the source is a valid JLD2 file before encrypting. It refuses sources that are already sJLD2, refuses to write over a source of the same name, and only replaces an existing destination if `overwrite=true` and that destination is an sJLD2 file. With `remove_source=true` it first decrypts the new ciphertext in memory and compares it byte for byte with the original; only then is the source shredded.
- `decrypt_file` refuses unless `i_understand_plaintext=true`. It never replaces an sJLD2 file with plaintext, and warns after writing.
- `shred_file` is **best effort**: it overwrites with zeros, fsyncs and deletes. It is not effective on SSDs (wear levelling), on copy-on-write or journaling file systems, in cloud-synced folders, or against backups and snapshots, as documented.

Rules:

- **Saving needs an explicit key**, either the `key` argument or `set_default_key!`. The package never guesses.
- **The key is resolved before any heavy work**, so a passphrase prompt comes before serialisation and encryption.
- **Atomic writes:** write `.<name>.tmp-<random>` in the same directory, `fsync`, then rename (`MoveFileEx`/`rename(2)`). Existing files are replaced only on success, and no temporary files are left behind; the temporary file contains ciphertext only.
- **Only sJLD2 files are replaced.** If `path` exists and doesn't start with the sJLD2 magic bytes, for example a plain `.jld2`, a text file or a directory, saving refuses and leaves it untouched. This prevents accidentally overwriting the unencrypted original.
- **Whole-file authentication on every load,** even for a single dataset. Tampered, truncated or wrong-key files throw before any object is returned.
- **FileIO:** the format isn't in FileIO's built-in registry, so `using sJLD2` must come before `FileIO.load`/`save` of `.sjld2` files. FileIO wraps errors from sJLD2 in a `CapturedException`; the original error is in `.ex`.
- No `password=` keyword exists anywhere, on purpose.

## 7. Memory hygiene

- `SecureBytes` wraps a `sodium_malloc` allocation, which is locked against swapping, has guard pages, and is set read-only with `sodium_mprotect_noaccess` when idle. It is freed with `sodium_free`, which zeroes it, both on `lock_keys!` and in a finalizer.
- Serialization uses a `Vector{UInt8}` that we own, passed straight to `jldopen`, and zeroed with `sodium_memzero` in `finally` blocks.
- **Writing:** the buffer is pre-sized to 1.5 × `Base.summarysize(data)` + 1 MiB with `sizehint!`, because a reallocation leaves plaintext copies that can't be wiped (see milestone 0 results). If the buffer moves anyway, a debug message is logged. After encryption the *whole reserved capacity* is zeroed, not just the final length, because JLD2 truncates the vector at close and bytes beyond the new length would otherwise survive.
- **Reading:** `unseal` decrypts into a buffer allocated once at its exact size. JLD2 reads it in place (`ByteVectorIO`, no copy), and it is zeroed afterwards, also on error.
- **Groups** are materialised into a `Dict` before the buffer is wiped; a lazy `JLD2.Group` would otherwise point into zeroed memory.
- Passphrases are `SecretBuffer`s, shredded after use.
- Known limitation: the deserialized user objects and JLD2's internal temporaries are not under the package's control (see §2).

## 8. Key recovery

Losing the key or the passphrase means losing the data. The documentation and `new_keyfile` output will prompt the user to:

1. Make a `backup_keyfile` copy on a second medium stored separately (a safe, or with the PI).
2. Record the passphrase according to the institution's data-management plan, for example in a sealed envelope or a password manager.
3. Describe both in the project's data-management or ethics documentation.

## 9. Code layout

```
src/
  sJLD2.jl      module, exports, __init__ (sodium_init, FileIO registration)
  sodium.jl     ccall wrappers on libsodium_jll; constants checked against the library at load
  openssl.jl    OSSL: private OpenSSL 3 context, FIPS provider, DRBG, PBKDF2, KBKDF, AES-GCM (fenced)
  fips.jl       enable_experimental_fips!, configure_fips!, fips_status (fenced, not exported)
  prefs.jl      Preferences.jl wrapper: registered paths, default key, lock timeout
  keylife.jl    key registry, lock_keys!, idle-timeout timer, lock at exit
  drives.jl     removable-drive detection (Windows / macOS / Linux)
  errors.jl     FormatError, DecryptionError, WrongPassphraseError, KeyMismatchError, …
  securebytes.jl SecureBytes (guarded, mlocked, no-access-by-default secret memory)
  format.jl     KeyID, DataHeader, KeyFile, binary encode/decode and validation
  keyfile.jl    MasterKey, create_keyfile, unlock_keyfile, change_passphrase, atomic_write
  stream.jl     seal / unseal (both algorithms), read_header
  keyring.jl    session cache, discovery, prompt, unlock_key, new/backup_keyfile, default key
  io.jl         save_encrypted / load_encrypted
  fileio.jl     fileio_save / fileio_load
  utils.jl      encrypt_file, decrypt_file, verify_file, file_info, shred_file
test/
  runtests.jl   all tests (fake terminal and simulated USB drives for the key ring)
  fixtures/     v1 format-stability files (public passphrase), generate.jl
.github/workflows/CI.yml   Windows / macOS / Linux × Julia 1.10 (min) and latest, 2 threads
.gitignore    excludes Manifest.toml, LocalPreferences.toml (personal paths), *.jld2, and
              *.sjld2 / *.sjld2key except the test fixtures
README.md     user documentation: quick start, reference, threat model, recovery, DMP text
spike/          milestone 0 experiments (not part of the package)
```

Dependencies: `libsodium_jll`, `JLD2` (≥ 0.6.7), `FileIO`, `Preferences`, `Dates`, and `OpenSSL_jll` (≥ 3.0, fenced FIPS suite only).

## 10. Milestones

0. ✅ **Spike:** confirm JLD2 can write and read entirely through an `IOBuffer` for representative types, and smoke-test the required libsodium functions via `ccall`.
1. ✅ Crypto core: `sodium.jl`, `SecureBytes`, formats, key file create, unlock and change passphrase, `seal`/`unseal` for both algorithms, tamper tests, fixtures.
1b. ✅ Key locking with a 30-min idle timeout and lock at exit. 🚧 OpenSSL FIPS suite (key-file suite 2, data alg 3): implemented, **fenced off as ongoing work** (§3a).
2. ✅ Key ring: session cache, USB and registered-path discovery, passphrase prompt, interactive key management, Preferences (paths, default key, timeout).
3. ✅ `save_encrypted`/`load_encrypted` (in-memory JLD2, key from the header), atomic writes, overwrite protection, FileIO.
4. ✅ Utilities (`encrypt_file`, `decrypt_file`, `verify_file`, `file_info`), README (threat model, recovery, DMP text), CI configuration, `.gitignore`.
5. Later: multiple key slots per file (sharing or escrow), OS keychain provider.

### Milestone 0 results (2026-11-26, Julia 1.13.4, JLD2 0.6.7, libsodium_jll 1.0.21)

Scripts: [spike/jld2_inmemory.jl](spike/jld2_inmemory.jl) (10/10 pass) and [spike/sodium_smoke.jl](spike/sodium_smoke.jl) (32/32 pass).

**JLD2, fully in memory: feasible.**

- `jldopen(buf::Vector{UInt8}, "w")` and `jldopen(buf, "r")` round-trip all tested types: numeric and `UInt8` arrays (20 MB), strings, `missing`, NamedTuples, Dicts, Tuples, Symbols, BitVectors, complex numbers, and custom structs including vectors of them.
- The bytes are a normal JLD2 file image; they load identically from disk.
- **Reading uses the vector in place.** JLD2 uses `ByteVectorIO`, which wraps our decrypted vector without copying, so a single `sodium_memzero` after loading wipes the file image.
- **Writing grows the vector with `resize!`.** Without a capacity hint, a 20 MB write reallocated twice, each time leaving a stale, unzeroed plaintext copy in freed memory. With `sizehint!` large enough, no reallocation occurs. Decision: pre-size the buffer from an estimate (`Base.summarysize` with a margin), check `pointer(buf)` afterwards, and if it moved, emit a debug-level note. Freed copies can't be wiped after the fact.
- `compress=true` works in memory. Compressing before encrypting is fine here because there's no attacker-influenced plaintext mixed with secrets, so it could be offered as an option later.
- Known JLD2 0.6.7 quirk: `jldopen(IOBuffer(bytes), "r")` fails on a *read-only* IOBuffer. This doesn't matter for sJLD2, which uses the `Vector{UInt8}` path. Require `JLD2 ≥ 0.6` in `[compat]`.

**libsodium via `ccall`: all required functions work.**

- `sodium_init`, `randombytes_buf`, Argon2id `crypto_pwhash` (MODERATE = ops 3, 256 MiB; **about 0.35 s** on this machine), keyed `crypto_generichash`, XChaCha20-Poly1305 AEAD wrap and unwrap, and secretstream push and pull with header AD.
- `sodium_malloc`, `sodium_mprotect_*`, `sodium_free` and `sodium_memzero` all work.
- Tamper tests behave as designed: a wrong key, wrong AD (header), a flipped bit in the first, middle or last chunk, truncation at a chunk boundary, and trailing data are all rejected.
- `sodium_version_string()` reports `1.0.18` although the JLL is 1.0.21. This is cosmetic: the string is baked into the library build.
- In the package, `ccall` names must be compile-time constants: one wrapper per function in `sodium.jl`. The spike used `dlsym` for brevity.
- The measured throughput (about 60 MiB/s) included first-call compilation and naive `append!`. Benchmark again in milestone 1 with a pre-allocated output buffer.

**Conclusion:** no blockers. Proceed to milestone 1.

### Milestone 1 results (2026-11-26)

`Pkg.test()` passes **135/135** in about 6 s on Windows 11, with both algorithms available. Coverage:

- Every single-bit flip in a key file (low and high bit of every byte) is rejected.
- Every header bit flip, plus sampled ciphertext flips (chunk boundaries, tags, end of file), is rejected for both algorithms.
- Truncation at 8 positions, including every chunk boundary, is rejected, as are appended data, a swapped or dropped chunk, a header swapped between two files, an algorithm-id swap, a different key, and a forged key with the same ID but a different secret.
- Committed v1 fixtures (`test/fixtures/`) must keep decrypting. These guard against accidental format changes.
- Mutation checks confirmed the tamper tests can fail. Disabling the final-chunk flag or tag check made the truncation tests fail for both algorithms. Dropping the header from the AD let 24 header flips through, which the tests caught.

Deviations from the original plan:

- `unlock` was renamed `unlock_keyfile` because the name clashes with `Base.unlock`.
- The header AD covers *every* chunk, not just the first.
- `stream_header` is length-prefixed, so it can hold the algorithm-specific field.
- `alg_id` is mixed into file-key derivation.

### Milestone 1b results (2026-11-26)

`Pkg.test()` passes **285/285** in about 40 s, on 1, 2 and 4 threads.

New coverage:
- Both suites go through the full key-file test set, including every single-bit flip.
- Alg 3 goes through the full tamper set (header bits, ciphertext, truncation, reordering, dropping, header swap, wrong or forged key), and its module-generated IVs are unique across 64 chunks.
- Suite and algorithm separation is enforced in both directions.
- Validated mode refuses to operate with no configuration, a missing config file, or a config that doesn't activate FIPS. The libsodium suite keeps working meanwhile.
- Known-answer vectors for KBKDF and PBKDF2 were computed independently with Python's `hmac`/`hashlib`.
- FIPS fixtures were added. The v1 libsodium fixtures are byte-for-byte unchanged and still decrypt, so the key-file format change is backward compatible.
- Key locking: `lock_keys!`, idle timeout, keep-alive while in use, disabling and re-enabling the timeout, and locking during concurrent use from another thread.
- Exit locking is tested in a subprocess, for both a normal exit and `exit(3)`.

Mutation checks:
- Removing the chunk index and final flag from the alg-3 AAD fails 5 truncation/reorder tests.
- Making the idle check ignore `last_used` fails the keep-alive test.
- Removing the `atexit` hook fails the exit test.

### Milestone 2 results (2026-11-26)

`Pkg.test()` passes **381/381** in about 48 s. New coverage:

- **FIPS fence:** suite 2 is absent from `algorithms()`; creating or unlocking a FIPS key file throws `FIPSUnavailableError`; `configure_fips!(mode=:nonvalidated)` doesn't lift the fence; the libsodium suite is unaffected. The fenced FIPS tests still run behind `enable_experimental_fips!()`.
- **Key ring.** Removable drives are simulated with temporary directories, and a scripted fake terminal answers the passphrase prompts and records them:
  - `new_keyfile`: the two prompts, mismatched entries, refusing to overwrite or a wrong extension, and automatic registration when the file isn't on a removable drive.
  - Discovery: drive root and `.sjld2keys/` are searched; deeper folders and junk files are ignored.
  - Cache: no prompt while a key is cached; a prompt after `lock_keys!` or the idle timeout; lookup by label, hex ID (any case) or `KeyID`.
  - Wrong passphrases: 3 attempts with warnings, then `WrongPassphraseError`.
  - `KeyNotFoundError` when the stick is removed or the label or ID is unknown.
  - Registered files and directories, persisted in Preferences and without duplicates.
  - Ambiguous labels raise an error; the key ID works instead.
  - `backup_keyfile` (byte-identical, refuses to overwrite); `change_passphrase` warns about stale copies, and both copies keep working with their own passphrase.
  - `list_keys` flags; the default key; persisting the lock timeout; a clear error without a terminal.
- Real removable-drive detection runs on Windows (no stick attached during the test run).

Mutation checks:
- Trying only the first key-file copy fails the stale-backup test.
- Skipping `.sjld2keys/` fails the discovery test.
- Removing the FIPS fence fails 3 fence tests.

### Milestone 3 results (2026-11-26)

`Pkg.test()` passes **472/472** in about 72 s. New coverage:

- **Round trip:** every spike type (numeric arrays, strings, `missing`, NamedTuple, Dict, Tuple, Symbol, BitVector, complex numbers, a custom struct and vectors of it), nested groups, Unicode names, a 30 MB array, single and multiple names, groups loaded as a Dict, and `KeyError` for a missing name.
- **No plaintext on disk:** a marker string in the data never appears in the file; JLD2's own header signature, present in a plain `.jld2`, never appears in an `.sjld2`; no temporary files are left.
- **Inputs:** pairs and symbols are accepted; duplicate names (including `:a` with `"a"`), empty names, non-string names and empty saves are rejected without creating a file.
- **Options:** `alg=:aes256gcm`; `compress=true` makes compressible data more than 10× smaller and round-trips.
- **Overwrite policy:** an sJLD2 file is replaced; a plain `.jld2` or a text file is refused and left byte-identical; a directory or missing directory is refused; loading a plain `.jld2` gives `FormatError`.
- **Tampering:** bit flips and truncation are rejected, and a different key gives `KeyMismatchError`.
- **Key resolution:**
  - no key and no default is refused without prompting;
  - a label prompts once, after which the key is cached;
  - loading without a key uses the ID in the header, prompting again after `lock_keys!`;
  - the default key works;
  - a removed stick gives `KeyNotFoundError`.
- **Hygiene:** a 20 MB write isn't reallocated; the decrypted buffer is all zeros after use, also when the reader throws.
- **FileIO:** detected by extension and by magic bytes (a renamed `.bin` file); `save` with a Dict, alternating names/values or pairs; `load` of all entries, one name or several; a missing key surfaces as `CapturedException(ArgumentError)` with no file written.

Mutation checks:
- Not zeroing the decrypted buffer fails 2 hygiene tests.
- Allowing overwrites of non-sJLD2 files fails 5 tests.
- Returning lazy groups fails the group test.

### Milestone 4 results (2026-11-26)

`Pkg.test()` passes **524/524** in about 75 s on Windows, Julia 1.13. New coverage:

- `encrypt_file`:
  - the default `.sjld2` name;
  - the source is kept by default;
  - it refuses an existing destination unless `overwrite`, a plain-file destination even with `overwrite`, the same file as source and destination, an already-encrypted source, a non-JLD2 source (`FormatError`, no output written), and a missing source;
  - with no key and no default it fails without prompting;
  - `remove_source=true` deletes the original and the encrypted file loads.
- `shred_file` zeroes the content in place (3 MB) before deleting.
- `decrypt_file`:
  - without consent it refuses and writes nothing;
  - with consent it writes a plain JLD2 file that `JLD2.load` reads, including groups, and warns;
  - it refuses an existing destination, the source itself, and replacing an sJLD2 file.
- `verify_file`:
  - succeeds with the key given or found from the header without a prompt;
  - catches a flipped bit, truncation and a wrong key;
  - gives `FormatError` for authentic ciphertext whose content isn't JLD2.
- `file_info`:
  - every field without a prompt;
  - `key_unlocked` before and after `lock_keys!`;
  - `plaintext_size` equals the real decrypted length, and is `nothing` for an impossible length.
  - A cut inside the last chunk still *looks* plausible from the header; the test documents that only `verify_file` catches it.

Mutation checks:
- Removing the `i_understand_plaintext` check fails 2 `decrypt_file` tests.
- Removing the zero-overwrite in `shred_file` fails the shredding test.

## 11. Open questions

- ~~AES-256-GCM option~~: alg 2 (milestone 1). **FIPS:** not an organisational requirement; the suite is fenced off as ongoing work, with the open items listed in §3a.
- ~~Idle-timeout default~~: 30 min, implemented (§5a).
- **CI hasn't run yet.** The project isn't a git repository. Once it's pushed to GitHub, the workflow tests Windows, macOS and Linux with Julia 1.10 and the latest release. Untested so far: Julia 1.10 (only 1.13 is installed locally), macOS and Linux removable-drive detection, and libsodium's `mlock` under Linux runners' default `RLIMIT_MEMLOCK`.
- **Real prompt and USB stick:** the tests use a fake terminal and simulated drives. Check once by hand: `new_keyfile` on a real stick, then `lock_keys!()`, then `load_encrypted`.
- **License:** none chosen yet; needed before sharing or registering the package.
- **Registration** in the General registry, and adding the `.sjld2` format to FileIO's registry so that `using sJLD2` is no longer needed before `FileIO.load`.
