using sJLD2, Test
using JLD2, FileIO, Dates
using sJLD2: Sodium, OSSL, SecureBytes, with_access, secure_random, _unsafe_copy_out,
             encode_header, decode_header, decode_keyfile, encode_keyfile, derive_file_key,
             SUITE_SODIUM, SUITE_FIPS

include(joinpath(@__DIR__, "fixtures", "fixture_params.jl"))

struct M3Participant          # custom type for the JLD2 round-trip tests
    id::Int
    name::String
    scores::Vector{Float64}
end

# Weak KDF parameters keep the suite fast. Production presets are tested separately.
sJLD2._ALLOW_WEAK_KDF[] = true
const WEAK = Dict(:sodium => (ops = 1, mem = 8192), :fips => (iter = 1000,))
# Keep every test passphrase reachable and shred them explicitly at the end, as real callers should.
const SECRETS = Base.SecretBuffer[]
secret(s::AbstractString) = (b = Base.SecretBuffer!(Vector{UInt8}(s)); push!(SECRETS, b); b)
newkey(dir, label = "projectX"; suite = :sodium, pw = "test passphrase 123") =
    create_keyfile(joinpath(dir, label * ".sjld2key"), label, secret(pw); suite, kdf = WEAK[suite])
suite_for(alg) = alg === :aes256gcm_fips ? :fips : :sodium
flipbit(v, i, mask = 0x01) = (w = copy(v); w[i] ⊻= mask; w)

# Must never return plaintext: any SJLD2Error is acceptable, nothing else is.
rejects(f) = try
    f(); false
catch e
    e isa sJLD2.SJLD2Error || rethrow()
    true
end

# A fake terminal: answers passphrase prompts from a queue and records the prompts.
mutable struct FakeTerminal
    answers::Vector{String}
    prompts::Vector{String}
end
function with_answers(f, answers::String...)
    t = FakeTerminal(collect(answers), String[])
    sJLD2._PROMPT[] = msg -> begin
        push!(t.prompts, msg)
        isempty(t.answers) && error("unexpected passphrase prompt: $msg")
        secret(popfirst!(t.answers))
    end
    try
        return f(t)
    finally
        sJLD2._PROMPT[] = nothing
        @test isempty(t.answers)                  # every scripted answer was used
    end
end
no_prompts(f) = with_answers(_ -> f())

@testset "sJLD2" begin

@testset "FIPS suite is fenced off by default" begin
    @test :aes256gcm_fips ∉ algorithms()
    st = sJLD2.fips_status()
    @test !st.available && occursin("experimental", st.error)
    mktempdir() do dir
        @test_throws FIPSUnavailableError create_keyfile(joinpath(dir, "f.sjld2key"), "f", secret("x"^20); suite = :fips, kdf = WEAK[:fips])
        @test !isfile(joinpath(dir, "f.sjld2key"))
        fx = joinpath(@__DIR__, "fixtures")
        @test read_keyfile(joinpath(fx, "fixture_fips.sjld2key")).label == FIXTURE_LABEL   # header still parses
        @test_throws FIPSUnavailableError unlock_keyfile(joinpath(fx, "fixture_fips.sjld2key"), secret(FIXTURE_PASSPHRASE))
        k = newkey(dir)                                                  # libsodium suite unaffected
        @test unseal(seal(UInt8[1, 2], k), k) == [1, 2]
    end
    sJLD2.configure_fips!(mode = :nonvalidated)                         # configuration alone does not lift the fence
    @test :aes256gcm_fips ∉ algorithms()
    @test_throws FIPSUnavailableError sJLD2.OSSL.state()
end

# The experimental FIPS code is still tested so it does not rot: opt in explicitly, and use
# OpenSSL's default provider (no validated FIPS module on dev/CI machines).
sJLD2.enable_experimental_fips!()
sJLD2.configure_fips!(mode = :nonvalidated)

@testset "backends" begin
    @test Sodium.init() === nothing
    @test :xchacha20poly1305 in algorithms()
    @test :aes256gcm_fips in algorithms()
    st = sJLD2.fips_status()
    @test st.available && !st.validated && st.mode === :nonvalidated
    @info "backends" algorithms() st.provider st.version
end

@testset "SecureBytes" begin
    s = secure_random(32)
    @test length(s) == 32
    @test occursin("redacted", repr(s))
    @test !occursin(bytes2hex(_unsafe_copy_out(s)), repr(s))
    @test _unsafe_copy_out(s) != _unsafe_copy_out(secure_random(32))
    v = with_access(s) do p1                      # nested read/write/read access
        with_access(s; write = true) do p2
            with_access(p3 -> unsafe_load(p3), s)
        end
    end
    @test v isa UInt8
    wipe!(s)
    @test iswiped(s)
    @test occursin("wiped", repr(s))
    @test_throws KeyLockedError with_access(identity, s)
    wipe!(s)                                      # idempotent
    @test_throws ArgumentError SecureBytes(0)
    @test sJLD2.check_mprotect_result(Cint(0), :noaccess) === nothing
    @test_throws ErrorException sJLD2.check_mprotect_result(Cint(-1), :noaccess)

    # An exception from `f` propagates unchanged and access is still revoked afterwards
    s = SecureBytes(16)
    @test_throws DomainError with_access(_ -> throw(DomainError(1)), s)
    @test s.nopen == 0
    @test with_access(p -> unsafe_load(p), s) == 0x00

    # A failed re-protect must not mask `f`'s exception: both are reported, protection failure first
    failing = _ -> Cint(-1)
    s.nopen = 1                                   # as if inside one `with_access` level
    pending = CapturedException(DomainError(1), backtrace())
    err = try sJLD2.restore_access!(s, false; pending, noaccess = failing); nothing catch e; e end
    @test err isa CompositeException
    @test length(err.exceptions) == 2
    @test err.exceptions[1].ex isa ErrorException && occursin("noaccess", err.exceptions[1].ex.msg)
    @test err.exceptions[2].ex isa DomainError
    @test s.nopen == 0
    # Without a pending exception the protection failure itself is thrown
    s.nopen = 2                                   # nested: closing a write level restores read-only
    @test_throws ErrorException sJLD2.restore_access!(s, true; readonly = failing)
    @test s.nopen == 1
    s.nopen = 0
    wipe!(s)
end

@testset "known-answer vectors (cross-checked with Python hashlib/hmac)" begin
    master = SecureBytes(32)
    with_access(p -> unsafe_copyto!(p, pointer(collect(0x00:0x1f)), 32), master; write = true)
    salt = collect(0x20:0x3f)
    mk = MasterKey(KeyID(zeros(UInt8, 16)), "kat", SUITE_SODIUM, master)
    # BLAKE2b-256 keyed (alg 1, 2)
    @test bytes2hex(_unsafe_copy_out(derive_file_key(mk, 0x01, salt))) ==
          "533987505795c024748ab6c1e882ad127896187ce288b78a814b4f260f8f9e70"
    @test bytes2hex(_unsafe_copy_out(derive_file_key(mk, 0x02, salt))) ==
          "4e7b8288b7206a86c9341b23b078f930bffc954a7b8130c3418840f257ee9f2b"
    # SP 800-108 KBKDF-HMAC-SHA-256 counter mode (alg 3)
    @test bytes2hex(_unsafe_copy_out(derive_file_key(mk, 0x03, salt))) ==
          "8de9921757ed8b1f098123c1a0edddc56f550f5192101ebf7a1cd1e4404d29c8"
    # PBKDF2-HMAC-SHA-256 (fips key files)
    out = zeros(UInt8, 32); pw = Vector{UInt8}("password1234"); s32 = collect(0x00:0x1f)
    GC.@preserve out pw OSSL.pbkdf2!(pointer(out), 32, pointer(pw), length(pw), s32, UInt64(1000))
    @test bytes2hex(out) == "dc1856512034429764ac3b942a99d38de26ef5641d6962826822561325fdea82"
    wipe!(mk)
end

@testset "key files: suite $st" for st in (:sodium, :fips)
    mktempdir() do dir
        path = joinpath(dir, "k.sjld2key")
        k = create_keyfile(path, "projectX", secret("correct horse battery"); suite = st, kdf = WEAK[st])
        @test k.label == "projectX" && suite(k) == st
        kf = read_keyfile(path)
        @test kf.key_id == k.id && kf.label == "projectX" && suite(kf) == st
        @test !occursin(bytes2hex(_unsafe_copy_out(k.secret)), bytes2hex(read(path)))   # not stored in clear

        k2 = unlock_keyfile(path, secret("correct horse battery"))
        @test k2.id == k.id && suite(k2) == st
        @test _unsafe_copy_out(k2.secret) == _unsafe_copy_out(k.secret)
        @test_throws WrongPassphraseError unlock_keyfile(path, secret("wrong horse battery"))
        @test_throws ArgumentError create_keyfile(path, "other", secret("whatever passphrase"); suite = st, kdf = WEAK[st])

        change_passphrase(path, secret("correct horse battery"), secret("new passphrase 456"))
        @test_throws WrongPassphraseError unlock_keyfile(path, secret("correct horse battery"))
        k3 = unlock_keyfile(path, secret("new passphrase 456"))
        @test k3.id == k.id && _unsafe_copy_out(k3.secret) == _unsafe_copy_out(k.secret)
        @test read_keyfile(path).created == kf.created
        @test read_keyfile(path).kdf_salt != kf.kdf_salt
        @test read_keyfile(path).nonce != kf.nonce
        @test_throws WrongPassphraseError change_passphrase(path, secret("nope nope nope"), secret("x"^20))
        @test readdir(dir) == ["k.sjld2key"]                       # no temp files left behind

        bytes = read(path)                                         # every single-bit flip rejected
        for i in eachindex(bytes), mask in (0x01, 0x80)
            ok = rejects() do
                unlock_keyfile(decode_keyfile(flipbit(bytes, i, mask)), secret("new passphrase 456"))
            end
            ok || (@error "key file bit flip accepted" st i mask; @test ok)
        end
        @test rejects(() -> decode_keyfile(bytes[1:end-1]))
        @test rejects(() -> decode_keyfile([bytes; 0x00]))
        @test_throws ArgumentError create_keyfile(joinpath(dir, "bad"), "bad\nlabel", secret("x"^20); suite = st, kdf = WEAK[st])
        @test_throws ArgumentError create_keyfile(joinpath(dir, "bad"), "", secret("x"^20); suite = st, kdf = WEAK[st])
    end
end

@testset "key-file DoS guards and policy" begin
    mktempdir() do dir
        for st in (:sodium, :fips)
            newkey(dir, "dos_$st"; suite = st)
            kf = read_keyfile(joinpath(dir, "dos_$st.sjld2key"))
            hostile = st === :sodium ?
                KeyFile(kf.key_id, kf.label, kf.created, kf.suite, kf.kdf_cost, UInt64(1) << 40, kf.kdf_salt, kf.nonce, kf.wrapped) :
                KeyFile(kf.key_id, kf.label, kf.created, kf.suite, UInt64(10)^10, 0, kf.kdf_salt, kf.nonce, kf.wrapped)
            @test_throws FormatError decode_keyfile(encode_keyfile(hostile))
        end
        sJLD2._ALLOW_WEAK_KDF[] = false
        try
            for st in (:sodium, :fips)
                @test_throws ArgumentError create_keyfile(joinpath(dir, "a"), "a", secret("long enough passphrase"); suite = st, kdf = WEAK[st])
                @test_throws ArgumentError create_keyfile(joinpath(dir, "b"), "b", secret("short"); suite = st, kdf = :interactive)
                @test_throws ArgumentError create_keyfile(joinpath(dir, "c"), "c", secret("long enough passphrase"); suite = st, kdf = :bogus)
                p = joinpath(dir, "real_$st.sjld2key")                  # real presets end to end
                t = @elapsed create_keyfile(p, "real", secret("long enough passphrase"); suite = st, kdf = :interactive)
                @test unlock_keyfile(p, secret("long enough passphrase")).label == "real"
                @info "interactive KDF preset" st seconds = round(t, digits = 2)
            end
            @test read_keyfile(joinpath(dir, "real_sodium.sjld2key")).kdf_mem == Sodium.MEMLIMIT_INTERACTIVE
            @test read_keyfile(joinpath(dir, "real_fips.sjld2key")).kdf_cost == 300_000
            @test_throws ArgumentError create_keyfile(joinpath(dir, "d"), "d", secret("long enough passphrase"); suite = :rot13)
        finally
            sJLD2._ALLOW_WEAK_KDF[] = true
        end
    end
end

@testset "data header encode/decode" begin
    h = DataHeader(0x01, KeyID(collect(UInt8, 1:16)), "label ✓", rand(UInt8, 32), rand(UInt8, 24),
                   UInt32(4096), Int64(123))
    b = encode_header(h)
    h2, n = decode_header(b)
    @test n == length(b)
    @test (h2.alg, h2.key_id, h2.key_label, h2.file_salt, h2.stream_header, h2.chunk_size, h2.created) ==
          (h.alg, h.key_id, h.key_label, h.file_salt, h.stream_header, h.chunk_size, h.created)
    @test_throws FormatError decode_header(b[1:end-1])
    @test_throws FormatError decode_header(flipbit(b, 1))                 # magic
    @test_throws FormatError decode_header(flipbit(b, 9, 0x02))           # version 1 -> 3
    big = copy(b); big[11:14] .= reinterpret(UInt8, [htol(UInt32(5000))])
    @test_throws FormatError decode_header(big)                           # header too long
    bad = copy(b); bad[15] = 0x07
    @test_throws FormatError decode_header(bad)                           # unknown algorithm
    for other in (0x02, 0x03)
        bad = copy(b); bad[15] = other
        @test_throws FormatError decode_header(bad)                       # stream header length mismatch
    end
    @test_throws FormatError decode_header(UInt8[])
    cs = DataHeader(0x01, h.key_id, "x", h.file_salt, h.stream_header, UInt32(16), 0)
    @test_throws FormatError decode_header(encode_header(cs))             # implausible chunk size
end

@testset "seal/unseal: $alg" for alg in algorithms()
    mktempdir() do dir
        k = newkey(dir; suite = suite_for(alg))
        CS = 4096
        @testset "round trip, size $n" for n in (0, 1, CS - 1, CS, CS + 1, 3CS, 50_000)
            p = rand(UInt8, n)
            c = seal(p, k; alg, chunk_size = CS)
            h = read_header(c)
            @test algorithm(h) == alg && h.key_id == k.id && h.key_label == "projectX"
            @test unseal(c, k) == p
            @test seal(p, k; alg, chunk_size = CS) != c                   # fresh salt every time
        end

        @testset "default algorithm follows the key's suite; 3 MB default chunks" begin
            p = rand(UInt8, 3_000_000)
            c = seal(p, k)
            @test algorithm(read_header(c)) == (suite(k) == :fips ? :aes256gcm_fips : :xchacha20poly1305)
            @test unseal(c, k) == p
        end

        p = rand(UInt8, 3CS + 100)                                        # 4 chunks
        c = seal(p, k; alg, chunk_size = CS)
        plen = decode_header(c)[2]
        A = sJLD2.chunk_abytes(sJLD2.ALG_IDS[alg])

        @testset "every header bit and sampled ciphertext bytes" begin
            for i in 1:plen, mask in (0x01, 0x80)
                ok = rejects(() -> unseal(flipbit(c, i, mask), k))
                ok || (@error "header flip accepted" i mask; @test ok)
            end
            for i in unique([plen+1:plen+64; plen+CS+A-20:plen+CS+A+20; length(c)-40:length(c);
                             rand(plen+1:length(c), 200)])
                ok = rejects(() -> unseal(flipbit(c, i), k))
                ok || (@error "ciphertext flip accepted" i; @test ok)
            end
        end

        @testset "truncation, extension, reordering" begin
            for cut in (plen, plen + 1, plen + A - 1, plen + A, plen + CS + A, plen + 2(CS + A),
                        plen + 3(CS + A), length(c) - 1)
                @test rejects(() -> unseal(c[1:cut], k))
            end
            @test rejects(() -> unseal([c; 0x00], k))
            @test rejects(() -> unseal([c; c[end-(CS+A)+1:end]], k))
            sw = copy(c)                                                  # swap chunks 1 and 2
            r1 = plen+1:plen+CS+A; r2 = plen+CS+A+1:plen+2(CS+A)
            sw[r1], sw[r2] = c[r2], c[r1]
            @test rejects(() -> unseal(sw, k))
            @test rejects(() -> unseal([c[1:plen+CS+A]; c[plen+2(CS+A)+1:end]], k))   # drop a chunk
        end

        @testset "header swap between two files under the same key" begin
            c2 = seal(rand(UInt8, length(p)), k; alg, chunk_size = CS)
            plen2 = decode_header(c2)[2]
            @test rejects(() -> unseal([c2[1:plen2]; c[plen+1:end]], k))
        end

        @testset "wrong keys" begin
            other = newkey(dir, "other"; suite = suite(k))
            @test_throws KeyMismatchError unseal(c, other)
            forged = MasterKey(k.id, k.label, k.suite, secure_random(32))   # same id, different secret
            @test_throws DecryptionError unseal(c, forged)
        end

        @testset "algorithm id swap in header" begin
            for other in setdiff(algorithms(), [alg])
                c3 = copy(c); c3[15] = sJLD2.ALG_IDS[other]
                @test rejects(() -> unseal(c3, k))
            end
        end

        if alg === :aes256gcm_fips
            @testset "module-generated IVs are unique per chunk" begin
                big = seal(rand(UInt8, 64CS), k; alg, chunk_size = CS)
                bl = decode_header(big)[2]
                ivs = [big[bl + i*(CS+A) + 1 : bl + i*(CS+A) + 12] for i in 0:63]
                @test allunique(ivs)
            end
        end

        @test_throws ArgumentError seal(p, k; alg, chunk_size = 100)
        @test_throws ArgumentError seal(p, k; alg = :rot13)
    end
end

@testset "suite ↔ algorithm separation" begin
    mktempdir() do dir
        ks = newkey(dir, "s"; suite = :sodium)
        kf = newkey(dir, "f"; suite = :fips)
        p = rand(UInt8, 1000)
        @test_throws ArgumentError seal(p, ks; alg = :aes256gcm_fips)
        @test_throws ArgumentError seal(p, kf; alg = :xchacha20poly1305)
        @test_throws ArgumentError seal(p, kf; alg = :aes256gcm)
        # a file from one suite never decrypts with a key of the other suite, even with a forged id
        cf = seal(p, kf)
        @test_throws FormatError unseal(cf, MasterKey(kf.id, kf.label, SUITE_SODIUM, secure_random(32)))
        cs = seal(p, ks)
        @test_throws FormatError unseal(cs, MasterKey(ks.id, ks.label, SUITE_FIPS, secure_random(32)))
    end
end

@testset "FIPS validated mode never falls back silently" begin
    mktempdir() do dir
        kf = newkey(dir, "f"; suite = :fips)                       # created under :nonvalidated
        c = seal(rand(UInt8, 100), kf)
        try
            sJLD2.configure_fips!(mode = :validated, config = nothing, module_dir = nothing)
            withenv("SJLD2_OPENSSL_CONF" => nothing) do
                sJLD2.configure_fips!()
                st = sJLD2.fips_status()
                @test !st.available && !st.validated && occursin("no FIPS configuration", st.error)
                @test :aes256gcm_fips ∉ algorithms()
                @test_throws FIPSUnavailableError seal(rand(UInt8, 10), kf)
                @test_throws FIPSUnavailableError unseal(c, kf)
                @test_throws FIPSUnavailableError create_keyfile(joinpath(dir, "x"), "x", secret("x"^20); suite = :fips, kdf = WEAK[:fips])
                @test_throws FIPSUnavailableError unlock_keyfile(joinpath(dir, "f.sjld2key"), secret("test passphrase 123"))
            end

            @testset "FIPS operations hold the state lock" begin
                sJLD2.configure_fips!(mode = :nonvalidated)
                mode = OSSL.with_state() do st
                    @test islocked(OSSL.LOCK)
                    st.mode
                end
                @test mode === :nonvalidated
                @test !islocked(OSSL.LOCK)
                sJLD2.configure_fips!(mode = :nonvalidated)
                @test sJLD2.fips_status().available
            end
            sJLD2.configure_fips!(config = joinpath(dir, "missing.cnf"))
            @test occursin("not found", sJLD2.fips_status().error)
            cnf = joinpath(dir, "nofips.cnf")                     # valid config that does not activate fips
            write(cnf, "# empty OpenSSL configuration\n")
            sJLD2.configure_fips!(config = cnf)
            @test occursin("did not activate a FIPS provider", sJLD2.fips_status().error)
            @test_throws FIPSUnavailableError seal(rand(UInt8, 10), kf)
            # the libsodium suite is unaffected by the FIPS backend state
            ks = newkey(dir, "s"; suite = :sodium)
            @test unseal(seal(UInt8[1, 2, 3], ks), ks) == [1, 2, 3]
        finally
            sJLD2.configure_fips!(mode = :nonvalidated)
        end
        @test unseal(c, kf) isa Vector{UInt8}                     # usable again after reconfiguring
        @test_throws ArgumentError sJLD2.configure_fips!(mode = :yolo)
    end
end

@testset "read_header from file without a key" begin
    mktempdir() do dir
        k = newkey(dir)
        path = joinpath(dir, "x.sjld2")
        write(path, seal(rand(UInt8, 10), k))
        @test read_header(path).key_id == k.id
        write(path, "not an sjld2 file at all")
        @test_throws FormatError read_header(path)
    end
end

@testset "format stability fixtures (v1)" begin
    fx = joinpath(@__DIR__, "fixtures")
    for (kfile, algs) in (("fixture.sjld2key", (:xchacha20poly1305, :aes256gcm)),
                          ("fixture_fips.sjld2key", (:aes256gcm_fips,)))
        kf = read_keyfile(joinpath(fx, kfile))
        @test kf.label == FIXTURE_LABEL
        key = unlock_keyfile(kf, secret(FIXTURE_PASSPHRASE))
        for alg in algs
            f = joinpath(fx, "v1_$alg.sjld2")
            @test isfile(f)
            alg in algorithms() || continue
            bytes = read(f)
            h = read_header(bytes)
            @test algorithm(h) == alg && h.created == FIXTURE_CREATED && h.chunk_size == FIXTURE_CHUNK
            @test unseal(bytes, key) == fixture_plaintext()
        end
    end
end

@testset "key locking" begin
    mktempdir() do dir
        lock_keys!()
        @test lock_timeout() == 30.0                               # default
        @test isempty(unlocked_keys())
        @test sJLD2.TIMER[] === nothing                            # no timer without keys

        @testset "lock_keys! wipes keys still referenced by variables" begin
            a = newkey(dir, "a"); b = newkey(dir, "b"; suite = :fips)
            @test sort(unlocked_keys()) == ["a", "b"]
            @test sJLD2.TIMER[] !== nothing
            @test lock_keys!() == 2
            @test iswiped(a) && iswiped(b)
            @test occursin("locked", repr(a))
            @test_throws KeyLockedError seal(UInt8[1], a)
            @test_throws KeyLockedError unseal(UInt8[1], b)
            @test isempty(unlocked_keys())
            @test sJLD2.TIMER[] === nothing
            @test lock_keys!() == 0
        end

        @testset "idle timeout locks unused keys" begin
            set_lock_timeout!(1 / 60)                              # 1 second
            k = unlock_keyfile(joinpath(dir, "a.sjld2key"), secret("test passphrase 123"))
            sleep(2.5)
            @test iswiped(k)
            @test isempty(unlocked_keys())
        end

        @testset "keys in use stay unlocked; idle ones lock" begin
            set_lock_timeout!(1 / 60)
            busy = unlock_keyfile(joinpath(dir, "a.sjld2key"), secret("test passphrase 123"))
            idle = unlock_keyfile(joinpath(dir, "b.sjld2key"), secret("test passphrase 123"))
            p = rand(UInt8, 100)
            t0 = time()
            while time() - t0 < 3.0
                @test unseal(seal(p, busy), busy) == p
                sleep(0.2)
            end
            @test !iswiped(busy)
            @test iswiped(idle)
            sleep(2.5)
            @test iswiped(busy)
        end

        @testset "timeout can be disabled" begin
            set_lock_timeout!(nothing)
            @test lock_timeout() === nothing
            k = unlock_keyfile(joinpath(dir, "a.sjld2key"), secret("test passphrase 123"))
            @test sJLD2.TIMER[] === nothing
            sleep(1.5)
            @test !iswiped(k)
            set_lock_timeout!(1 / 60)                              # re-enabling applies to existing keys
            sleep(2.5)
            @test iswiped(k)
            @test_throws ArgumentError set_lock_timeout!(0)
            @test_throws ArgumentError set_lock_timeout!(-5)
        end

        @testset "locking during concurrent use never corrupts or crashes" begin
            set_lock_timeout!(30)
            k = unlock_keyfile(joinpath(dir, "a.sjld2key"), secret("test passphrase 123"))
            p = rand(UInt8, 200_000)
            worker = Threads.@spawn begin
                n = 0
                try
                    while true
                        unseal(seal(p, k; chunk_size = 4096), k) == p || return (:corrupt, n)
                        n += 1
                        yield()
                    end
                catch e
                    return (e isa KeyLockedError ? :locked : e, n)
                end
            end
            sleep(1.0)
            @test lock_keys!() == 1
            result, n = fetch(worker)
            @test result === :locked
            @test n > 0
            @info "concurrent lock test" round_trips_before_lock = n threads = Threads.nthreads()
        end
        set_lock_timeout!(30)
        @test lock_timeout() == 30.0
    end
end

@testset "key ring (milestone 2)" begin
    mktempdir() do dir
        usb  = mkpath(joinpath(dir, "USB_STICK"))          # stands in for a removable drive
        usb2 = mkpath(joinpath(dir, "USB_BACKUP"))
        home = mkpath(joinpath(dir, "home"))
        PREFS = ("keyfile_paths", "default_key", "lock_timeout_minutes")
        foreach(sJLD2.delpref!, PREFS)
        lock_keys!()
        sJLD2._ROOTS_OVERRIDE[] = [usb]
        PX = "projectX passphrase"
        try
            @testset "real removable-drive detection runs" begin
                sJLD2._ROOTS_OVERRIDE[] = nothing
                roots = sJLD2.removable_roots()
                @test roots isa Vector{String}
                @info "removable drives on this machine" roots
                sJLD2._ROOTS_OVERRIDE[] = [usb]
            end

            @testset "new_keyfile" begin
                p = joinpath(usb, "projectX.sjld2key")
                k = with_answers(PX, PX) do t
                    k = new_keyfile(p; label = "projectX", kdf = WEAK[:sodium])
                    @test length(t.prompts) == 2
                    @test occursin("projectX", t.prompts[1]) && occursin("Repeat", t.prompts[2])
                    k
                end
                @test isfile(p) && read_keyfile(p).key_id == k.id
                @test isempty(registered_keyfiles())                 # on a removable drive: not registered
                @test "projectX" in unlocked_keys()
                @test_throws PassphraseUnavailableError with_answers("aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb") do _
                    new_keyfile(joinpath(usb, "other.sjld2key"); label = "other", kdf = WEAK[:sodium])
                end
                @test !isfile(joinpath(usb, "other.sjld2key"))
                no_prompts() do
                    @test_throws ArgumentError new_keyfile(p; label = "dup", kdf = WEAK[:sodium])                 # exists
                    @test_throws ArgumentError new_keyfile(joinpath(usb, "x.key"); label = "x", kdf = WEAK[:sodium])  # extension
                end
                # a key file created off the removable drives is registered automatically
                hp = joinpath(home, "homekey.sjld2key")
                with_answers("home passphrase!!", "home passphrase!!") do _
                    new_keyfile(hp; label = "homekey", kdf = WEAK[:sodium])
                end
                @test registered_keyfiles() == [abspath(hp)]
                unregister_keyfile(hp)
                @test isempty(registered_keyfiles())
            end

            @testset "discovery: drive root and .sjld2keys/, not deeper, junk skipped" begin
                mkpath(joinpath(usb, ".sjld2keys")); mkpath(joinpath(usb, "a", "b"))
                newkey(joinpath(usb, ".sjld2keys"), "nested")
                newkey(joinpath(usb, "a", "b"), "deep")
                write(joinpath(usb, "junk.sjld2key"), rand(UInt8, 100))
                write(joinpath(usb, "notes.txt"), "hello")
                labels = Set(e.keyfile.label for e in discover_keyfiles())
                @test labels == Set(["projectX", "nested"])
            end

            @testset "unlock: cache first, prompt after lock, by label / hex ID / KeyID" begin
                k = no_prompts(() -> unlock_key("projectX"))        # cached by new_keyfile
                id = k.id
                @test lock_keys!() >= 1
                k2 = with_answers(PX) do t
                    k2 = unlock_key("projectX")
                    @test t.prompts == ["Passphrase for sJLD2 key \"projectX\""]
                    k2
                end
                @test k2.id == id && !iswiped(k2)
                no_prompts() do
                    @test unlock_key(string(id)) === k2
                    @test unlock_key(uppercase(string(id))) === k2
                    @test unlock_key(id) === k2
                    @test unlock_key("projectX") === k2
                end
                @test unseal(seal(UInt8[1, 2, 3], k2), k2) == [1, 2, 3]
            end

            @testset "wrong passphrase: 3 attempts" begin
                lock_keys!()
                k = with_answers("wrong passphrase 1", "wrong passphrase 2", PX) do t
                    @test_logs (:warn, r"attempt 1 of 3") (:warn, r"attempt 2 of 3") match_mode = :any unlock_key("projectX")
                end
                @test k isa MasterKey && !iswiped(k)
                lock_keys!()
                with_answers("nope nope nope 1", "nope nope nope 2", "nope nope nope 3") do t
                    @test_throws WrongPassphraseError unlock_key("projectX")
                    @test length(t.prompts) == 3
                end
                @test isempty(unlocked_keys())
            end

            @testset "key not found (stick removed, unknown label/ID)" begin
                lock_keys!()
                sJLD2._ROOTS_OVERRIDE[] = String[]
                no_prompts() do
                    e = try unlock_key("projectX"); nothing catch err; err end
                    @test e isa KeyNotFoundError
                    @test occursin("Insert the USB drive", sprint(showerror, e))
                end
                sJLD2._ROOTS_OVERRIDE[] = [usb]
                no_prompts() do
                    @test_throws KeyNotFoundError unlock_key("no such label")
                    @test_throws KeyNotFoundError unlock_key("00"^16)
                end
            end

            @testset "registered locations (Preferences.jl)" begin
                hp = joinpath(home, "homekey.sjld2key")
                @test !any(e -> e.keyfile.label == "homekey", discover_keyfiles())
                register_keyfile(hp)
                register_keyfile(hp)                                       # no duplicates
                @test registered_keyfiles() == [abspath(hp)]
                @test sJLD2.pref("keyfile_paths", nothing) == [abspath(hp)]   # persisted
                @test any(e -> e.keyfile.label == "homekey", discover_keyfiles())
                with_answers("home passphrase!!") do _
                    @test unlock_key("homekey").label == "homekey"
                end
                unregister_keyfile(hp)
                @test isempty(registered_keyfiles())
                register_keyfile(home)                                     # a directory
                @test any(e -> e.keyfile.label == "homekey", discover_keyfiles())
                unregister_keyfile(home)
                write(joinpath(home, "fake.sjld2key"), "not a key file")
                @test_throws ArgumentError register_keyfile(joinpath(home, "fake.sjld2key"))
                @test_throws ArgumentError register_keyfile(joinpath(home, "missing.sjld2key"))
                @test isempty(registered_keyfiles())
            end

            @testset "ambiguous labels need the key ID" begin
                lock_keys!()
                other = create_keyfile(joinpath(usb, "projectX-other.sjld2key"), "projectX", secret("other passphrase"); kdf = WEAK[:sodium])
                no_prompts() do
                    @test_throws ArgumentError unlock_key("projectX")
                end
                with_answers("other passphrase") do _
                    @test unlock_key(other.id).id == other.id
                end
                rm(joinpath(usb, "projectX-other.sjld2key"))
                lock_keys!()
            end

            @testset "backup_keyfile and passphrase change with stale copies" begin
                src = joinpath(usb, "projectX.sjld2key")
                dst = no_prompts(() -> backup_keyfile("projectX", usb2))   # no passphrase needed
                @test read(dst) == read(src)
                @test_throws ArgumentError backup_keyfile("projectX", usb2)  # refuses to overwrite
                @test_throws ArgumentError backup_keyfile("projectX", usb)   # same directory
                sJLD2._ROOTS_OVERRIDE[] = [usb, usb2]
                row = only(filter(r -> r.label == "projectX", list_keys()))
                @test length(row.paths) == 2
                # change the passphrase of the primary copy only
                @test_logs (:warn, r"OLD passphrase") match_mode = :any with_answers(PX, "new projectX pass", "new projectX pass") do _
                    change_passphrase("projectX")
                end
                # mismatching new passphrases change nothing
                before = read(src)
                @test_throws PassphraseUnavailableError with_answers("new projectX pass", "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb") do _
                    change_passphrase(src)
                end
                @test read(src) == before
                # both passphrases unlock: the primary copy has the new one, the backup the old one
                for pw in ("new projectX pass", PX)
                    lock_keys!()
                    with_answers(pw) do _
                        @test unlock_key("projectX").label == "projectX"
                    end
                end
                sJLD2._ROOTS_OVERRIDE[] = [usb]
            end

            @testset "list_keys and default key" begin
                set_default_key!(nothing)
                @test_throws ArgumentError default_key()
                set_default_key!("projectX")
                @test sJLD2.pref("default_key", nothing) == "projectX"
                rows = list_keys()
                px = only(filter(r -> r.label == "projectX", rows))
                @test px.default && px.unlocked && px.suite === :sodium
                @test only(filter(r -> r.label == "nested", rows)).unlocked == false
                k = no_prompts(default_key)                                # cached → no prompt
                @test k.label == "projectX"
                set_default_key!(nothing)
                @test sJLD2.pref("default_key", nothing) === nothing
            end

            @testset "lock timeout preference" begin
                set_lock_timeout!(12; persist = true)
                @test sJLD2.pref("lock_timeout_minutes", nothing) == 12.0
                set_lock_timeout!(nothing; persist = true)
                @test sJLD2.pref("lock_timeout_minutes", nothing) == "off"
                set_lock_timeout!(30)
                sJLD2.apply_persisted_lock_timeout!()                      # what __init__ does
                @test lock_timeout() === nothing
                set_lock_timeout!(30; persist = true)
                sJLD2.delpref!("lock_timeout_minutes")
                @test lock_timeout() == 30.0
            end

            @testset "idle timeout → next use asks again" begin
                set_lock_timeout!(1 / 60)
                lock_keys!()
                PX2 = "new projectX pass"                          # primary copy, changed above
                with_answers(PX2) do _
                    unlock_key("projectX")
                end
                sleep(2.5)
                @test isempty(unlocked_keys())
                with_answers(PX2) do t
                    unlock_key("projectX")
                    @test length(t.prompts) == 1
                end
                set_lock_timeout!(30)
            end

            @testset "no terminal → clear error instead of hanging" begin
                lock_keys!()
                if !sJLD2.can_prompt()
                    e = try unlock_key("projectX"); nothing catch err; err end
                    @test e isa PassphraseUnavailableError
                    @test occursin("no interactive terminal", sprint(showerror, e))
                else
                    @info "skipped: test session has a terminal"
                end
            end
        finally
            sJLD2._ROOTS_OVERRIDE[] = nothing
            sJLD2._PROMPT[] = nothing
            foreach(sJLD2.delpref!, PREFS)
            set_lock_timeout!(30)
            lock_keys!()
        end
    end
end

@testset "save_encrypted / load_encrypted (milestone 3)" begin
    mktempdir() do dir
        usb = mkpath(joinpath(dir, "USB"))
        sJLD2._ROOTS_OVERRIDE[] = [usb]
        foreach(sJLD2.delpref!, ("keyfile_paths", "default_key", "lock_timeout_minutes"))
        lock_keys!()
        PW = "milestone three pass"
        k = create_keyfile(joinpath(usb, "m3.sjld2key"), "m3", secret(PW); kdf = WEAK[:sodium])
        f(name) = joinpath(dir, name)
        MARKER = "SJLD2-PLAINTEXT-MARKER-7f3a9c"
        data = Dict{String,Any}(
            "int" => 42, "float_arr" => rand(200, 30), "string" => "secret ✓ $MARKER",
            "strings" => ["alice", "bob", MARKER], "missing" => [1.0, missing, 3.0],
            "nt" => (a = 1, b = "x", c = [1, 2, 3]), "dict" => Dict("k1" => 1, "k2" => [2, 3]),
            "struct" => M3Participant(7, "P007", [0.1, 0.2]),
            "structs" => [M3Participant(i, "P$i", rand(3)) for i in 1:50],
            "sym" => :symbol, "tuple" => (1, 2.0, "three"), "bitvec" => BitVector([true, false, true]),
            "complex" => ComplexF64[1 + 2im], "bytes" => rand(UInt8, 1000),
            "group/inner" => [1, 2, 3], "group/sub/deep" => "deep value", "ünïcødé näme" => 1.5)

        @testset "round trip, all types, groups flattened" begin
            p = save_encrypted(f("a.sjld2"), data; key = k)
            @test p == abspath(f("a.sjld2"))
            back = load_encrypted(p; key = k)
            @test Set(keys(back)) == Set(keys(data))
            for (name, v) in data
                @test isequal(back[name], v) || (v isa M3Participant && back[name].scores == v.scores) ||
                      (v isa Vector{M3Participant} && all(a.scores == b.scores for (a, b) in zip(back[name], v)))
            end
            @test load_encrypted(p, "string"; key = k) == data["string"]
            @test load_encrypted(p, "group/sub/deep"; key = k) == "deep value"
            @test load_encrypted(p, "group"; key = k) == Dict{String,Any}("inner" => [1, 2, 3], "sub/deep" => "deep value")
            x, s = load_encrypted(p, "int", "string"; key = k)
            @test (x, s) == (42, data["string"])
            @test_throws KeyError load_encrypted(p, "nope"; key = k)
            @test read_header(p).key_id == k.id
        end

        @testset "no plaintext on disk, no temp files left" begin
            p = save_encrypted(f("marker.sjld2"), data; key = k)
            bytes = read(p)
            @test findfirst(Vector{UInt8}(MARKER), bytes) === nothing
            @test isempty(filter(n -> occursin(".tmp-", n), readdir(dir; join = false)))
            # the plaintext JLD2 signature never appears in the file (but does in a plain JLD2 file)
            sig = Vector{UInt8}("HDF5-based Julia Data Format")
            JLD2.jldsave(f("ref.jld2"); x = 1)
            @test findfirst(sig, read(f("ref.jld2"))) !== nothing
            @test findfirst(sig, bytes) === nothing
            rm(f("ref.jld2"))
        end

        @testset "pairs, symbols, names" begin
            p = save_encrypted(f("pairs.sjld2"), "a" => 1, :b => [2.0], "c/d" => "x"; key = k)
            @test load_encrypted(p; key = k) == Dict{String,Any}("a" => 1, "b" => [2.0], "c/d" => "x")
            @test_throws ArgumentError save_encrypted(f("dup.sjld2"), "a" => 1, :a => 2; key = k)
            @test_throws ArgumentError save_encrypted(f("dup.sjld2"), Dict(:a => 1, "a" => 2); key = k)
            @test_throws ArgumentError save_encrypted(f("e.sjld2"), "" => 1; key = k)
            @test_throws ArgumentError save_encrypted(f("e.sjld2"), Dict(1 => 2); key = k)
            @test_throws ArgumentError save_encrypted(f("e.sjld2"); key = k)
            @test !isfile(f("dup.sjld2")) && !isfile(f("e.sjld2"))
        end

        @testset "options: aes256gcm, compression" begin
            if :aes256gcm in algorithms()
                p = save_encrypted(f("aes.sjld2"), data; key = k, alg = :aes256gcm)
                @test algorithm(read_header(p)) === :aes256gcm
                @test load_encrypted(p; key = k)["string"] == data["string"]
            end
            z = Dict("zeros" => zeros(500_000))
            pu = save_encrypted(f("u.sjld2"), z; key = k)
            pc = save_encrypted(f("c.sjld2"), z; key = k, compress = true)
            @test filesize(pc) < filesize(pu) ÷ 10
            @test load_encrypted(pc; key = k)["zeros"] == z["zeros"]
            big = Dict("big" => rand(UInt8, 30_000_000))
            pb = save_encrypted(f("big.sjld2"), big; key = k)
            @test load_encrypted(pb, "big"; key = k) == big["big"]
        end

        @testset "overwrite policy" begin
            p = f("over.sjld2")
            save_encrypted(p, "v" => 1; key = k)
            save_encrypted(p, "v" => 2; key = k)                        # replacing an sJLD2 file is fine
            @test load_encrypted(p, "v"; key = k) == 2
            plain = f("plain.jld2")
            JLD2.jldsave(plain; v = 1)
            before = read(plain)
            @test_throws ArgumentError save_encrypted(plain, "v" => 2; key = k)   # never replace a non-sJLD2 file
            @test read(plain) == before
            write(f("notes.txt"), "important")
            @test_throws ArgumentError save_encrypted(f("notes.txt"), "v" => 2; key = k)
            @test read(f("notes.txt"), String) == "important"
            @test_throws ArgumentError save_encrypted(dir, "v" => 2; key = k)
            @test_throws ArgumentError save_encrypted(joinpath(dir, "no", "such", "x.sjld2"), "v" => 2; key = k)
            @test_throws ArgumentError load_encrypted(f("missing.sjld2"); key = k)
            @test_throws FormatError load_encrypted(plain; key = k)
        end

        @testset "tampering and wrong keys" begin
            p = save_encrypted(f("t.sjld2"), data; key = k)
            bytes = read(p)
            for i in (20, length(bytes) ÷ 2, length(bytes))
                b = copy(bytes); b[i] ⊻= 0x01
                write(f("t2.sjld2"), b)
                @test rejects(() -> load_encrypted(f("t2.sjld2"); key = k))
            end
            write(f("t2.sjld2"), bytes[1:end-100])
            @test rejects(() -> load_encrypted(f("t2.sjld2"); key = k))
            other = create_keyfile(f("other.sjld2key"), "other", secret("other passphrase"); kdf = WEAK[:sodium])
            @test_throws KeyMismatchError load_encrypted(p; key = other)
        end

        @testset "key resolution: label, header ID, default, prompts" begin
            p = f("ring.sjld2")
            lock_keys!()
            @test_throws ArgumentError no_prompts(() -> save_encrypted(p, "v" => 1))   # no key, no default
            @test !isfile(p)
            with_answers(PW) do t                                        # by label: prompts once
                save_encrypted(p, "v" => 1; key = "m3")
                @test length(t.prompts) == 1
            end
            no_prompts() do                                              # cached now
                @test load_encrypted(p)["v"] == 1                        # key ID from the header
                @test load_encrypted(p; key = "m3")["v"] == 1
            end
            lock_keys!()
            with_answers(PW) do t                                        # locked → asks again
                @test load_encrypted(p, "v") == 1
                @test length(t.prompts) == 1
            end
            set_default_key!("m3")
            no_prompts(() -> save_encrypted(p, "v" => 3))
            @test no_prompts(() -> load_encrypted(p, "v")) == 3
            set_default_key!(nothing)
            sJLD2._ROOTS_OVERRIDE[] = String[]                           # stick removed
            lock_keys!()
            @test_throws KeyNotFoundError no_prompts(() -> load_encrypted(p))
            sJLD2._ROOTS_OVERRIDE[] = [usb]
        end

        @testset "memory hygiene" begin
            entries = Dict("a" => rand(UInt8, 20_000_000), "b" => rand(100, 100))
            buf, hint, moved = sJLD2.serialize_jld2(entries)
            @test !moved                                                 # pre-sizing avoided reallocation
            @test length(buf) <= hint
            sJLD2.wipe_buffer!(buf, hint, moved)
            @test isempty(buf)
            # the decrypted plaintext buffer is zeroed after use, also on error
            kk = with_answers(PW) do _ unlock_key("m3") end
            p = save_encrypted(f("h.sjld2"), entries; key = kk)
            captured = Ref{Vector{UInt8}}()
            sJLD2.with_decrypted(p; key = kk) do plain
                captured[] = plain
                @test !all(iszero, plain)
            end
            @test all(iszero, captured[])
            @test_throws ErrorException sJLD2.with_decrypted(p; key = kk) do plain
                captured[] = plain
                error("boom")
            end
            @test all(iszero, captured[])
        end

        @testset "FileIO integration" begin
            kk = no_prompts(() -> unlock_key("m3"))                    # still cached from above
            p = f("fio.sjld2")
            FileIO.save(p, Dict("x" => [1, 2], "y" => "why"); key = "m3")
            @test FileIO.query(p) isa FileIO.File{FileIO.format"SJLD2"}
            @test FileIO.load(p) == Dict{String,Any}("x" => [1, 2], "y" => "why")
            @test FileIO.load(p, "y") == "why"
            @test FileIO.load(p, "x", "y") == ([1, 2], "why")
            FileIO.save(p, "a", 1, "b", 2.0; key = kk)                   # alternating names/values
            @test FileIO.load(p; key = kk) == Dict{String,Any}("a" => 1, "b" => 2.0)
            FileIO.save(p, "c" => 3; key = kk)                           # pairs
            @test FileIO.load(p) == Dict{String,Any}("c" => 3)
            # detection by magic bytes, whatever the extension
            p2 = f("renamed.bin")
            cp(p, p2)
            @test FileIO.query(p2) isa FileIO.File{FileIO.format"SJLD2"}
            @test FileIO.load(p2) == Dict{String,Any}("c" => 3)
            lock_keys!()
            # FileIO wraps loader/saver errors in a CapturedException
            e = try no_prompts(() -> redirect_stderr(devnull) do
                    FileIO.save(f("nokey.sjld2"), "c" => 3)
                end); nothing catch err; err end
            @test e isa CapturedException && e.ex isa ArgumentError
            @test !isfile(f("nokey.sjld2"))
        end
        sJLD2._ROOTS_OVERRIDE[] = nothing
        foreach(sJLD2.delpref!, ("keyfile_paths", "default_key", "lock_timeout_minutes"))
        lock_keys!()
    end
end

@testset "file utilities (milestone 4)" begin
    mktempdir() do dir
        usb = mkpath(joinpath(dir, "USB"))
        sJLD2._ROOTS_OVERRIDE[] = [usb]
        foreach(sJLD2.delpref!, ("keyfile_paths", "default_key", "lock_timeout_minutes"))
        lock_keys!()
        PW = "milestone four pass"
        create_keyfile(joinpath(usb, "m4.sjld2key"), "m4", secret(PW); kdf = WEAK[:sodium]) |> wipe!
        k = with_answers(PW) do _
            unlock_key("m4")
        end
        f(name) = joinpath(dir, name)
        content = Dict{String,Any}("x" => rand(50), "s" => "secret text", "g/y" => [1, 2])

        @testset "encrypt_file" begin
            JLD2.jldsave(f("raw.jld2"); x = content["x"], s = content["s"])
            p = no_prompts(() -> encrypt_file(f("raw.jld2"); key = "m4"))
            @test p == abspath(f("raw.sjld2"))                           # default name
            @test isfile(f("raw.jld2"))                                  # source kept by default
            back = load_encrypted(p)
            @test back["x"] == content["x"] && back["s"] == content["s"]
            @test_throws ArgumentError encrypt_file(f("raw.jld2"); key = k)                # exists
            @test encrypt_file(f("raw.jld2"); key = k, overwrite = true) == p
            @test_throws ArgumentError encrypt_file(f("raw.jld2"), f("raw.jld2"); key = k)  # same file
            @test_throws ArgumentError encrypt_file(p, f("again.sjld2"); key = k)          # already encrypted
            write(f("notes.txt"), "not jld2")
            @test_throws FormatError encrypt_file(f("notes.txt"), f("notes.sjld2"); key = k)
            @test !isfile(f("notes.sjld2"))
            write(f("plain_target.txt"), "keep me")
            @test_throws ArgumentError encrypt_file(f("raw.jld2"), f("plain_target.txt"); key = k, overwrite = true)
            @test read(f("plain_target.txt"), String) == "keep me"
            @test_throws ArgumentError encrypt_file(f("missing.jld2"); key = k)
            lock_keys!()
            @test_throws ArgumentError no_prompts(() -> encrypt_file(f("raw.jld2"), f("nokey.sjld2")))  # no key, no default
            k = with_answers(PW) do _
                unlock_key("m4")
            end
        end

        @testset "encrypt_file(...; remove_source=true)" begin
            JLD2.jldsave(f("tmp.jld2"); x = content["x"])
            p = encrypt_file(f("tmp.jld2"); key = k, remove_source = true)
            @test !isfile(f("tmp.jld2"))
            @test load_encrypted(p, "x") == content["x"]

            expected = read(p)
            ciphertext = seal(expected, k)
            write(f("verify.sjld2"), ciphertext)
            @test sJLD2.verify_written_ciphertext(f("verify.sjld2"), k, expected) === nothing
            corrupted = read(f("verify.sjld2"))
            corrupted[end] ⊻= 0x01
            write(f("verify.sjld2"), corrupted)
            @test_throws DecryptionError sJLD2.verify_written_ciphertext(f("verify.sjld2"), k, expected)
            # Authentic ciphertext that decrypts to different bytes is rejected, too
            write(f("verify.sjld2"), ciphertext)
            other = copy(expected); other[1] ⊻= 0x01
            err = try sJLD2.verify_written_ciphertext(f("verify.sjld2"), k, other); nothing catch e; e end
            @test err isa ErrorException && occursin("source was NOT removed", err.msg)

            # shred_file overwrites with zeros before deleting
            write(f("shred.bin"), rand(UInt8, 3_000_000))
            sJLD2.shred_file(f("shred.bin"); remove = false)
            @test filesize(f("shred.bin")) == 3_000_000 && all(iszero, read(f("shred.bin")))
            sJLD2.shred_file(f("shred.bin"))
            @test !isfile(f("shred.bin"))
        end

        @testset "decrypt_file" begin
            p = save_encrypted(f("d.sjld2"), content; key = k)
            @test_throws ArgumentError decrypt_file(p; key = k)                           # needs explicit consent
            @test !isfile(f("d.jld2"))
            q = @test_logs (:warn, r"UNENCRYPTED") decrypt_file(p; key = k, i_understand_plaintext = true)
            @test q == abspath(f("d.jld2"))
            plain = JLD2.load(q)
            @test plain["x"] == content["x"] && plain["s"] == content["s"] && plain["g/y"] == [1, 2]
            @test_throws ArgumentError decrypt_file(p; key = k, i_understand_plaintext = true)   # exists
            @test_throws ArgumentError decrypt_file(p, p; key = k, i_understand_plaintext = true)
            p2 = save_encrypted(f("other.sjld2"), content; key = k)
            @test_throws ArgumentError decrypt_file(p, p2; key = k, i_understand_plaintext = true, overwrite = true)
            @test sJLD2.is_sjld2_file(p2)
        end

        @testset "verify_file" begin
            p = save_encrypted(f("v.sjld2"), content; key = k)
            @test verify_file(p; key = k) === true
            @test no_prompts(() -> verify_file(p))                        # key from header, cached
            b = read(p); b[end - 5] ⊻= 0x01; write(f("v_bad.sjld2"), b)
            @test_throws DecryptionError verify_file(f("v_bad.sjld2"); key = k)
            write(f("v_trunc.sjld2"), read(p)[1:end-1])
            @test rejects(() -> verify_file(f("v_trunc.sjld2"); key = k))
            other = create_keyfile(f("o.sjld2key"), "o", secret("other passphrase"); kdf = WEAK[:sodium])
            @test_throws KeyMismatchError verify_file(p; key = other)
            write(f("notjld2.sjld2"), seal(rand(UInt8, 5000), k))         # authentic, but not JLD2 inside
            @test_throws FormatError verify_file(f("notjld2.sjld2"); key = k)
        end

        @testset "file_info (no key, no decryption)" begin
            p = save_encrypted(f("i.sjld2"), content; key = k, chunk_size = 4096)
            info = no_prompts(() -> file_info(p))
            @test info.path == abspath(p) && info.format_version == 1
            @test info.algorithm === :xchacha20poly1305 && info.key_label == "m4" && info.key_id == k.id
            @test info.key_unlocked
            @test info.chunk_size == 4096 && info.file_size == filesize(p)
            plain_len = sJLD2.with_decrypted(length, p; key = k)
            @test info.plaintext_size == plain_len
            @test abs(info.created - Dates.now(Dates.UTC)) < Dates.Minute(5)
            lock_keys!()
            @test no_prompts(() -> file_info(p)).key_unlocked == false
            # an impossible length is visible from the header alone …
            plen = sJLD2.decode_header(read(p))[2]
            write(f("i_trunc.sjld2"), read(p)[1:plen+5])
            @test file_info(f("i_trunc.sjld2")).plaintext_size === nothing
            # … but a cut inside the last chunk looks plausible: only verify_file can tell
            write(f("i_trunc2.sjld2"), read(p)[1:end-3])
            @test file_info(f("i_trunc2.sjld2")).plaintext_size isa Int
            with_answers(PW) do _                                         # key was locked above
                @test_throws DecryptionError verify_file(f("i_trunc2.sjld2"))
            end
            @test_throws FormatError file_info(f("raw.jld2"))
            @test_throws ArgumentError file_info(f("nope.sjld2"))
        end
        sJLD2._ROOTS_OVERRIDE[] = nothing
        foreach(sJLD2.delpref!, ("keyfile_paths", "default_key", "lock_timeout_minutes"))
        lock_keys!()
    end
end

@testset "keys are locked automatically at exit" begin
    mktempdir() do dir
        script = joinpath(dir, "exit_check.jl")
        write(script, """
            # Registered before `using sJLD2`, so it runs AFTER sJLD2's own exit hook (LIFO).
            atexit(() -> println("EXITCHECK wiped=", Main.sJLD2.iswiped(Main.k), " left=", length(Main.sJLD2.unlocked_keys())))
            using sJLD2
            sJLD2._ALLOW_WEAK_KDF[] = true
            const k = create_keyfile(joinpath(ARGS[1], "x.sjld2key"), "x",
                                     Base.SecretBuffer!(Vector{UInt8}("exit test passphrase")); kdf = (ops = 1, mem = 8192))
            println("BEFORE wiped=", iswiped(k), " timeout=", lock_timeout())
            ARGS[2] == "exit3" && exit(3)
            """)
        for how in ("normal", "exit3")
            out = IOBuffer()
            cmd = `$(Base.julia_cmd()) --startup-file=no --project=$(Base.active_project()) $script $dir $how`
            proc = run(pipeline(ignorestatus(cmd); stdout = out, stderr = devnull); wait = false)
            # an active idle-timer must not keep the process alive
            status = timedwait(() -> !process_running(proc), 120.0)
            status === :ok || kill(proc)
            @test status === :ok
            s = String(take!(out))
            @test occursin("BEFORE wiped=false timeout=30.0", s)
            @test occursin("EXITCHECK wiped=true left=0", s)
            @test proc.exitcode == (how == "exit3" ? 3 : 0)
            rm(joinpath(dir, "x.sjld2key"); force = true)
        end
    end
end

end # top-level testset

lock_keys!()
foreach(Base.shred!, SECRETS)
