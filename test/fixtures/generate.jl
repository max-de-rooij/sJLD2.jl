# Regenerate the format-stability fixtures. Run ONLY when deliberately changing the format
# (which also requires bumping FORMAT_VERSION):
#
#   julia --project=. test/fixtures/generate.jl [sodium|fips|all]     (default: all)
#
# The fixtures use a published passphrase and tiny KDF parameters — they protect nothing.
# FIPS-suite fixtures are generated with OpenSSL's default provider (same algorithms and
# format as a FIPS provider).

using sJLD2

include(joinpath(@__DIR__, "fixture_params.jl"))

sJLD2._ALLOW_WEAK_KDF[] = true
const DIR = @__DIR__
which = isempty(ARGS) ? "all" : ARGS[1]

function generate(suite::Symbol, keyfile::String, kdf, algs)
    for f in [keyfile; ["v1_$alg.sjld2" for alg in algs]]
        rm(joinpath(DIR, f); force = true)
    end
    pw = Base.SecretBuffer!(Vector{UInt8}(FIXTURE_PASSPHRASE))
    key = create_keyfile(joinpath(DIR, keyfile), FIXTURE_LABEL, pw; suite, kdf)
    for alg in algs
        bytes = seal(fixture_plaintext(), key; alg, chunk_size = FIXTURE_CHUNK, created = FIXTURE_CREATED)
        write(joinpath(DIR, "v1_$alg.sjld2"), bytes)
    end
    wipe!(key); Base.shred!(pw)
end

which in ("sodium", "all") &&
    generate(:sodium, "fixture.sjld2key", FIXTURE_KDF, [:xchacha20poly1305, :aes256gcm])
if which in ("fips", "all")
    configure_fips!(mode = :nonvalidated)
    generate(:fips, "fixture_fips.sjld2key", FIXTURE_KDF_FIPS, [:aes256gcm_fips])
end
println("fixtures ($which) written to ", DIR)
