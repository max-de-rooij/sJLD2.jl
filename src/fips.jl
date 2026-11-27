# Configuration of the OpenSSL FIPS backend. See DESIGN.md §3a.
#
# FENCED: the FIPS suite is experimental / ongoing work and disabled by default. Nothing in
# this file is exported; every FIPS operation throws FIPSUnavailableError until
# `enable_experimental_fips!()` is called. Open items before un-fencing: DESIGN.md §3a.

"""
    sJLD2.enable_experimental_fips!(on::Bool = true)

Switch the experimental FIPS suite on (or off again). Not exported and not supported for
real data yet — see DESIGN.md §3a for the open items.
"""
function enable_experimental_fips!(on::Bool = true)
    OSSL.EXPERIMENTAL_ENABLED[] = on
    on && @warn "sJLD2: experimental FIPS suite enabled — not yet supported for real data (DESIGN.md §3a)" maxlog = 1
    return on
end

"""
    configure_fips!(; config=nothing, module_dir=nothing)
    configure_fips!(; mode=:nonvalidated)

Configure the OpenSSL backend used by the `:fips` suite (`:aes256gcm_fips` data algorithm).

* **Validated (default).** `config` is an OpenSSL configuration file that activates a
  FIPS 140 *validated* provider (it `.include`s the `fipsmodule.cnf` produced by
  `openssl fipsinstall`); `module_dir` is the directory holding `fips.dll`/`fips.so` if it is
  not in the location compiled into OpenSSL. Defaults come from the environment variables
  `SJLD2_OPENSSL_CONF` and `SJLD2_OPENSSL_MODULES`. If the provider cannot be loaded or its
  self-tests fail, FIPS operations throw [`FIPSUnavailableError`](@ref) — never a silent
  fallback.
* **`mode=:nonvalidated`.** Use OpenSSL's default provider: identical algorithms and file
  format, but **not** a validated module. For tests and for recovering files on a machine
  without the FIPS module. Warns once.

The configuration applies to a private OpenSSL library context; the rest of the process
(e.g. Julia's package manager) is unaffected. Takes effect immediately.
"""
function configure_fips!(; mode::Symbol = :validated, config::Union{Nothing,AbstractString} = nothing,
                         module_dir::Union{Nothing,AbstractString} = nothing)
    mode in (:validated, :nonvalidated) || throw(ArgumentError("mode must be :validated or :nonvalidated"))
    if mode === :validated
        config = config === nothing ? get(ENV, "SJLD2_OPENSSL_CONF", nothing) : String(config)
        module_dir = module_dir === nothing ? get(ENV, "SJLD2_OPENSSL_MODULES", nothing) : String(module_dir)
    end
    OSSL.configure!(OSSL.Config(mode = mode, config = config, module_dir = module_dir))
    return nothing
end

"""
    fips_status() -> NamedTuple

Report the state of the OpenSSL FIPS backend, initialising it if necessary:
`(available, validated, mode, provider, version, config, error)`. `validated` is `true`
only when a FIPS provider is loaded and its self-tests passed.
"""
function fips_status()
    cfg = OSSL.CONFIG[]
    try
        st = OSSL.state()
        return (available = true, validated = st.mode === :validated, mode = st.mode,
                provider = st.provider, version = st.version, config = cfg.config, error = nothing)
    catch e
        e isa FIPSUnavailableError || rethrow()
        return (available = false, validated = false, mode = cfg.mode, provider = nothing,
                version = nothing, config = cfg.config, error = e.msg)
    end
end
