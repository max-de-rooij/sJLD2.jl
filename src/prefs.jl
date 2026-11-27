# Persistent, NON-SECRET settings via Preferences.jl (stored in LocalPreferences.toml of the
# active Julia project). Never store passphrases or keys here.
#
#   "keyfile_paths"        Vector{String}   registered key files / directories
#   "default_key"          String           label or key ID used when no key is given
#   "lock_timeout_minutes" Float64 | "off"  idle timeout

using Preferences: load_preference, set_preferences!, delete_preferences!

pref(key::String, default) = load_preference(@__MODULE__, key, default)
setpref!(key::String, value) = set_preferences!(@__MODULE__, key => value; force = true)
delpref!(key::String) = delete_preferences!(@__MODULE__, key; force = true)

function apply_persisted_lock_timeout!()
    v = pref("lock_timeout_minutes", nothing)
    v === nothing && return
    try
        if v == "off"
            set_lock_timeout!(nothing)
        elseif v isa Real && v > 0
            set_lock_timeout!(v)
        else
            @warn "sJLD2: ignoring invalid lock_timeout_minutes preference" v
        end
    catch e
        @warn "sJLD2: could not apply lock_timeout_minutes preference" exception = e
    end
end
