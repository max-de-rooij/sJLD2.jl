# Key lifetime: every unlocked master key is registered here so it can be locked (wiped from
# memory) explicitly, after an idle timeout, and automatically at exit. See DESIGN.md §5a.
#
# Mechanism
#  * The registry holds WeakRefs to each MasterKey's SecureBytes, so it never keeps a key alive.
#  * A single repeating Timer checks idle times. It runs only while unlocked keys exist and is
#    closed when the last one is gone. Tick interval: timeout/10, clamped to [0.05 s, 30 s],
#    so a key is locked at most ~10 % (≤ 30 s) after its idle deadline.
#  * Wiping takes the key's own lock and re-checks the idle time under it, so a key that is in
#    use is never wiped mid-operation; the operation finishes first.
#  * Timers only fire when Julia yields (I/O, sleep, REPL waiting for input). A long-running
#    computation that never yields delays the lock until it yields — documented limitation.

const DEFAULT_LOCK_TIMEOUT_MIN = 30.0

const REG_LOCK = ReentrantLock()
const REGISTRY = Vector{Tuple{WeakRef,String}}()
const TIMEOUT_S = Ref{Union{Nothing,Float64}}(DEFAULT_LOCK_TIMEOUT_MIN * 60)
const TIMER = Ref{Union{Nothing,Timer}}(nothing)

tick_interval(t::Float64) = clamp(t / 10, 0.05, 30.0)

function register_key!(secret::SecureBytes, label::String)
    lock(REG_LOCK) do
        push!(REGISTRY, (WeakRef(secret), label))
        ensure_timer!()
    end
    return nothing
end

# Remove entries whose key was collected or wiped. Caller holds REG_LOCK.
function prune!()
    filter!(REGISTRY) do (ref, _)
        s = ref.value
        s !== nothing && !iswiped(s)
    end
end

# Caller holds REG_LOCK.
function ensure_timer!()
    t = TIMEOUT_S[]
    if t === nothing || isempty(REGISTRY)
        stop_timer!()
    elseif TIMER[] === nothing
        iv = tick_interval(t)
        TIMER[] = Timer(idle_tick, iv; interval = iv)
    end
end

function stop_timer!()
    tm = TIMER[]
    tm === nothing || close(tm)
    TIMER[] = nothing
end

function idle_tick(::Timer)
    try
        lock(REG_LOCK) do
            t = TIMEOUT_S[]
            if t !== nothing
                for (ref, label) in REGISTRY
                    s = ref.value
                    s === nothing && continue
                    if wipe_if_idle!(s, t)
                        @info "sJLD2: key \"$label\" locked after $(round(t / 60, digits = 2)) min idle"
                    end
                end
            end
            prune!()
            isempty(REGISTRY) && stop_timer!()
        end
    catch e
        @error "sJLD2: idle-lock check failed" exception = (e, catch_backtrace())
    end
end

"""
    lock_keys!() -> Int

Wipe every unlocked master key from memory now, including keys still referenced by
variables (they throw [`KeyLockedError`](@ref) when used afterwards). Returns the number
of keys locked. Also runs automatically at exit and after the idle timeout.
"""
function lock_keys!()
    lock(REG_LOCK) do
        n = 0
        for (ref, _) in REGISTRY
            s = ref.value
            if s !== nothing && !iswiped(s)
                wipe!(s)
                n += 1
            end
        end
        empty!(REGISTRY)
        stop_timer!()
        return n
    end
end

"""
    set_lock_timeout!(minutes::Real; persist=false)
    set_lock_timeout!(nothing; persist=false)

Lock (wipe) unlocked keys that have not been used for `minutes` (default 30). `nothing`
disables the idle timeout; keys then stay unlocked until [`lock_keys!`](@ref) or exit.
Applies to keys already unlocked. With `persist=true` the setting is saved (Preferences.jl)
and applied in future sessions.
"""
function set_lock_timeout!(minutes::Union{Nothing,Real}; persist::Bool = false)
    minutes === nothing || minutes > 0 || throw(ArgumentError("timeout must be positive (or nothing to disable)"))
    lock(REG_LOCK) do
        TIMEOUT_S[] = minutes === nothing ? nothing : Float64(minutes) * 60
        stop_timer!()          # restart with the new interval
        prune!()
        ensure_timer!()
    end
    persist && setpref!("lock_timeout_minutes", minutes === nothing ? "off" : Float64(minutes))
    return minutes
end

"""
    lock_timeout() -> Union{Float64,Nothing}

Current idle timeout in minutes (`nothing` if disabled).
"""
lock_timeout() = (t = TIMEOUT_S[]; t === nothing ? nothing : t / 60)

"""
    unlocked_keys() -> Vector{String}

Labels of the master keys currently unlocked in this session.
"""
unlocked_keys() = lock(REG_LOCK) do
    prune!()
    [label for (_, label) in REGISTRY]
end

function lock_at_exit()
    try
        lock_keys!()
    catch
        # never let a failure here interfere with process exit
    end
    return nothing
end

function __init_keylife__()
    empty!(REGISTRY)
    TIMER[] = nothing
    TIMEOUT_S[] = DEFAULT_LOCK_TIMEOUT_MIN * 60
    atexit(lock_at_exit)
end
