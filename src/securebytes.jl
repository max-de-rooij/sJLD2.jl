# Secret bytes kept in libsodium's guarded heap: mlock'ed (not swapped), surrounded by guard
# pages, inaccessible (PROT_NONE) except inside `with_access`, and zeroed when freed.

function check_mprotect_result(rc::Cint, action::Symbol)
    rc == 0 || error("libsodium sodium_mprotect_$action failed")
    return nothing
end

"""
    SecureBytes(n)

`n` bytes of zero-initialised secret memory allocated with `sodium_malloc`. The memory is
only readable inside [`with_access`](@ref) and is wiped by [`wipe!`](@ref) or the finalizer.
Contents are never printed.
"""
mutable struct SecureBytes
    ptr::Ptr{UInt8}
    len::Int
    nopen::Int
    lock::ReentrantLock
    last_used::Float64        # time() of the most recent access, for the idle timeout
    function SecureBytes(len::Integer)
        len > 0 || throw(ArgumentError("SecureBytes length must be positive"))
        p = Sodium.malloc(len)
        p == C_NULL && throw(OutOfMemoryError())
        Sodium.memzero!(p, len)
        try
            check_mprotect_result(Sodium.mprotect_noaccess(p), :noaccess)
        catch
            Sodium.free(p)
            rethrow()
        end
        s = new(p, Int(len), 0, ReentrantLock(), time())
        finalizer(_free!, s)
        return s
    end
end

function _free!(s::SecureBytes)
    if s.ptr != C_NULL
        Sodium.free(s.ptr)          # sodium_free re-enables access, zeroes and unmaps
        s.ptr = C_NULL
    end
    return nothing
end

Base.length(s::SecureBytes) = s.len
Base.show(io::IO, s::SecureBytes) =
    print(io, "SecureBytes(", s.len, " bytes, ", iswiped(s) ? "wiped" : "redacted", ")")

"""
    iswiped(s::SecureBytes) -> Bool
"""
iswiped(s::SecureBytes) = s.ptr == C_NULL

"""
    wipe!(s::SecureBytes)

Zero and free the memory now. Further access throws.
"""
wipe!(s::SecureBytes) = lock(() -> _free!(s), s.lock)

# Wipe only if unused for more than `timeout` seconds. Re-checked under the buffer lock, so a
# key that is in use (or was used while we waited for the lock) is never wiped.
function wipe_if_idle!(s::SecureBytes, timeout::Real)
    lock(s.lock) do
        if !iswiped(s) && time() - s.last_used > timeout
            _free!(s)
            return true
        end
        return false
    end
end

"""
    with_access(f, s::SecureBytes; write=false)

Call `f(ptr::Ptr{UInt8})` with the memory temporarily readable (or read-write). Access is
revoked again when the outermost `with_access` returns. Calls are serialised per buffer.
"""
function with_access(f, s::SecureBytes; write::Bool = false)
    lock(s.lock) do
        iswiped(s) && throw(KeyLockedError())
        s.last_used = time()
        if write
            check_mprotect_result(Sodium.mprotect_readwrite(s.ptr), :readwrite)
        elseif s.nopen == 0
            check_mprotect_result(Sodium.mprotect_readonly(s.ptr), :readonly)
        end
        s.nopen += 1
        result = try
            f(s.ptr)
        catch err
            restore_access!(s, write; pending = CapturedException(err, catch_backtrace()))
            rethrow()
        end
        restore_access!(s, write)
        return result
    end
end

# Close one level of `with_access` (caller holds `s.lock`). If re-protecting fails while `f`'s
# exception (`pending`) is propagating, throw both — the protection failure first — so neither is lost.
function restore_access!(s::SecureBytes, write::Bool; pending::Union{Nothing,CapturedException} = nothing,
                         noaccess = Sodium.mprotect_noaccess, readonly = Sodium.mprotect_readonly)
    s.last_used = time()
    s.nopen -= 1
    try
        if s.nopen == 0
            check_mprotect_result(noaccess(s.ptr), :noaccess)
        elseif write
            check_mprotect_result(readonly(s.ptr), :readonly)   # restore the enclosing read-only access
        end
    catch e
        pending === nothing && rethrow()
        throw(CompositeException([CapturedException(e, catch_backtrace()), pending]))
    end
    return nothing
end

"""
    secure_random(n) -> SecureBytes

`n` random bytes generated directly into secure memory.
"""
function secure_random(n::Integer)
    s = SecureBytes(n)
    with_access(p -> Sodium.randombytes!(p, n), s; write = true)
    return s
end

# Test/debug helper: copy secret bytes out of secure memory. Not exported; the copy lives on
# the GC heap, so never use this for real keys.
function _unsafe_copy_out(s::SecureBytes)
    with_access(s) do p
        unsafe_wrap(Vector{UInt8}, p, s.len) |> copy
    end
end
