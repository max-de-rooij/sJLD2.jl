# Removable-drive detection. See DESIGN.md §5.
#
#   Windows: drive letters for which GetDriveTypeW == DRIVE_REMOVABLE (USB sticks, SD cards).
#            USB hard disks/SSDs usually report DRIVE_FIXED — use register_keyfile for those.
#            "No disk in drive" dialogs are suppressed while probing (SetThreadErrorMode).
#   macOS:   /Volumes/* except symlinks (the boot volume is a symlink to /).
#   Linux:   /media/$USER/*, /run/media/$USER/*, /media/* (distros differ).

# Tests point this at temporary directories that stand in for USB sticks.
const _ROOTS_OVERRIDE = Ref{Union{Nothing,Vector{String}}}(nothing)

const DRIVE_REMOVABLE = UInt32(2)
const SEM_FAILCRITICALERRORS = UInt32(0x0001)

"""
    removable_roots() -> Vector{String}

Mount points / drive roots of currently attached removable drives.
"""
function removable_roots()
    _ROOTS_OVERRIDE[] === nothing || return copy(_ROOTS_OVERRIDE[])
    Sys.iswindows() && return windows_removable_roots()
    Sys.isapple()   && return list_mounts(["/Volumes"])
    user = get(ENV, "USER", "")
    return list_mounts(unique(filter(!isempty, ["/media/$user", "/run/media/$user", "/media"])))
end

function list_mounts(parents)
    roots = String[]
    for p in parents
        isdir(p) || continue
        for name in try readdir(p) catch; String[] end
            full = joinpath(p, name)
            (islink(full) || !isdir(full)) && continue
            # /media/<user> itself is a parent, not a mount
            full in parents && continue
            push!(roots, full)
        end
    end
    return unique(roots)
end

@static if Sys.iswindows()
    function with_quiet_drive_errors(f)
        old = Ref{UInt32}(0)
        ccall((:SetThreadErrorMode, "kernel32"), stdcall, Cint, (UInt32, Ref{UInt32}), SEM_FAILCRITICALERRORS, old)
        try
            return f()
        finally
            ccall((:SetThreadErrorMode, "kernel32"), stdcall, Cint, (UInt32, Ptr{UInt32}), old[], C_NULL)
        end
    end

    function windows_removable_roots()
        mask = ccall((:GetLogicalDrives, "kernel32"), stdcall, UInt32, ())
        roots = String[]
        with_quiet_drive_errors() do
            for i in 0:25
                (mask >> i) & 1 == 1 || continue
                root = string('A' + i, ":\\")
                t = ccall((:GetDriveTypeW, "kernel32"), stdcall, UInt32, (Cwstring,), root)
                t == DRIVE_REMOVABLE && isdir(root) && push!(roots, root)   # isdir: media present
            end
        end
        return roots
    end
else
    with_quiet_drive_errors(f) = f()
    windows_removable_roots() = String[]
end
