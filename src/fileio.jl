# FileIO integration: `.sjld2` files (detected by extension and by magic bytes) load and save
# through sJLD2. Registered at runtime in __init__ (the format is not in FileIO's built-in
# registry), so `using sJLD2` is required before FileIO.load/save can handle .sjld2 files.
#
#   using sJLD2, FileIO
#   save("data.sjld2", Dict("x" => x); key = "projectX")
#   save("data.sjld2", "x", x, "y", y; key = "projectX")      # JLD2-style alternating names/values
#   d = load("data.sjld2")                                    # Dict
#   x = load("data.sjld2", "x");  x, y = load("data.sjld2", "x", "y")

using FileIO: FileIO, File, @format_str, filename

fileio_save(f::File{format"SJLD2"}, data::AbstractDict; kwargs...) =
    save_encrypted(filename(f), data; kwargs...)

fileio_save(f::File{format"SJLD2"}, pairs::Pair...; kwargs...) =
    save_encrypted(filename(f), pairs...; kwargs...)

function fileio_save(f::File{format"SJLD2"}, name::AbstractString, value, rest...; kwargs...)
    iseven(length(rest)) || throw(ArgumentError("expected alternating names and values"))
    pairs = Pair[name => value]
    for i in 1:2:length(rest)
        rest[i] isa AbstractString || throw(ArgumentError("expected a dataset name, got $(typeof(rest[i]))"))
        push!(pairs, rest[i] => rest[i+1])
    end
    return save_encrypted(filename(f), pairs...; kwargs...)
end

fileio_load(f::File{format"SJLD2"}; kwargs...) = load_encrypted(filename(f); kwargs...)
fileio_load(f::File{format"SJLD2"}, names::AbstractString...; kwargs...) =
    load_encrypted(filename(f), names...; kwargs...)

function register_fileio()
    uuid = Base.PkgId(@__MODULE__).uuid
    try
        FileIO.add_format(format"SJLD2", DATA_MAGIC, ".sjld2", [:sJLD2 => uuid])
    catch e
        msg = sprint(showerror, e)
        occursin("already registered", msg) || @warn "sJLD2: could not register the .sjld2 format with FileIO" exception = e
    end
    return nothing
end
