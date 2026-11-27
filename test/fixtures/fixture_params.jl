const FIXTURE_PASSPHRASE = "sJLD2 public fixture passphrase"
const FIXTURE_LABEL      = "fixture"
const FIXTURE_KDF        = (ops = 1, mem = 8192)
const FIXTURE_CHUNK      = 4096
const FIXTURE_CREATED    = Int64(1_795_600_000)
fixture_plaintext()      = UInt8[(7i + 3) % 256 for i in 0:9_999]   # 3 chunks, last one partial
const FIXTURE_KDF_FIPS   = (iter = 1000,)
