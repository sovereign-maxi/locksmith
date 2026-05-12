defmodule Locksmith.Key do
  @moduledoc """
  Core key operations: generation, hashing, and verification.

  Keys are deterministically derived through Argon2id with a fixed
  application-level salt. The raw key is shown to the user once and
  never stored server-side; only the derived 32-byte tag is ever
  compared against.

  ## Why Argon2id, not raw SHA-256

  A 6-word keyphrase against a 256-word list is 48 bits of entropy.
  Under raw SHA-256 that's brute-forceable offline in about an hour
  per account on a current consumer GPU (≈50 GH/s on SHA-256). The
  "rate-limited server-side" guarantee that the keyphrase docstring
  relies on only holds for ONLINE attempts; an attacker who
  exfiltrates the derived-tag table can grind the keyphrase space
  against their own GPU farm with no rate limit.

  Argon2id pulls that ceiling down by roughly six orders of
  magnitude. With the parameters below, each candidate costs about
  250 ms of single-core CPU plus 64 MiB of memory. Brute-forcing
  one 6-word account is then on the order of millions of years on
  commodity hardware, and custom ASIC pipelines are gated by the
  memory-hardness.

  Deterministic derivation with a fixed application salt is the
  right shape for this use case: there is no server-side per-user
  state to store a random salt against, and per-user salts are
  impossible without it. The fixed salt provides app-domain
  separation (precomputed tables would need to be redone against
  this salt) but does not add per-user uniqueness. Defense scales
  with the Argon2 cost factor, not the salt.
  """

  # Fixed application-level salt. Embedded so the same keyphrase
  # always derives to the same tag. Versioned in the string so a
  # future rotation produces deliberately different tags rather
  # than colliding with prior-version accounts.
  @argon2_salt "locksmith.key.v1"

  # 3 passes over 64 MiB at single-thread parallelism. ~250 ms on
  # commodity x86. Memory-hardness gates GPU/ASIC attacks; time
  # cost is the per-attempt bound. Tunable upward if hardware
  # cheapens but DO NOT lower — it sets the brute-force floor.
  @argon2_opts [
    t_cost: 3,
    m_cost: 16,
    parallelism: 1,
    hashlen: 32,
    format: :raw_hash,
    argon2_type: 2
  ]

  @doc """
  Generates a random hex key.

  ## Parameters

  - `bytes` — number of random bytes (default: 16, produces 32 hex chars)

  ## Returns

  - Lowercase hex string
  """
  @spec generate_hex(pos_integer()) :: String.t()
  def generate_hex(bytes \\ 16) do
    :crypto.strong_rand_bytes(bytes)
    |> Base.encode16(case: :lower)
  end

  @doc """
  Computes a deterministic Argon2id tag for a key.

  The key is normalized (trimmed, uppercased) before hashing so
  cosmetic typing differences resolve to the same tag.

  ## Returns

  - Lowercase hex-encoded 32-byte Argon2id raw hash
  """
  @spec hash(String.t()) :: String.t()
  def hash(key) do
    # `format: :raw_hash` returns the hash as a hex string already —
    # no further encoding required. Force lowercase for shape
    # parity with the prior SHA-256 hex output.
    key
    |> normalize()
    |> Argon2.Base.hash_password(@argon2_salt, @argon2_opts)
    |> String.downcase()
  end

  @doc """
  Verifies a user-provided key against a stored hash.

  Uses constant-time comparison to prevent timing attacks.

  ## Returns

  - `true` if the key matches the hash
  - `false` otherwise
  """
  @spec verify(String.t(), String.t()) :: boolean()
  def verify(key, stored_hash) do
    computed = hash(key)
    constant_time_compare(computed, stored_hash)
  end

  @doc """
  Normalizes a key for consistent hashing.

  Trims whitespace and converts to uppercase so that "amber-frost"
  and "AMBER-FROST" and " Amber-Frost " all produce the same hash.
  """
  @spec normalize(String.t()) :: String.t()
  def normalize(key) do
    key
    |> String.trim()
    |> String.upcase()
  end

  # --- Private ---

  # Constant-time comparison to prevent timing attacks.
  # The length check on line 1 is safe because both inputs are always
  # hex-encoded SHA-256 hashes (64 chars). The XOR accumulation on
  # equal-length inputs runs in constant time with no early exit.
  defp constant_time_compare(a, b) when byte_size(a) != byte_size(b), do: false

  defp constant_time_compare(a, b) do
    a_bytes = :binary.bin_to_list(a)
    b_bytes = :binary.bin_to_list(b)

    Enum.zip(a_bytes, b_bytes)
    |> Enum.reduce(0, fn {x, y}, acc -> Bitwise.bor(acc, Bitwise.bxor(x, y)) end)
    |> Kernel.==(0)
  end
end
