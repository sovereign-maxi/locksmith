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
  500 ms of single-core CPU plus 128 MiB of memory. Brute-forcing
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

  # Production: 4 passes over 128 MiB at single-thread parallelism,
  # ~500 ms on commodity x86. Memory-hardness gates GPU/ASIC
  # attacks; time cost is the per-attempt bound. Tunable upward
  # if hardware cheapens; do not lower for production, it sets
  # the brute-force floor.
  #
  # Test envs can override via `config :locksmith, argon2_opts:
  # [t_cost: 1, m_cost: 12, ...]` to keep suite times sane —
  # tests don't need brute-force resistance, they need
  # deterministic-ish output and speed. The shape of the keyword
  # list is identical; only the cost factors change.
  @default_argon2_opts [
    t_cost: 4,
    m_cost: 17,
    parallelism: 1,
    hashlen: 32,
    format: :raw_hash,
    argon2_type: 2
  ]

  @doc """
  Generates a random hex key.

  ## Parameters

  * `bytes`: number of random bytes (default: 16, produces 32 hex chars)

  ## Returns

  Lowercase hex string.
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
    # `format: :raw_hash` returns the hash as a hex string already;
    # no further encoding is required. Force lowercase for shape
    # parity with the prior SHA-256 hex output.
    key
    |> normalize()
    |> Argon2.Base.hash_password(@argon2_salt, argon2_opts())
    |> String.downcase()
  end

  defp argon2_opts do
    Application.get_env(:locksmith, :argon2_opts, @default_argon2_opts)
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
    equal?(computed, stored_hash)
  end

  @doc """
  Constant-time comparison of two derived tags.

  Public so a caller that already holds a computed tag can compare
  without paying for a second Argon2id pass (e.g. building a
  rejection event from a failed `verify/2`).
  """
  @spec equal?(String.t(), String.t()) :: boolean()
  def equal?(a, b), do: constant_time_compare(a, b)

  @doc """
  Normalizes a key for consistent hashing.

  Folds all whitespace and hyphens to a canonical hyphen, collapses
  runs, trims leading/trailing separators, and uppercases. Ensures
  every visually-equivalent variant of a keyphrase produces the
  same hash:

    * "arch-beam"           → `"ARCH-BEAM"`
    * "ARCH-BEAM"           → `"ARCH-BEAM"`
    * " Arch-Beam "         → `"ARCH-BEAM"`
    * "arch beam"           → `"ARCH-BEAM"`
    * "arch  beam"          → `"ARCH-BEAM"`
    * "arch\\tbeam"          → `"ARCH-BEAM"`
    * "arch - beam"         → `"ARCH-BEAM"`

  Pre-fix normalization only trimmed + uppercased, so a user pasting
  "arch beam" derived a different account than the canonical
  "arch-beam" — they thought their funds were lost (recoverable
  once the original spacing was recalled).
  """
  @spec normalize(String.t()) :: String.t()
  def normalize(key) do
    key
    |> String.trim()
    |> String.upcase()
    |> String.replace(~r/[\s\-_]+/u, "-")
    |> String.trim("-")
  end

  # --- Private ---

  # Constant-time comparison to prevent timing attacks.
  # The length check is safe because both inputs are always
  # hex-encoded 32-byte Argon2id tags (64 chars). The XOR accumulation
  # on equal-length inputs runs in constant time with no early exit.
  defp constant_time_compare(a, b) when byte_size(a) != byte_size(b), do: false

  defp constant_time_compare(a, b) do
    a_bytes = :binary.bin_to_list(a)
    b_bytes = :binary.bin_to_list(b)

    Enum.zip(a_bytes, b_bytes)
    |> Enum.reduce(0, fn {x, y}, acc -> Bitwise.bor(acc, Bitwise.bxor(x, y)) end)
    |> Kernel.==(0)
  end
end
