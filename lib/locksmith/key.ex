defmodule Locksmith.Key do
  @moduledoc """
  Core key operations: generation, hashing, and verification.

  Keys are always compared by their SHA-256 hash. The raw key is shown
  to the user once and never stored server-side.
  """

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
  Computes the SHA-256 hash of a key.

  The key is normalized (trimmed, uppercased) before hashing to ensure
  consistent matching regardless of how the user types it.

  ## Returns

  - Lowercase hex-encoded SHA-256 hash
  """
  @spec hash(String.t()) :: String.t()
  def hash(key) do
    normalized = normalize(key)

    :crypto.hash(:sha256, normalized)
    |> Base.encode16(case: :lower)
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
