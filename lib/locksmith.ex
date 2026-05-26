defmodule Locksmith do
  @moduledoc """
  Stateless authentication library for Tor hidden services.

  No-account-required keyauth: generate a random key, display it
  once to the user, store only the derived tag. The user returns
  by pasting their key. No email, password, or recovery flow; the
  key IS the account.

  Pure functions only: no GenServers, no ETS, no persistence. The
  parent application owns all state and I/O.

  ## Modules

  | Module | Purpose |
  |--------|---------|
  | `Locksmith.Key` | Key generation, hashing, and verification |
  | `Locksmith.Keyphrase` | Word-based key generation (memorable) |
  | `Locksmith.Events` | Auth domain event structs |

  ## Usage

      # Generate a new keyphrase for a user
      {:ok, events, key_data} = Locksmith.generate(:keyphrase, words: 6)
      # key_data.display_key => "AMBER-FROST-DELTA-NINE-WOLF-APEX"
      # key_data.key_hash    => "a1b2c3..." (Argon2id tag, store this)

      # User returns with their key
      {:ok, events} = Locksmith.verify("AMBER-FROST-DELTA-NINE-WOLF-APEX", stored_hash)

      # Or use raw hex keys
      {:ok, events, key_data} = Locksmith.generate(:hex, bytes: 16)
      # key_data.display_key => "7f3a9b2c..."
  """

  alias Locksmith.{Events, Key, Keyphrase}

  @doc """
  Generates a new authentication key.

  ## Options

  * `:words`: number of words for keyphrase (default: 6)
  * `:bytes`: number of bytes for hex key (default: 16)
  * `:separator`: word separator for keyphrase (default: "-")

  ## Returns

  * `{:ok, [KeyGenerated.t()], key_data}` where `key_data` contains
    `:display_key` (show to user once) and `:key_hash` (store server-side)
  """
  @spec generate(:keyphrase | :hex, keyword()) :: {:ok, [Events.KeyGenerated.t()], map()}
  def generate(type \\ :keyphrase, opts \\ [])

  def generate(:keyphrase, opts) do
    words = Keyword.get(opts, :words, 6)
    separator = Keyword.get(opts, :separator, "-")

    display_key = Keyphrase.generate(words, separator)
    key_hash = Key.hash(display_key)

    event = %Events.KeyGenerated{
      key_hash: key_hash,
      key_type: :keyphrase,
      word_count: words,
      timestamp: DateTime.utc_now()
    }

    key_data = %{
      display_key: display_key,
      key_hash: key_hash,
      key_type: :keyphrase
    }

    {:ok, [event], key_data}
  end

  def generate(:hex, opts) do
    bytes = Keyword.get(opts, :bytes, 16)

    display_key = Key.generate_hex(bytes)
    key_hash = Key.hash(display_key)

    event = %Events.KeyGenerated{
      key_hash: key_hash,
      key_type: :hex,
      word_count: nil,
      timestamp: DateTime.utc_now()
    }

    key_data = %{
      display_key: display_key,
      key_hash: key_hash,
      key_type: :hex
    }

    {:ok, [event], key_data}
  end

  @doc """
  Verifies a user-provided key against a stored hash.

  ## Returns

  - `{:ok, [KeyVerified.t()]}` on success
  - `{:error, :invalid_key}` on mismatch
  """
  @spec verify(String.t(), String.t()) ::
          {:ok, [Events.KeyVerified.t()]} | {:error, :invalid_key, [Events.KeyRejected.t()]}
  def verify(display_key, stored_hash) do
    case Key.verify(display_key, stored_hash) do
      true ->
        event = %Events.KeyVerified{
          key_hash: stored_hash,
          timestamp: DateTime.utc_now()
        }

        {:ok, [event]}

      false ->
        rejected_event = %Events.KeyRejected{
          attempted_hash: Key.hash(display_key),
          reason: :invalid_key,
          timestamp: DateTime.utc_now()
        }

        {:error, :invalid_key, [rejected_event]}
    end
  end
end
