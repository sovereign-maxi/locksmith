# Locksmith

Stateless authentication library.

The key IS the account: a memorable keyphrase (or hex blob) generated on signup, hashed once with Argon2id, and verified in constant time. No email, password, or recovery flow.

Source: [github.com/sovereign-maxi/locksmith](https://github.com/sovereign-maxi/locksmith)

## Installation

Add `locksmith` to your dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:locksmith, path: "../locksmith"}
  ]
end
```

## Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                          locksmith                              │
│                                                                 │
│  Inputs                                 Outputs                 │
│  ──────                                 ───────                 │
│                      ┌──────────────┐                           │
│  (:keyphrase,   ────►│   generate   │───► display_key, key_hash │
│   words: 6)          └──────────────┘───► KeyGenerated event    │
│                                                                 │
│                      ┌──────────────┐                           │
│  (:hex,         ────►│   generate   │───► display_key, key_hash │
│   bytes: 16)         └──────────────┘───► KeyGenerated event    │
│                                                                 │
│  (display_key,       ┌──────────────┐───► KeyVerified event     │
│   stored_hash)  ────►│   verify     │                           │
│                      └──────────────┘───► {:error, :invalid_key}│
│                                                                 │
│  (Stateless - app manages GenServers/persistence/PubSub)        │
└─────────────────────────────────────────────────────────────────┘
```

## Modules

| Module | Purpose |
|--------|---------|
| `Locksmith.Key` | Key generation (hex), Argon2id key-tag derivation, constant-time verification |
| `Locksmith.Keyphrase` | Word-based key generation from a curated 256-word list |
| `Locksmith.Events` | Auth domain event structs |

## Usage

### Keyphrase (Memorable)

```elixir
# Generate a 6-word keyphrase (48 bits entropy)
{:ok, [event], key_data} = Locksmith.generate(:keyphrase)
# key_data.display_key => "IRON-CAGE-BOLD-DUCK-FIRE-HELM"
# key_data.key_hash    => "a1b2c3..." (64-hex Argon2id tag; store this server-side)

# Show display_key to user ONCE. Never store it.

# User returns with their key
{:ok, [event]} = Locksmith.verify("IRON-CAGE-BOLD-DUCK-FIRE-HELM", stored_hash)
# => KeyVerified event

# Case insensitive, whitespace tolerant
{:ok, _} = Locksmith.verify("iron-cage-bold-duck-fire-helm", stored_hash)
{:ok, _} = Locksmith.verify("  Iron-Cage-Bold-Duck-Fire-Helm  ", stored_hash)

# Wrong key
{:error, :invalid_key} = Locksmith.verify("WRONG-KEY-HERE", stored_hash)
```

### Hex Key (Machine-Friendly)

```elixir
# Generate a 16-byte hex key (128 bits entropy)
{:ok, [event], key_data} = Locksmith.generate(:hex)
# key_data.display_key => "7f3a9b2c1e4d..."

# Verify
{:ok, [event]} = Locksmith.verify(key_data.display_key, key_data.key_hash)
```

### Options

```elixir
# Custom word count (more words = more entropy)
Locksmith.generate(:keyphrase, words: 8)   # 64 bits

# Custom separator
Locksmith.generate(:keyphrase, words: 4, separator: " ")
# => "IRON CAGE BOLD DUCK"

# Custom hex length
Locksmith.generate(:hex, bytes: 32)   # 256 bits, 64 hex chars
```

### Direct Key Operations

```elixir
alias Locksmith.Key

# Hash a key
hash = Key.hash("MY-SECRET-KEY")
# => "a1b2c3..." (64-char lowercase hex; 32-byte Argon2id tag)

# Verify (constant-time comparison)
Key.verify("MY-SECRET-KEY", hash)   # => true
Key.verify("WRONG-KEY", hash)       # => false

# Normalize
Key.normalize("  hello world  ")    # => "HELLO WORLD"
```

## Events

| Event | Description |
|-------|-------------|
| `KeyGenerated` | New authentication key generated (includes key_type, word_count) |
| `KeyVerified` | User successfully verified their key |
| `KeyRejected` | Key verification attempt failed |

## Entropy

| Type | Default | Bits | Combinations |
|------|---------|------|-------------|
| Keyphrase (4 words) | `words: 4` | 32 | ~4 billion |
| Keyphrase (6 words) | `words: 6` | 48 | ~281 trillion |
| Keyphrase (8 words) | `words: 8` | 64 | ~18 quintillion |
| Hex (16 bytes) | `bytes: 16` | 128 | 2^128 |

## Security

* Keys are normalized (trimmed + uppercased) before hashing so cosmetic typing differences resolve to the same tag.
* Hashes are derived via Argon2id with a versioned application salt (`m_cost: 16` = 64 MiB, `t_cost: 3`, single-threaded, ~250 ms per verification on commodity x86). The raw key is never stored server-side.
* Memory-hard derivation gates GPU/ASIC brute force; even with a stolen hash table, a 6-word keyphrase costs on the order of millions of years per account at the configured cost factor.
* Verification uses constant-time XOR accumulation to defend against timing attacks.
* Rate limiting is the responsibility of the parent application.

## Architecture

Locksmith is stateless. The parent app owns:

* GenServers for session management
* Persistence (ETS, DETS, CubDB, JSONL)
* PubSub broadcasts for auth events
* Rate limiting and brute-force protection
* ID generation and timestamping

Example app integration:

```elixir
defmodule MyApp.AuthServer do
  use GenServer

  def handle_call(:create_key, _from, state) do
    {:ok, [event], key_data} = Locksmith.generate(:keyphrase)

    # Store hash in ETS/DB, return display_key to user
    :ets.insert(:auth_keys, {key_data.key_hash, %{created_at: DateTime.utc_now()}})

    {:reply, {:ok, key_data.display_key}, state}
  end

  def handle_call({:login, user_key}, _from, state) do
    computed_hash = Locksmith.Key.hash(user_key)

    case :ets.lookup(:auth_keys, computed_hash) do
      [{^computed_hash, _data}] ->
        {:ok, [event]} = Locksmith.verify(user_key, computed_hash)
        {:reply, {:ok, computed_hash}, state}

      [] ->
        {:reply, {:error, :invalid_key}, state}
    end
  end
end
```

## Development

### Pre-commit Hook

```bash
# Enable pre-commit hooks (format, credo, tests, dialyzer)
git config core.hooksPath hooks
```

### Testing

```bash
# Run tests
mix test

# Run with coverage
mix coveralls

# Check code style
mix credo --strict
```

## Dependencies

* `argon2_elixir` for the Argon2id key derivation
* Erlang's `:crypto` module (included in OTP) for `strong_rand_bytes`

## License

MIT. See [LICENSE](LICENSE).
