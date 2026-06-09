import Config

# Test envs override Argon2id params to keep suite times sane.
# Production keeps the strong defaults defined in Locksmith.Key.
# We don't need brute-force resistance in tests — we need fast,
# deterministic-shape hashes.
if config_env() == :test do
  config :locksmith, :argon2_opts,
    t_cost: 1,
    m_cost: 12,
    parallelism: 1,
    hashlen: 32,
    format: :raw_hash,
    argon2_type: 2
end
