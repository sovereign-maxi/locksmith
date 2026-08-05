defmodule Locksmith.KeyTest do
  @moduledoc "Unit tests for Locksmith.Key pure functions."

  use ExUnit.Case, async: true

  alias Locksmith.Key

  # --- generate_hex/1 ---

  describe "generate_hex/1" do
    test "returns a hex string of expected length" do
      key = Key.generate_hex(16)
      assert String.length(key) == 32
      assert String.match?(key, ~r/^[0-9a-f]+$/)
    end

    test "different calls produce different keys" do
      a = Key.generate_hex()
      b = Key.generate_hex()
      assert a != b
    end

    test "respects byte count parameter" do
      key = Key.generate_hex(8)
      assert String.length(key) == 16
    end
  end

  # --- hash/1 ---

  describe "hash/1" do
    test "returns a 64-character hex string (32-byte Argon2id tag)" do
      hash = Key.hash("test-key")
      assert String.length(hash) == 64
      assert String.match?(hash, ~r/^[0-9a-f]+$/)
    end

    test "same input produces same hash" do
      assert Key.hash("MY-KEY") == Key.hash("MY-KEY")
    end

    test "different inputs produce different hashes" do
      assert Key.hash("KEY-A") != Key.hash("KEY-B")
    end

    test "normalizes before hashing: case insensitive" do
      assert Key.hash("amber-frost") == Key.hash("AMBER-FROST")
      assert Key.hash("Amber-Frost") == Key.hash("amber-frost")
    end

    test "normalizes before hashing: trims whitespace" do
      assert Key.hash("  MY-KEY  ") == Key.hash("MY-KEY")
    end
  end

  # --- verify/2 ---

  describe "verify/2" do
    test "returns true for matching key" do
      key = "IRON-CAGE-BOLD-DUCK-FIRE-HELM"
      hash = Key.hash(key)
      assert Key.verify(key, hash)
    end

    test "returns false for wrong key" do
      hash = Key.hash("CORRECT-KEY")
      refute Key.verify("WRONG-KEY", hash)
    end

    test "case insensitive verification" do
      hash = Key.hash("AMBER-FROST")
      assert Key.verify("amber-frost", hash)
      assert Key.verify("Amber-Frost", hash)
    end

    test "whitespace tolerant verification" do
      hash = Key.hash("MY-KEY")
      assert Key.verify("  MY-KEY  ", hash)
    end

    test "returns false for empty key" do
      hash = Key.hash("REAL-KEY")
      refute Key.verify("", hash)
    end
  end

  # --- normalize/1 ---

  describe "normalize/1" do
    test "uppercases" do
      assert Key.normalize("hello") == "HELLO"
    end

    test "trims whitespace" do
      assert Key.normalize("  HELLO  ") == "HELLO"
    end

    test "combined" do
      # Interior whitespace collapses to a canonical hyphen so
      # "amber frost", "amber-frost", and "amber  frost" all
      # produce the same hash. Users who paste variants no longer
      # derive different accounts.
      assert Key.normalize("  hello world  ") == "HELLO-WORLD"
    end

    test "folds space and hyphen and underscore variants to a canonical hyphen" do
      canonical = Key.normalize("amber-frost")
      assert Key.normalize("amber frost") == canonical
      assert Key.normalize("amber  frost") == canonical
      assert Key.normalize("amber\tfrost") == canonical
      assert Key.normalize("amber_frost") == canonical
      assert Key.normalize("amber - frost") == canonical
      assert Key.normalize("amber---frost") == canonical
    end

    test "trims leading/trailing separators" do
      assert Key.normalize("---amber-frost---") == "AMBER-FROST"
      assert Key.normalize("- amber-frost -") == "AMBER-FROST"
    end
  end
end
