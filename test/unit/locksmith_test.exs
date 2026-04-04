defmodule LocksmithTest do
  @moduledoc "Unit tests for Locksmith facade."

  use ExUnit.Case, async: true

  alias Locksmith.Events.{KeyGenerated, KeyVerified}

  # --- generate/2 ---

  describe "generate/2 with :keyphrase" do
    test "returns key data with display_key and key_hash" do
      {:ok, _events, key_data} = Locksmith.generate(:keyphrase)

      assert is_binary(key_data.display_key)
      assert is_binary(key_data.key_hash)
      assert key_data.key_type == :keyphrase
      assert String.length(key_data.key_hash) == 64
    end

    test "emits KeyGenerated event" do
      {:ok, [event], _key_data} = Locksmith.generate(:keyphrase)

      assert %KeyGenerated{} = event
      assert event.key_type == :keyphrase
      assert event.word_count == 6
      assert %DateTime{} = event.timestamp
    end

    test "respects word count option" do
      {:ok, [event], key_data} = Locksmith.generate(:keyphrase, words: 8)

      words = String.split(key_data.display_key, "-")
      assert length(words) == 8
      assert event.word_count == 8
    end

    test "respects custom separator" do
      {:ok, _events, key_data} = Locksmith.generate(:keyphrase, words: 4, separator: " ")

      words = String.split(key_data.display_key, " ")
      assert length(words) == 4
    end
  end

  describe "generate/2 with :hex" do
    test "returns hex key data" do
      {:ok, events, key_data} = Locksmith.generate(:hex)

      assert is_binary(key_data.display_key)
      assert String.match?(key_data.display_key, ~r/^[0-9a-f]+$/)
      assert key_data.key_type == :hex
      assert String.length(key_data.display_key) == 32

      assert [%KeyGenerated{key_type: :hex}] = events
    end

    test "respects byte count option" do
      {:ok, _events, key_data} = Locksmith.generate(:hex, bytes: 32)

      assert String.length(key_data.display_key) == 64
    end
  end

  # --- verify/2 ---

  describe "verify/2" do
    test "succeeds with correct key" do
      {:ok, _events, key_data} = Locksmith.generate(:keyphrase)

      assert {:ok, [%KeyVerified{}]} = Locksmith.verify(key_data.display_key, key_data.key_hash)
    end

    test "fails with wrong key" do
      {:ok, _events, key_data} = Locksmith.generate(:keyphrase)

      assert {:error, :invalid_key, [%Locksmith.Events.KeyRejected{}]} =
               Locksmith.verify("WRONG-KEY-HERE", key_data.key_hash)
    end

    test "case insensitive" do
      {:ok, _events, key_data} = Locksmith.generate(:keyphrase)

      lower = String.downcase(key_data.display_key)
      assert {:ok, _events} = Locksmith.verify(lower, key_data.key_hash)
    end

    test "whitespace tolerant" do
      {:ok, _events, key_data} = Locksmith.generate(:keyphrase)

      padded = "  #{key_data.display_key}  "
      assert {:ok, _events} = Locksmith.verify(padded, key_data.key_hash)
    end

    test "works with hex keys" do
      {:ok, _events, key_data} = Locksmith.generate(:hex)

      assert {:ok, [%KeyVerified{}]} = Locksmith.verify(key_data.display_key, key_data.key_hash)
    end

    test "full round-trip: generate then verify" do
      {:ok, [gen_event], key_data} = Locksmith.generate(:keyphrase, words: 8)
      {:ok, [verify_event]} = Locksmith.verify(key_data.display_key, key_data.key_hash)

      assert gen_event.key_hash == verify_event.key_hash
    end
  end
end
