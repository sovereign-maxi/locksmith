defmodule Locksmith.EventsTest do
  @moduledoc "Unit tests for Locksmith.Events structs."

  use ExUnit.Case, async: true

  alias Locksmith.Events.{KeyGenerated, KeyRejected, KeyVerified}

  describe "KeyGenerated" do
    test "has expected fields" do
      event = %KeyGenerated{
        key_hash: "abc123",
        key_type: :keyphrase,
        word_count: 6,
        timestamp: DateTime.utc_now()
      }

      assert event.key_hash == "abc123"
      assert event.key_type == :keyphrase
      assert event.word_count == 6
      assert event.version == 1
    end
  end

  describe "KeyVerified" do
    test "has expected fields" do
      event = %KeyVerified{
        key_hash: "abc123",
        timestamp: DateTime.utc_now()
      }

      assert event.key_hash == "abc123"
      assert event.version == 1
    end
  end

  describe "KeyRejected" do
    test "has expected fields" do
      event = %KeyRejected{
        attempted_hash: "bad123",
        reason: :invalid_key,
        timestamp: DateTime.utc_now()
      }

      assert event.attempted_hash == "bad123"
      assert event.reason == :invalid_key
      assert event.version == 1
    end
  end
end
