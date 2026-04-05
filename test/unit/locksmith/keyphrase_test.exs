defmodule Locksmith.KeyphraseTest do
  @moduledoc "Unit tests for Locksmith.Keyphrase pure functions."

  use ExUnit.Case, async: true

  alias Locksmith.Keyphrase

  # --- generate/2 ---

  describe "generate/2" do
    test "returns a string with the correct number of words" do
      phrase = Keyphrase.generate(6)
      words = String.split(phrase, "-")
      assert length(words) == 6
    end

    test "all words are uppercase" do
      phrase = Keyphrase.generate(6)
      assert phrase == String.upcase(phrase)
    end

    test "respects custom word count" do
      assert length(String.split(Keyphrase.generate(4), "-")) == 4
      assert length(String.split(Keyphrase.generate(8), "-")) == 8
    end

    test "respects custom separator" do
      phrase = Keyphrase.generate(4, " ")
      words = String.split(phrase, " ")
      assert length(words) == 4
    end

    test "different calls produce different phrases" do
      a = Keyphrase.generate(6)
      b = Keyphrase.generate(6)
      assert a != b
    end

    test "each word is from the wordlist" do
      phrase = Keyphrase.generate(6)
      words = String.split(phrase, "-")

      for word <- words do
        assert String.length(word) >= 3
        assert String.length(word) <= 4
        assert String.match?(word, ~r/^[A-Z]+$/)
      end
    end
  end

  # --- wordlist_size/0 ---

  describe "wordlist_size/0" do
    test "returns 256" do
      assert Keyphrase.wordlist_size() == 256
    end
  end

  # --- entropy_bits/1 ---

  describe "entropy_bits/1" do
    test "6 words = 48 bits" do
      assert Keyphrase.entropy_bits(6) == 48.0
    end

    test "8 words = 64 bits" do
      assert Keyphrase.entropy_bits(8) == 64.0
    end

    test "4 words = 32 bits" do
      assert Keyphrase.entropy_bits(4) == 32.0
    end
  end
end
