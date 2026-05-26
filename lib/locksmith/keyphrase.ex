defmodule Locksmith.Keyphrase do
  @moduledoc """
  Word-based key generation for memorable authentication keys.

  Uses a curated 256-word list (8 bits of entropy per word). A 6-word
  keyphrase provides 48 bits of entropy, sufficient for authentication
  keys whose verification cost is gated by Argon2id (see `Locksmith.Key`).

  ## Entropy

  | Words | Bits | Combinations |
  |-------|------|-------------|
  | 4     | 32   | ~4 billion |
  | 6     | 48   | ~281 trillion |
  | 8     | 64   | ~18 quintillion |
  """

  @wordlist ~w(
    ACID ACRE AGED ALSO ARCH AREA ARMY ATOM
    BACK BAND BASE BEAM BEAT BELL BEND BIRD
    BITE BLOW BLUE BOLT BOMB BOND BONE BOOK
    BORN BOWL BULK BURN BUZZ CAGE CAKE CALM
    CAME CAMP CARD CASE CAST CAVE CELL CHIP
    CITE CITY CLAD CLAN CLAY CLIP CLUB CLUE
    COAL COAT CODE COIL COIN COLD COLE COME
    CONE COOK COOL COPE COPY CORD CORE CORN
    COST COUP CREW CROP CROW CULT CURE CURL
    DARK DART DASH DATA DAWN DEAD DEAL DEAR
    DEBT DECK DEED DEEP DEER DEMO DENY DESK
    DIAL DICE DIET DIME DIRE DIRT DISC DISH
    DOCK DOME DONE DOOM DOOR DOSE DOWN DRAG
    DRAW DROP DRUM DUAL DUEL DUKE DULL DUNE
    DUST DUTY EACH EARN EASE EAST EDGE EMIT
    EPIC EURO EVEN EVER EVIL EXAM EXEC EXIT
    FACE FACT FADE FAIL FAIR FAKE FALL FAME
    FANG FARE FARM FAST FATE FEAR FEAT FEED
    FEEL FELL FELT FEND FILE FILL FILM FIND
    FINE FIRE FIRM FISH FLAG FLAT FLED FLEW
    FLIP FLOW FLUX FOAM FOLD FOLK FOND FOOL
    FOOT FORK FORM FORT FOUL FOUR FREE FROM
    FUEL FULL FUND FURY FUSE GAIT GALE GAME
    GANG GATE GAVE GAZE GEAR GENE GIFT GIRL
    GLAD GLOW GLUE GOAT GOLD GOLF GONE GOOD
    GRAB GRAY GREW GRID GRIM GRIP GROW GULF
    GUST HACK HAIL HAIR HALF HALT HAND HANG
    HARD HARM HARP HASH HATE HAUL HAVE HAWK
    HEAD HEAP HEAR HEAT HEEL HELD HELM HELP
    HERB HERD HERE HERO HIGH HIKE HILL HINT
    HIRE HOLD HOLE HOME HOOK HOPE HORN HOST
    HOUR HUGE HULL HUNG HUNT HURT HYMN ICON
  )

  @wordlist_size length(@wordlist)

  @doc """
  Generates a random keyphrase.

  ## Parameters

  * `word_count`: number of words (default: 6)
  * `separator`: word separator (default: "-")

  ## Returns

  Uppercase keyphrase string (e.g. `"AMBER-FROST-DELTA-NINE-WOLF-APEX"`).
  """
  @spec generate(pos_integer(), String.t()) :: String.t()
  def generate(word_count \\ 6, separator \\ "-") do
    random_bytes = :crypto.strong_rand_bytes(word_count)

    random_bytes
    |> :binary.bin_to_list()
    |> Enum.map_join(separator, fn byte -> Enum.at(@wordlist, rem(byte, @wordlist_size)) end)
  end

  @doc "Returns the number of words in the wordlist."
  @spec wordlist_size() :: pos_integer()
  def wordlist_size, do: @wordlist_size

  @doc "Returns the entropy in bits for a given word count."
  @spec entropy_bits(pos_integer()) :: float()
  def entropy_bits(word_count) do
    word_count * :math.log2(@wordlist_size)
  end
end
