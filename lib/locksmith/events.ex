defmodule Locksmith.Events do
  @moduledoc """
  Domain event structs for Locksmith authentication lifecycle.
  """

  defmodule KeyGenerated do
    @moduledoc "Emitted when a new authentication key is generated."

    @type t :: %__MODULE__{
            key_hash: String.t(),
            key_type: :keyphrase | :hex,
            word_count: pos_integer() | nil,
            timestamp: DateTime.t(),
            version: pos_integer()
          }

    defstruct [:key_hash, :key_type, :word_count, :timestamp, version: 1]
  end

  defmodule KeyVerified do
    @moduledoc "Emitted when a user successfully verifies their key."

    @type t :: %__MODULE__{
            key_hash: String.t(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }

    defstruct [:key_hash, :timestamp, version: 1]
  end

  defmodule KeyRejected do
    @moduledoc "Emitted when a key verification attempt fails."

    @type t :: %__MODULE__{
            attempted_hash: String.t(),
            reason: atom(),
            timestamp: DateTime.t(),
            version: pos_integer()
          }

    defstruct [:attempted_hash, :reason, :timestamp, version: 1]
  end
end
