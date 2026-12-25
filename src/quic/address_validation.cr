module QUIC
  # When a server makes clients prove that they are at the address they claim,
  # by means of a Retry packet. It costs a round trip, but until then the server
  # does not spend memory. See `Config#address_validation`.
  enum AddressValidation
    # Trust everyone; `Config#max_connections` is all that limits a flood of
    # forged addresses.
    Never
    # While `Config#handshake_limit` handshakes or more are in progress.
    UnderLoad
    Always
  end
end
