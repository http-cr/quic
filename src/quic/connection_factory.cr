require "openssl"

module QUIC
  # :nodoc:
  # Factory for creating ngtcp2 client and server connections.
  #
  # `ConnectionFactory` encapsulates the complexity of creating QUIC connections,
  # handling TLS setup, crypto context creation, path initialization, Connection ID
  # generation, and connection state management.
  #
  # ## Lifecycle
  #
  # 1. **Create**: Call `#create_client` or `#create_server` to create a connection
  # 2. **Use**: Use the returned `ConnectionResult` to manage the QUIC session
  # 3. **Destroy**: Call `#destroy` when done to clean up resources in proper order
  #
  # ## Usage
  #
  # ```
  # # Setup
  # settings = Ngtcp2::Settings.new
  # transport_params = Ngtcp2::TransportParams.new
  # ssl_context = OpenSSL::SSL::Context::Client.new
  #
  # factory = QUIC::ConnectionFactory.new(settings, transport_params, ssl_context)
  #
  # # Create client connection
  # result = factory.create_client(
  #   local_address: local_addr,
  #   remote_address: remote_addr,
  #   callbacks: callbacks,
  #   hostname: "example.com"
  # )
  #
  # # Use the connection
  # connection = result.connection
  # # ... perform QUIC operations ...
  #
  # # Clean up when done
  # factory.destroy(result.connection, result.crypto_context)
  # ```
  #
  # Typically used internally by `Session`. Advanced users can use it directly
  # for custom connection management.
  class ConnectionFactory
    # :nodoc:
    # Result of connection creation containing all required resources.
    #
    # Bundles together the ngtcp2 connection, path storage, and crypto context.
    # All three components must be kept alive together and destroyed in the
    # correct order (connection first, then crypto context).
    #
    # ```
    # result = factory.create_client(local_addr, remote_addr, callbacks)
    # conn = result.connection
    # path = result.path_storage
    # factory.destroy(conn, result.crypto_context)
    # ```
    struct ConnectionResult
      # The ngtcp2 QUIC connection handle.
      #
      # ```
      # conn = result.connection
      # ```
      getter connection : Ngtcp2::Connection

      # Path storage containing local and remote addresses.
      #
      # ```
      # path_storage = result.path_storage
      # ```
      getter path_storage : Ngtcp2::PathStorage

      # TLS crypto context (`nil` if TLS is not used).
      #
      # ```
      # if crypto = result.crypto_context
      #   ssl = crypto.ssl
      # end
      # ```
      getter crypto_context : Ngtcp2::CryptoContext?

      # Creates a new connection result.
      #
      # - *connection*: The ngtcp2 connection
      # - *path_storage*: Path storage with addresses
      # - *crypto_context*: Optional crypto context for TLS
      #
      # ```
      # result = QUIC::ConnectionFactory::ConnectionResult.new(connection, path_storage, crypto_context)
      # ```
      def initialize(@connection, @path_storage, @crypto_context = nil)
      end
    end

    # Creates a new connection factory.
    #
    # - *settings*: ngtcp2 settings to use for connections
    # - *transport_params*: Transport parameters for QUIC connections
    # - *ssl_context*: Optional SSL context for TLS (`nil` for testing without TLS)
    #
    # ```
    # factory = QUIC::ConnectionFactory.new(settings, transport_params, ssl_context)
    # ```
    def initialize(
      @settings : Ngtcp2::Settings,
      @transport_params : Ngtcp2::TransportParams,
      @ssl_context : OpenSSL::SSL::Context?,
    )
    end

    # Creates a client connection.
    #
    # Sets up a QUIC client connection with TLS, generating random Connection IDs
    # and initializing the crypto context.
    #
    # - *local_address*: Local IP address and port
    # - *remote_address*: Remote server IP address and port
    # - *callbacks*: ngtcp2 callbacks for connection events
    # - *hostname*: Optional SNI hostname for TLS (recommended for clients)
    #
    # Returns a `ConnectionResult` containing the connection and associated resources.
    #
    # ```
    # result = factory.create_client(
    #   local_address: local_addr,
    #   remote_address: remote_addr,
    #   callbacks: callbacks,
    #   hostname: "example.com"
    # )
    # ```
    def create_client(
      local_address : Socket::IPAddress,
      remote_address : Socket::IPAddress,
      callbacks : Ngtcp2::Callbacks,
      hostname : String? = nil,
    ) : ConnectionResult
      path_storage = Ngtcp2::PathStorage.new(local_address, remote_address)
      dcid = Ngtcp2::ConnectionID.random
      scid = Ngtcp2::ConnectionID.random

      crypto_context = setup_crypto_context(:client, hostname: hostname)

      # FFI layer handles boxing callbacks internally
      connection = Ngtcp2::Connection.client_new(
        dcid: dcid,
        scid: scid,
        path: path_storage.path,
        version: QUIC::PROTO_VER_V1,
        callbacks: callbacks,
        settings: @settings,
        transport_params: @transport_params
      )

      finalize_connection(connection, crypto_context)

      ConnectionResult.new(connection, path_storage, crypto_context)
    end

    # Creates a server connection.
    #
    # Sets up a QUIC server connection with TLS, using the provided Connection IDs
    # and client's chosen QUIC version.
    #
    # - *local_address*: Local IP address and port
    # - *remote_address*: Remote client IP address and port
    # - *callbacks*: ngtcp2 callbacks for connection events
    # - *dcid*: Destination Connection ID (from client Initial packet)
    # - *scid*: Source Connection ID (generated by server)
    # - *client_version*: QUIC version chosen by the client
    #
    # Returns a `ConnectionResult` containing the connection and associated resources.
    #
    # ```
    # result = factory.create_server(
    #   local_address: local_addr,
    #   remote_address: remote_addr,
    #   callbacks: callbacks,
    #   dcid: dcid,
    #   scid: scid,
    #   client_version: QUIC::PROTO_VER_V1
    # )
    # ```
    def create_server(
      local_address : Socket::IPAddress,
      remote_address : Socket::IPAddress,
      callbacks : Ngtcp2::Callbacks,
      dcid : Ngtcp2::ConnectionID,
      scid : Ngtcp2::ConnectionID,
      client_version : UInt32,
    ) : ConnectionResult
      path_storage = Ngtcp2::PathStorage.new(local_address, remote_address)

      crypto_context = setup_crypto_context(:server)

      # FFI layer handles boxing callbacks internally
      connection = Ngtcp2::Connection.server_new(
        dcid: dcid,
        scid: scid,
        path: path_storage.path,
        version: client_version,
        callbacks: callbacks,
        settings: @settings,
        transport_params: @transport_params
      )

      finalize_connection(connection, crypto_context)

      ConnectionResult.new(connection, path_storage, crypto_context)
    end

    # Destroys a connection and cleans up resources in proper order.
    #
    # **CRITICAL**: Resources must be destroyed in the correct order:
    # 1. First destroy the connection
    # 2. Then destroy the crypto context
    #
    # Destroying in the wrong order can cause crashes or resource leaks.
    #
    # - *connection*: The ngtcp2 connection to destroy
    # - *crypto_context*: The crypto context to destroy (can be nil)
    #
    # This method should be called when closing a session to ensure all
    # ngtcp2 and OpenSSL resources are properly released.
    #
    # ```
    # factory.destroy(result.connection, result.crypto_context)
    # ```
    def destroy(connection : Ngtcp2::Connection, crypto_context : Ngtcp2::CryptoContext?)
      connection.destroy
      # Explicitly destroy CryptoContext AFTER connection to ensure proper cleanup order
      crypto_context.try &.destroy
    end

    private def setup_crypto_context(mode : Symbol, hostname : String? = nil) : Ngtcp2::CryptoContext?
      ssl_ctx = @ssl_context
      return unless ssl_ctx

      case mode
      when :client
        client_ctx = ssl_ctx.as(OpenSSL::SSL::Context::Client)
        Ngtcp2::CryptoContext.client(client_ctx, hostname: hostname)
      when :server
        server_ctx = ssl_ctx.as(OpenSSL::SSL::Context::Server)
        Ngtcp2::CryptoContext.server(server_ctx)
      else
        raise "Invalid mode: #{mode}"
      end
    end

    private def finalize_connection(connection : Ngtcp2::Connection, crypto_context : Ngtcp2::CryptoContext?)
      return unless crypto_context

      crypto_context.connection_handle = connection.to_unsafe.as(Pointer(Void))
      connection.tls_native_handle = crypto_context.to_unsafe
    end
  end
end
