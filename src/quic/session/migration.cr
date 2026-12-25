module QUIC
  class Session
    # The result of validating a path that `#migrate` waits for.
    @migration : {Ngtcp2::Path, Ngtcp2::PathValidationResult?}?

    # Whether the server has said that the handshake is complete, too.
    @confirmed = false

    # For clients: moves the connection to another local address, for example that
    # of another network interface. Without *address* the system chooses one, with
    # a new port. Returns when the server has confirmed that the new path works;
    # until then the old one is used.
    #
    # When the system switches to another network by itself, call it without an
    # address.
    #
    # Raises `MigrationError` if it does not work, in which case the connection
    # stays where it was.
    def migrate(address : Socket::IPAddress? = nil) : Nil
      endpoint = @endpoint.as?(ClientEndpoint)
      raise MigrationError.new("Only clients can migrate") unless endpoint
      link = open_link(endpoint, address)
      begin
        path = Ngtcp2::Path.new(link.local_address, remote_address)
        validate(path)
        endpoint.use(link)
      rescue ex
        endpoint.discard(link)
        raise ex
      end
    end

    private def open_link(endpoint, address) : Link
      endpoint.open_link(remote_address, address)
    rescue error : Socket::Error | ArgumentError
      raise MigrationError.new("The address cannot be used: #{error.message}", cause: error)
    end

    private def validate(path : Ngtcp2::Path) : Nil
      deadline = deadline(@config.handshake_timeout)
      synchronize do
        until @confirmed
          check_open
          wait(@changes, deadline) || raise MigrationError.new("The server did not confirm the handshake")
        end
        raise MigrationError.new("The connection is migrating already") if @migration
        begin
          connection.migrate(path)
          @migration = {path, nil}
          # Not in between, because the driver needs the lock.
          wake
          until result = @migration.try(&.last)
            check_open
            wait(@changes)
          end
          raise MigrationError.new("The path to #{path.remote} from #{path.local} does not work") unless result.success?
        rescue error : Ngtcp2::LibraryError
          raise MigrationError.new("The connection cannot migrate: #{error.message}", cause: error)
        ensure
          @migration = nil
        end
      end
    end

    private def path_validated(path, result) : Nil
      @path_changed = true
      return unless (migration = @migration) && migration[0] == path
      @migration = {path, result}
      @changes.wake
    end
  end
end
