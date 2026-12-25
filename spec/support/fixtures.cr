# TLS configurations with the certificates of spec/fixtures.
module Fixtures
  DIRECTORY = File.expand_path("#{__DIR__}/../fixtures")
  ALPN      = {"spec"}

  # Issued by the CA. "server" is for localhost, server.example, 127.0.0.1 and
  # ::1, and "other" for other.example and *.wild.example.
  def self.server_context(name = "server") : OpenSSL::SSL::Context::Server
    context = OpenSSL::SSL::Context::Server.new
    context.certificate_chain = "#{DIRECTORY}/#{name}.crt"
    context.private_key = "#{DIRECTORY}/#{name}.key"
    context
  end

  # Trusts the CA.
  def self.client_context : OpenSSL::SSL::Context::Client
    context = OpenSSL::SSL::Context::Client.new
    context.ca_certificates = "#{DIRECTORY}/ca.crt"
    context
  end

  def self.client(alpn = ALPN, config = QUIC::Config.new, verify_certificate = nil) : QUIC::Client
    QUIC::Client.new(alpn: alpn, tls: client_context, config: config, verify_certificate: verify_certificate)
  end

  def self.certificate(name : String) : QUIC::Certificate
    pem = File.read("#{DIRECTORY}/#{name}.crt")
    QUIC::Certificate.new(Base64.decode(pem.lines.reject(&.starts_with?("-----")).join))
  end
end
