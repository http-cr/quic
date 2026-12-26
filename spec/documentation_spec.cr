require "./spec_helper"

# Compiles all examples of the documentation, and checks what they claim.
private module Documentation
  ROOT = Path[__DIR__].parent

  # Older versions of Crystal have execution contexts only if asked to.
  FLAGS = {% if Fiber.has_constant?(:ExecutionContext) %} [] of String {% else %} %w(-Dpreview_mt -Dexecution_context) {% end %}

  # The code blocks of a Markdown file.
  def self.blocks(markdown : String, language = "crystal") : Array(String)
    markdown.scan(/^```#{language}\n(.*?)^```$/m).map(&.[1])
  end

  # The code blocks in the documentation comments of a source file.
  def self.comment_blocks(source : String) : Array(String)
    comments = source.lines.map { |line| line.lstrip.starts_with?('#') ? line.lstrip.lchop('#').lchop(' ') : "" }
    blocks(comments.join('\n'), language: "")
  end

  # Runs a program in the directory with the certificates.
  def self.run(program : String) : {Bool, String}
    file = File.tempfile("example", ".cr", &.puts(program))
    output = IO::Memory.new
    library_path = {ROOT / "src", ROOT / "lib", `crystal env CRYSTAL_PATH`.chomp}.join(Process::PATH_DELIMITER)
    status = Process.run("crystal", ["run", "--no-color", file.path] + FLAGS, output: output, error: output,
      env: {"CRYSTAL_PATH" => library_path, "SSL_CERT_FILE" => (Path[Fixtures::DIRECTORY] / "ca.crt").to_s}, chdir: Fixtures::DIRECTORY)
    {status.success?, output.to_s}
  ensure
    file.try &.delete
  end
end

# All examples, the program in the README first.
private def examples : Array(String)
  examples = Documentation.blocks(File.read(Documentation::ROOT / "README.md"))
  Dir.glob(Documentation::ROOT / "src" / "**" / "*.cr") do |file|
    examples.concat(Documentation.comment_blocks(File.read(file)))
  end
  examples
end

describe "documentation" do
  it "has no loops whose variable is shared by the fibers that they start" do
    examples.each do |example|
      example.should_not match /^( *)while \w+ = [^\n]*\n(?:\1 +[^\n]*\n)*?\1 +[^\n]*\bspawn\b/m
    end
  end

  it "has servers that keep streams apart that come at the same time" do
    servers = examples.compact_map do |example|
      next unless protocol = example.match(/\.handle\("(echo|shout)"\)/)
      # Without binding it.
      {protocol[1], example.lines.take_while { |line| !line.matches?(/\bserver\.(bind|listen)\b/) }.join('\n')}
    end
    servers.size.should eq 3

    program = String.build do |io|
      io.puts %(require "quic"
        def check(server, protocol) : Nil
          server.add_host("localhost", OpenSSL::SSL::Context::Server.new.tap do |context|
            context.certificate_chain = "server.crt"
            context.private_key = "server.key"
          end)
          port = server.bind("localhost", 0).port
          spawn { server.listen }
          right = Atomic(Int32).new(0)
          QUIC::Client.new(alpn: {protocol}).connect("localhost", port) do |session|
            WaitGroup.wait do |group|
              100.times do |index|
                group.spawn do
                  session.open_stream do |stream|
                    stream.read_timeout = 10.seconds
                    stream << "stream " << index
                    stream.close_write
                    right.add(1) if stream.gets_to_end.downcase == "stream \#{index}"
                  end
                rescue error : IO::Error
                  puts error.message
                end
              end
            end
          end
          server.close
          puts right.get
        end)
      servers.each_with_index do |(protocol, code), index|
        code = code.lchop("require \"quic\"")
        io.puts "def server#{index}\n#{code}\nserver\nend\ncheck(server#{index}, #{protocol.inspect})"
      end
    end
    _, output = Documentation.run(program)
    output.should eq "100\n" * servers.size
  end

  it "has a program in the README that works" do
    readme = File.read(Documentation::ROOT / "README.md")
    program = Documentation.blocks(readme).first
    success, output = Documentation.run(program)
    output.should eq Documentation.blocks(readme, "text").first
    success.should be_true
  end

  it "has examples that work" do
    examples = examples().skip(1)
    examples.size.should be > 10

    program = String.build do |io|
      io.puts %(require "quic"\nrequire "spec"
        def any(type : T.class) : T forall T
          value = uninitialized T
          value
        end
        # What the examples connect to.
        CONTEXT = OpenSSL::SSL::Context::Server.new
        CONTEXT.certificate_chain = "server.crt"
        CONTEXT.private_key = "server.key"
        SERVER = QUIC::Server.new(CONTEXT)
        SERVER.handle("echo") do |session|
          session.handle_streams { |stream| stream << stream.gets_to_end }
        end
        PORT = SERVER.bind("localhost", 0).port
        spawn { SERVER.listen })
      examples.each_with_index do |example, index|
        claims = example.includes?("# =>")
        example = example.gsub("4433", "PORT")
        code = example.gsub(/^([^\n]+?) +# => ([^\n]*)$/m) { "(#{$1}).inspect.should eq((#{$2}).inspect)" } if claims
        # Definitions cannot be nested, and are only compiled if called.
        if definition = example.match(/\Adef (\w+)\((.*)\) :/)
          arguments = definition[2].scan(/ : ([\w:]+(?:\(\w+\))?)/).map { |type| "any(#{type[1]})" }
          next io.puts "#{example}\n#{definition[1]}(#{arguments.join(", ")}) if ARGV.size > 100"
        end
        next io.puts "module Example#{index}\n#{example}\nend" if example.starts_with?("class ")
        io.puts "def example#{index}\n#{code || example}\nend"
        io.puts claims ? "example#{index}" : "example#{index} if ARGV.size > 100"
      end
      io.puts %(puts "done")
    end
    _, output = Documentation.run(program)
    output.lines.first?.should eq("done"), output
  end
end
