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

describe "documentation" do
  it "has a program in the README that works" do
    readme = File.read(Documentation::ROOT / "README.md")
    program = Documentation.blocks(readme).first
    success, output = Documentation.run(program)
    output.should eq Documentation.blocks(readme, "text").first
    success.should be_true
  end

  it "has examples that work" do
    examples = Documentation.blocks(File.read(Documentation::ROOT / "README.md")).skip(1)
    Dir.glob(Documentation::ROOT / "src" / "**" / "*.cr") do |file|
      examples.concat(Documentation.comment_blocks(File.read(file)))
    end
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
          while stream = session.accept_stream
            stream << stream.gets_to_end
            stream.close
          end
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
        io.puts "def example#{index}\n#{code || example}\nend"
        io.puts claims ? "example#{index}" : "example#{index} if ARGV.size > 100"
      end
      io.puts %(puts "done")
    end
    _, output = Documentation.run(program)
    output.lines.first?.should eq("done"), output
  end
end
