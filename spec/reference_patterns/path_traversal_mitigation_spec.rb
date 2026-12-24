require "timeout"

RSpec.describe "THREAT_MODEL.md section 6 path traversal mitigation" do
  include_context "with a temporary root"

  subject(:tool) { Object.new.extend(ReferencePattern.defining(:call, document: section)) }

  # The sample names /projects as its root; the temporary root takes its place.
  let(:section) { ThreatModel.section(6).sub('"/projects"', root.inspect) }

  # A plain rescue in a tool has to catch a refusal, so it is a StandardError.
  let(:refusal) { "Access denied: path is outside the allowed directory or cannot be resolved" }

  it "returns the content of a file inside the root" do
    write_file("data", "lesson.txt")

    expect(tool.call(file_path: "lesson.txt")).to eq(content: "content")
  end

  it "rejects a file that does not exist, without naming the server's path" do
    expect { tool.call(file_path: "missing.txt") }.to raise_error(StandardError, refusal)
  end

  it "rejects a file outside the root" do
    write_file("outside", "key")

    expect { tool.call(file_path: "../outside/key") }.to raise_error(StandardError, refusal)
  end

  it "rejects a file in a sibling directory whose name starts with the root's name" do
    write_file("data-secret", "key")

    expect { tool.call(file_path: "../data-secret/key") }.to raise_error(StandardError, refusal)
  end

  it "rejects a symlink to a file outside the root" do
    File.symlink(write_file("outside", "key"), File.join(root, "link"))

    expect { tool.call(file_path: "link") }.to raise_error(StandardError, refusal)
  end

  describe "a path inside the root that is not a readable file" do
    let(:refusal) { "Access denied: path is not a readable file" }

    it "rejects the root itself, without naming the server's path" do
      expect { tool.call(file_path: ".") }.to raise_error(StandardError, refusal)
    end

    it "rejects a folder, without naming the server's path" do
      Dir.mkdir(File.join(root, "lessons"))

      expect { tool.call(file_path: "lessons") }.to raise_error(StandardError, refusal)
    end

    it "rejects a named pipe, which would make the read wait" do
      File.mkfifo(File.join(root, "pipe"))

      expect { Timeout.timeout(2) { tool.call(file_path: "pipe") } }.to raise_error(StandardError, refusal)
    end

    it "rejects a file that the server has no permission to read, without naming the server's path" do
      path = write_file("data", "private.txt")
      File.chmod(0o000, path)
      skip "This user can read every file" if File.readable?(path)

      expect { tool.call(file_path: "private.txt") }.to raise_error(StandardError, refusal)
    end
  end
end
