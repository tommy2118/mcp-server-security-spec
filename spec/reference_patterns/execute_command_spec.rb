RSpec.describe "SPEC.md 15.4 execute_command" do
  include_context "with a temporary root"

  # The command sample checks its paths with the validate_path! sample.
  subject(:executor) { Object.new.extend(ReferencePattern.defining(:validate_path!, :execute_command)) }

  # Every payload only touches this file. It sits inside the root, so that a check on
  # paths outside the root cannot be the reason a payload is refused.
  let(:marker) { File.join(root, "marker") }

  def execute(*command)
    executor.execute_command(*command, allowed_root: root)
  end

  it "runs a permitted command in the root and returns its result" do
    write_file("data", "lesson.txt")

    expect(execute("ls", "lesson.txt")).to eq(stdout: "lesson.txt\n", stderr: "", exit_code: 0)
  end

  {
    "touch" => ->(marker) { [marker] },
    "find" => ->(marker) { [".", "-exec", "touch", marker, ";"] },
    "git" => ->(marker) { ["-c", "alias.run=!touch #{marker}", "run"] }
  }.each do |command, arguments|
    it "rejects #{command}, which is not a permitted command", :aggregate_failures do
      expect { execute(command, *arguments.call(marker)) }
        .to raise_error(StandardError, "Command not permitted: #{command}")
      expect(File).not_to exist(marker)
    end
  end

  it "rejects an option" do
    expect { execute("ls", "-la") }.to raise_error(StandardError, "Option not permitted: -la")
  end

  it "rejects an option that holds a path" do
    expect { execute("ls", "-I/missing/path") }
      .to raise_error(StandardError, "Option not permitted: -I/missing/path")
  end

  context "with a path outside the root" do
    let(:refusal) { "Access denied: path is outside the allowed directory or cannot be resolved" }

    it "rejects a sibling directory whose name starts with the root's name" do
      write_file("data-secret", "key")

      expect { execute("ls", "../data-secret") }.to raise_error(StandardError, refusal)
    end

    it "rejects a path that leaves the root through a symlink" do
      File.symlink(workspace, File.join(root, "link"))

      expect { execute("ls", "link") }.to raise_error(StandardError, refusal)
    end
  end
end
