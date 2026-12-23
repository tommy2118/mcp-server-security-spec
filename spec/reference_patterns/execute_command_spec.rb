RSpec.describe "SPEC.md 15.4 execute_command" do
  include_context "with a temporary root"

  subject(:executor) { Object.new.extend(ReferencePattern.defining(:execute_command)) }

  # Every payload only touches this file. It sits inside the root, so that a check on
  # paths outside the root cannot be the reason a payload is refused.
  let(:marker) { File.join(root, "marker") }

  def execute(*command)
    executor.execute_command(*command, allowed_root: root)
  end

  it "runs a permitted command in the root and returns its result" do
    File.write(File.join(root, "lesson.txt"), "content")

    expect(execute("ls")).to eq(stdout: "lesson.txt\n", stderr: "", exit_code: 0)
  end

  it "rejects a command that is not permitted", :aggregate_failures do
    expect { execute("touch", marker) }.to raise_error(SecurityError)
    expect(File).not_to exist(marker)
  end

  %w[-exec -execdir].each do |action|
    it "rejects find #{action}, which runs any command", :aggregate_failures do
      expect { execute("find", root, "-maxdepth", "0", action, "touch", marker, ";") }
        .to raise_error(SecurityError)
      expect(File).not_to exist(marker)
    end
  end

  it "rejects a git alias that runs any command", :aggregate_failures do
    expect { execute("git", "-c", "alias.run=!touch #{marker}", "run") }.to raise_error(SecurityError)
    expect(File).not_to exist(marker)
  end

  it "rejects a path outside the root" do
    outside = File.join(workspace, "outside").tap { |path| Dir.mkdir(path) }

    expect { execute("ls", outside) }.to raise_error(SecurityError)
  end

  it "rejects a path that leaves the root through a symlink" do
    File.symlink(workspace, File.join(root, "link"))

    expect { execute("ls", "link") }.to raise_error(SecurityError)
  end
end
