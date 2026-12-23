require "fileutils"
require "tmpdir"

# An allowed root with a workspace around it, so a spec can place files outside the root.
# The path is resolved because a macOS temp directory sits behind a symlink.
RSpec.shared_context "with a temporary root" do
  let(:workspace) { File.realpath(Dir.mktmpdir) }
  let(:root) { File.join(workspace, "data") }

  before { Dir.mkdir(root) }
  after { FileUtils.remove_entry(workspace) }

  def write_file(*segments)
    File.join(workspace, *segments).tap do |path|
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, "content")
    end
  end
end
