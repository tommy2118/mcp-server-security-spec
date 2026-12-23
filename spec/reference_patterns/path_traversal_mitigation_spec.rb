RSpec.describe "THREAT_MODEL.md section 6 path traversal mitigation" do
  include_context "with a temporary root"

  subject(:tool) { Object.new.extend(ReferencePattern.defining(:call, document: section)) }

  # Several samples in the threat model define call, so only this section is searched.
  # The sample names /projects as its root; the temporary root takes its place.
  let(:section) do
    threat_model = File.read(File.expand_path("../../THREAT_MODEL.md", __dir__), encoding: "UTF-8")
    threat_model[/^## 6\. .*?(?=^## 7\. )/m].sub('"/projects"', root.inspect)
  end

  it "returns the content of a file inside the root" do
    write_file("data", "lesson.txt")

    expect(tool.call(file_path: "lesson.txt")).to eq(content: "content")
  end

  it "rejects a file outside the root" do
    write_file("outside", "key")

    expect { tool.call(file_path: "../outside/key") }.to raise_error(SecurityError)
  end

  it "rejects a file in a sibling directory whose name starts with the root's name" do
    write_file("data-secret", "key")

    expect { tool.call(file_path: "../data-secret/key") }.to raise_error(SecurityError)
  end

  it "rejects a symlink to a file outside the root" do
    File.symlink(write_file("outside", "key"), File.join(root, "link"))

    expect { tool.call(file_path: "link") }.to raise_error(SecurityError)
  end
end
