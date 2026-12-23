RSpec.describe "THREAT_MODEL.md section 7 command injection mitigation" do
  include_context "with a temporary root"

  subject(:tool) { Object.new.extend(ReferencePattern.defining(:call, document: section)) }

  let(:log) { File.join(root, "app.log") }

  # The sample names /var/log/app.log as its log; a temporary log takes its place.
  let(:section) { ThreatModel.section(7).gsub("/var/log/app.log", log) }

  it "returns the log lines that match the pattern" do
    File.write(log, "started\nfailed\n")

    expect(tool.call(pattern: "fail")).to eq(content: "failed\n")
  end

  it "does not run a command inside the pattern", :aggregate_failures do
    File.write(log, "started\n")
    marker = File.join(root, "marker")

    expect(tool.call(pattern: "; touch #{marker} #")).to eq(content: "")
    expect(File).not_to exist(marker)
  end

  # grep reads -f<file> as "take the patterns from this file"
  it "searches for a pattern that starts with a dash instead of reading it as an option" do
    option = "-f#{write_file("outside", "key")}"
    File.write(log, "content\n#{option}\n")

    expect(tool.call(pattern: option)).to eq(content: "#{option}\n")
  end
end
