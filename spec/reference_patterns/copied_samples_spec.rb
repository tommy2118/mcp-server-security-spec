require "open3"
require "rbconfig"

# RSpec or another sample may already have loaded a library that a sample forgets to require,
# so each sample runs in a Ruby process of its own.
RSpec.describe "A sample copied into a new Ruby file" do
  def output_of(source, call)
    output, error, status = Open3.capture3({ "RUBYOPT" => nil }, RbConfig.ruby, stdin_data: "#{source}\np(#{call})\n")
    status.success? ? output : error
  end

  it "runs safe_url? from SPEC.md 8.1" do
    source = ReferencePattern.source_defining(:safe_url?)

    expect(output_of(source, 'MyMcp::UrlValidation.safe_url?("https://127.0.0.1/")')).to eq("false\n")
  end

  it "runs RequestState from SPEC.md 2.2" do
    source = ReferencePattern.source_defining(:issue)
    call = 'MyMcp::RequestState.new(key: "k" * 32).then { |states| ' \
           'states.verify(states.issue(1, user: "pat", request: {}), user: "pat", request: {}) }'

    expect(output_of(source, call)).to eq("1\n")
  end

  it "runs execute_command from SPEC.md 15.4" do
    source = ReferencePattern.source_defining(:validate_path!, :execute_command)

    expect(output_of(source, 'execute_command("ls", allowed_root: Dir.pwd)[:exit_code]')).to eq("0\n")
  end

  it "runs the command injection mitigation from THREAT_MODEL.md section 7" do
    section = ThreatModel.section(7).gsub("/var/log/app.log", File::NULL)
    source = ReferencePattern.source_defining(:call, document: section)

    expect(output_of(source, 'call(pattern: "failed")[:content]')).to eq("\"\"\n")
  end
end
