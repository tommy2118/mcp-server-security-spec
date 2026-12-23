require "timeout"

RSpec.describe "SPEC.md 8.1 safe_url?" do
  subject(:validation) { ReferencePattern.defining(:safe_url?)::MyMcp::UrlValidation }

  # The sample asks the system resolver, which can wait for minutes when DNS is unreachable.
  around { |example| Timeout.timeout(15) { example.run } }

  it "accepts https to a public IPv4 address" do
    expect(validation.safe_url?("https://8.8.8.8/")).to be(true)
  end

  it "accepts https to a public IPv6 address" do
    expect(validation.safe_url?("https://[2606:4700:4700::1111]/")).to be(true)
  end

  it "rejects http, which section 3.4 does not accept by default" do
    expect(validation.safe_url?("http://8.8.8.8/")).to be(false)
  end

  it "rejects a URL with no host" do
    expect(validation.safe_url?("https:no-host")).to be(false)
  end

  it "rejects a host that does not resolve" do
    expect(validation.safe_url?("https://no-such-host.invalid/")).to be(false)
  end

  {
    "IPv4 loopback" => "https://127.0.0.1/",
    "the 10.0.0.0/8 private range" => "https://10.0.0.1/",
    "the 172.16.0.0/12 private range" => "https://172.16.0.1/",
    "the 192.168.0.0/16 private range" => "https://192.168.0.1/",
    "the 0.0.0.0/8 range" => "https://0.0.0.0/",
    "an IPv6 unique local address" => "https://[fd00::1]/",
    "an IPv6 link-local address" => "https://[fe80::1]/",
    "IPv6 loopback" => "https://[::1]/",
    "the unspecified IPv6 address, which can reach loopback" => "https://[::]/",
    "loopback written as one decimal number" => "https://2130706433/",
    "loopback in short form" => "https://127.1/",
    "the AWS metadata address" => "https://169.254.169.254/",
    "the AWS metadata address mapped into IPv6" => "https://[::ffff:169.254.169.254]/",
    "the Alibaba Cloud metadata address" => "https://100.100.100.200/"
  }.each do |description, url|
    it "rejects #{description}" do
      expect(validation.safe_url?(url)).to be(false)
    end
  end
end
