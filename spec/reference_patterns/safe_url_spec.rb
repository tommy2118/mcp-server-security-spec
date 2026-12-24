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

  it "accepts a public IPv4 address mapped into IPv6" do
    expect(validation.safe_url?("https://[::ffff:8.8.8.8]/")).to be(true)
  end

  # A range that is too wide would refuse one of these.
  %w[
    100.63.255.255 100.128.0.1 168.63.129.17 192.0.1.1 198.17.255.255 198.20.0.1 223.255.255.255
    [2001:200::1] [2003::1] [3fff:1000::1]
  ].each do |host|
    it "accepts #{host}, a public address next to a blocked range" do
      expect(validation.safe_url?("https://#{host}/")).to be(true)
    end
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
    "the Alibaba Cloud metadata address" => "https://100.100.100.200/",
    "the Azure platform address" => "https://168.63.129.16/",
    "the shared address space" => "https://100.64.0.1/",
    "an IETF protocol assignment" => "https://192.0.0.192/",
    "the first documentation range" => "https://192.0.2.1/",
    "the second documentation range" => "https://198.51.100.1/",
    "the third documentation range" => "https://203.0.113.1/",
    "the old 6to4 relay range" => "https://192.88.99.1/",
    "the benchmarking range" => "https://198.18.0.1/",
    "IPv4 multicast" => "https://224.0.0.1/",
    "the reserved IPv4 range" => "https://240.0.0.1/",
    "the AWS metadata address inside a NAT64 address" => "https://[64:ff9b::a9fe:a9fe]/",
    "the AWS metadata address inside a local NAT64 address" => "https://[64:ff9b:1::a9fe:a9fe]/",
    "the AWS metadata address inside a 6to4 address" => "https://[2002:a9fe:a9fe::1]/",
    "a Teredo address" => "https://[2001:0:4136:e378::1]/",
    "an IPv6 documentation address" => "https://[2001:db8::1]/",
    "an address in the newer IPv6 documentation range" => "https://[3fff::1]/",
    "an unassigned IPv6 address" => "https://[4000::1]/",
    "an old IPv6 site-local address" => "https://[fec0::1]/",
    "IPv6 multicast" => "https://[ff02::1]/"
  }.each do |description, url|
    it "rejects #{description}" do
      expect(validation.safe_url?(url)).to be(false)
    end
  end
end
