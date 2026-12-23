RSpec.describe "SPEC.md 9.2 sanitize_params" do
  subject(:logging) { ReferencePattern.defining(:sanitize_params)::MyMcp::Logging }

  it "keeps ordinary values" do
    expect(logging.sanitize_params({ query: "boating", limit: 10 })).to eq({ query: "boating", limit: 10 })
  end

  it "redacts a value whose key names a credential" do
    params = { password: "example-value", "X-Api_Key" => "example-value" }

    expect(logging.sanitize_params(params)).to eq({ password: "[REDACTED]", "X-Api_Key" => "[REDACTED]" })
  end

  it "redacts a credential inside a nested hash" do
    params = { user: { name: "Pat", password: "example-value" } }

    expect(logging.sanitize_params(params)).to eq({ user: { name: "Pat", password: "[REDACTED]" } })
  end

  it "redacts a credential inside a list" do
    params = { accounts: [{ id: 7, token: "example-value" }] }

    expect(logging.sanitize_params(params)).to eq({ accounts: [{ id: 7, token: "[REDACTED]" }] })
  end

  it "keeps a string of 200 characters" do
    expect(logging.sanitize_params({ body: "a" * 200 })).to eq({ body: "a" * 200 })
  end

  it "truncates a longer string to its first 200 characters" do
    params = { body: "#{'a' * 200}b" }

    expect(logging.sanitize_params(params)).to eq({ body: "#{'a' * 200}[TRUNCATED]" })
  end
end
