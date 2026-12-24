RSpec.describe "SPEC.md 7.2 validate_configuration!" do
  let(:my_mcp) { ReferencePattern.defining(:validate_configuration!)::MyMcp }

  before { my_mcp.const_set(:ConfigurationError, Class.new(StandardError)) }

  # The sample leaves these three readers to the server's own Configuration.
  def configuration(api_key)
    readers = Module.new do
      define_method(:api_key) { api_key }
      define_method(:backend_url) { "https://api.example.com" }
      define_method(:production?) { true }
    end
    my_mcp::Configuration.new.extend(readers)
  end

  it "accepts a production key" do
    expect { configuration("live-key").validate_configuration! }.not_to raise_error
  end

  {
    "a missing key" => [nil, "BACKEND_API_KEY is required"],
    "an empty key" => ["", "BACKEND_API_KEY is required"],
    "a development key" => ["dev-key", "Development API key cannot be used in production"],
    "a key with a line break inside it" => ["live\nkey", "BACKEND_API_KEY contains a control character"]
  }.each do |description, (api_key, message)|
    it "rejects #{description}, without showing it" do
      expect { configuration(api_key).validate_configuration! }.to raise_error(my_mcp::ConfigurationError, message)
    end
  end
end
