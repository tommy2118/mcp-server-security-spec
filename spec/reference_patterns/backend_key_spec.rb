require "json"
require "socket"

RSpec.describe "SPEC.md 7.2 GraphqlClient" do
  subject(:client) { my_mcp::GraphqlClient }

  let(:my_mcp) { ReferencePattern.defining(:connection)::MyMcp }
  let(:configuration) { Struct.new(:backend_url, :api_key).new("http://127.0.0.1:#{backend.addr[1]}", "old-key") }
  let(:backend) { TCPServer.new("127.0.0.1", 0) }
  let(:received) { Queue.new }
  let(:status) { "200 OK" }

  before do
    my_mcp.define_singleton_method(:configuration, &method(:configuration))
    @answering = Thread.new { loop { answer(backend.accept) } }
  end

  after do
    @answering.kill
    backend.close
  end

  # A real backend on a local port, because a stand-in for Faraday would only prove the stand-in.
  def answer(socket)
    headers = socket.gets("\r\n\r\n").scan(/^([^:\r\n]+): ([^\r\n]*)/).to_h.transform_keys(&:downcase)
    received << { key: headers["x-api-key"], body: JSON.parse(socket.read(headers["content-length"].to_i)) }
    socket.write("HTTP/1.1 #{status}\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"data\":{}}")
  ensure
    socket.close
  end

  it "returns the backend's answer to the query and its variables", :aggregate_failures do
    expect(client.execute("query { id }", variables: { "id" => 1 })).to eq("data" => {})
    expect(received.pop(timeout: 5)[:body]).to eq("query" => "query { id }", "variables" => { "id" => 1 })
  end

  it "sends a replaced key on the next request" do
    client.execute("{ __typename }")
    configuration.api_key = "new-key"
    client.execute("{ __typename }")

    expect(Array.new(2) { received.pop(timeout: 5)[:key] }).to eq(%w[old-key new-key])
  end

  context "when the backend refuses the key" do
    let(:status) { "401 Unauthorized" }

    it "raises an error that does not show the key" do
      expect { client.execute("{ __typename }") }.to raise_error(Faraday::UnauthorizedError) { |error|
        expect("#{error.message} #{error.inspect} #{error.response}").not_to include("old-key")
      }
    end
  end
end
