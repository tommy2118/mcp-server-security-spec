RSpec.describe "SPEC.md 2.2 RequestState" do
  subject(:request_states) { sample.new(key: "k" * 32, lifetime: 60, clock: clock) }

  let(:sample) { ReferencePattern.defining(:issue)::MyMcp::RequestState }
  let(:clock) { Struct.new(:now).new(Time.at(1_000_000)) }
  let(:state) { { "step" => "confirmed" } }
  let(:request) { transfer("to" => "alice", "amount" => 10) }
  let!(:issued) { request_states.issue(state, user: "pat", request: request) }

  # Every cause has the same message, so each example changes one thing from a valid retry.
  let(:be_rejected) { raise_error(sample::Rejected, "Invalid or expired requestState") }

  def transfer(arguments)
    { "method" => "tools/call", "name" => "transfer", "arguments" => arguments }
  end

  def verify(value, user: "pat", request: self.request)
    request_states.verify(value, user: user, request: request)
  end

  def accepted?(value)
    verify(value)
    true
  rescue sample::Rejected
    false
  end

  it "returns the state to the same user for the same request" do
    expect(verify(issued)).to eq(state)
  end

  it "accepts the same arguments in another order" do
    expect(verify(issued, request: transfer("amount" => 10, "to" => "alice"))).to eq(state)
  end

  it "accepts the same request with symbol keys, which some SDKs give to a tool" do
    symbols = { method: "tools/call", name: "transfer", arguments: { to: "alice", amount: 10 } }

    expect(verify(issued, request: symbols)).to eq(state)
  end

  # A lenient decoder reads some changed values as the original, so this tries every character.
  it "rejects every value that differs from the issued one in one character" do
    alphabet = [*"A".."Z", *"a".."z", *"0".."9", "+", "/", "=", ".", "-", "_"]
    changed = issued.each_char.with_index.flat_map do |original, index|
      (alphabet - [original]).map { |character| issued.dup.tap { |value| value[index] = character } }
    end

    expect(changed.select { |value| accepted?(value) }).to be_empty
  end

  it "rejects a value signed with another key" do
    forged = sample.new(key: "x" * 32, lifetime: 60, clock: clock).issue(state, user: "pat", request: request)

    expect { verify(forged) }.to be_rejected
  end

  {
    "is missing" => nil,
    "is empty" => "",
    "has no signature" => "e30=",
    "is not valid UTF-8" => "\xff.abc",
    "is a number" => 7,
    "is a hash" => { "step" => "confirmed" },
    "is a list" => ["e30=", "abc"]
  }.each do |description, value|
    it "rejects a value that #{description}" do
      expect { verify(value) }.to be_rejected
    end
  end

  it "accepts a value in the last second of its lifetime" do
    clock.now += 59

    expect(verify(issued)).to eq(state)
  end

  it "rejects a value at the end of its lifetime" do
    clock.now += 60

    expect { verify(issued) }.to be_rejected
  end

  it "gives a value a lifetime of five minutes by default" do
    request_states = sample.new(key: "k" * 32, clock: clock)
    issued = request_states.issue(state, user: "pat", request: request)
    clock.now += 300

    expect { request_states.verify(issued, user: "pat", request: request) }.to be_rejected
  end

  it "rejects a value issued to another user" do
    expect { verify(issued, user: "sam") }.to be_rejected
  end

  {
    "arguments" => { "arguments" => { "to" => "mallory", "amount" => 10 } },
    "tool" => { "name" => "delete_account" },
    "method" => { "method" => "prompts/get" }
  }.each do |part, change|
    it "rejects a value issued for another #{part}" do
      expect { verify(issued, request: request.merge(change)) }.to be_rejected
    end
  end

  # A client can send 1e400, which Ruby reads as infinity and cannot write as JSON.
  it "rejects a retry whose arguments cannot be written as JSON" do
    expect { verify(issued, request: transfer("to" => "alice", "amount" => Float::INFINITY)) }.to be_rejected
  end

  it "rejects a value issued for another resource" do
    reading = { "method" => "resources/read", "uri" => "file:///lesson" }
    issued_for_lesson = request_states.issue(state, user: "pat", request: reading)

    expect { verify(issued_for_lesson, request: reading.merge("uri" => "file:///answers")) }.to be_rejected
  end

  it "accepts a user made of an issuer and a subject, and rejects the subject from another issuer", :aggregate_failures do
    issued_to_pair = request_states.issue(state, user: ["https://one.example", "pat"], request: request)

    expect(verify(issued_to_pair, user: ["https://one.example", "pat"])).to eq(state)
    expect { verify(issued_to_pair, user: ["https://two.example", "pat"]) }.to be_rejected
  end

  # A failed user lookup would otherwise give every caller the same user.
  [nil, "", false, [], ["https://one.example", nil], ["https://one.example", ""], { "subject" => nil }].each do |user|
    it "does not issue or verify a value for the user #{user.inspect}", :aggregate_failures do
      refused = raise_error(ArgumentError, "user must be a string, or a list of strings, with no empty part")

      expect { request_states.issue(state, user: user, request: request) }.to refused
      expect { verify(issued, user: user) }.to refused
    end
  end

  [nil, "k" * 31].each do |key|
    it "does not accept a key of #{key.to_s.bytesize} bytes" do
      expect { sample.new(key: key) }.to raise_error(ArgumentError, "key must have 32 bytes or more")
    end
  end
end
