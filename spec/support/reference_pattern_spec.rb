RSpec.describe ReferencePattern do
  def fenced(*sources)
    sources.map { |source| "```ruby\n#{source}\n```\n" }.join("\nProse.\n\n")
  end

  it "evaluates the sample that defines the method" do
    document = fenced("def other = :other", "module Greeting\n  def self.greet = :hello\nend")

    pattern = described_class.defining(:greet, document: document)

    expect(pattern::Greeting.greet).to eq(:hello)
  end

  it "evaluates samples together when one calls a method of the other" do
    document = fenced("def greet = :hello", "def greet_twice = [greet, greet]")

    greeter = Object.new.extend(described_class.defining(:greet, :greet_twice, document: document))

    expect(greeter.greet_twice).to eq(%i[hello hello])
  end

  it "keeps the require lines of a sample" do
    document = fenced("require 'open3'\n\ndef greet = :hello")

    expect(described_class.source_defining(:greet, document: document)).to start_with("require 'open3'")
  end

  it "says so when no sample defines the method" do
    expect { described_class.defining(:greet, document: fenced("greet")) }
      .to raise_error(described_class::NotFound, /No Ruby sample defines greet.*renamed/)
  end

  it "says so when several samples define the method" do
    document = fenced("def greet = :hello", "def greet = :goodbye")

    expect { described_class.defining(:greet, document: document) }
      .to raise_error(described_class::Ambiguous, /2 Ruby samples define greet.*Keep one/)
  end

  context "when a sample prints lines that would run a shell" do
    include_context "with a temporary root"

    it "does not run them", :aggregate_failures do
      called = File.join(root, "called")
      backticked = File.join(root, "backticked")
      document = fenced("def greet = :hello\nsystem('touch #{called}')\n`touch #{backticked}`")

      described_class.defining(:greet, document: document)

      expect(File).not_to exist(called)
      expect(File).not_to exist(backticked)
    end
  end
end
