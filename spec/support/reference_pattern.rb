require "prism"

# Ruby samples in SPEC.md, or in another document a spec passes in. They are evaluated from
# the document's own text so that a spec exercises what a reader copies.
class ReferencePattern
  DOCUMENT_PATH = File.expand_path("../../SPEC.md", __dir__)
  RUBY_FENCE = /^```ruby\n(.*?)^```$/m

  # Any other top-level code is dropped, except require: some samples print a line that would
  # run a shell. The right side of an assignment still runs.
  KEPT_NODES = [Prism::ClassNode, Prism::ConstantWriteNode, Prism::DefNode, Prism::ModuleNode].freeze

  NotFound = Class.new(StandardError)
  Ambiguous = Class.new(StandardError)

  # Pass several methods when one sample calls a method that another sample defines.
  def self.defining(*method_names, document: specification)
    Module.new.tap { |namespace| namespace.module_eval(source_defining(*method_names, document: document)) }
  end

  def self.source_defining(*method_names, document: specification)
    patterns = document.scan(RUBY_FENCE).flatten.map { |source| new(source) }
    method_names.map { |method_name| only_one(patterns, method_name).kept_source }.join("\n")
  end

  def self.only_one(patterns, method_name)
    matches = patterns.select { |pattern| pattern.defines?(method_name) }
    raise NotFound, "No Ruby sample defines #{method_name}. Was it renamed?" if matches.empty?
    raise Ambiguous, "#{matches.size} Ruby samples define #{method_name}. Keep one." if matches.size > 1

    matches.first
  end
  private_class_method :only_one

  def self.specification
    File.read(DOCUMENT_PATH, encoding: "UTF-8")
  end
  private_class_method :specification

  def initialize(source)
    @program = Prism.parse(source).value
  end

  def defines?(method_name)
    definitions_within(@program).include?(method_name)
  end

  def kept_source
    @program.statements.body.select { |node| kept?(node) }.map(&:slice).join("\n")
  end

  private

  def definitions_within(node)
    own_name = node.is_a?(Prism::DefNode) ? [node.name] : []
    own_name + node.compact_child_nodes.flat_map { |child| definitions_within(child) }
  end

  def kept?(node)
    KEPT_NODES.include?(node.class) || (node.is_a?(Prism::CallNode) && node.name == :require)
  end
end
