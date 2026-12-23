require "prism"

# A Ruby sample in SPEC.md, or in another document a spec passes in. It is evaluated from
# the document's own text so that a spec exercises what a reader copies.
class ReferencePattern
  DOCUMENT_PATH = File.expand_path("../../SPEC.md", __dir__)
  RUBY_FENCE = /^```ruby\n(.*?)^```$/m

  # Any other top-level code is dropped: some samples print a line that would run a shell.
  # The right side of an assignment still runs.
  KEPT_NODES = [
    Prism::ClassNode, Prism::ConstantWriteNode, Prism::DefNode,
    Prism::LocalVariableWriteNode, Prism::ModuleNode
  ].freeze

  NotFound = Class.new(StandardError)
  Ambiguous = Class.new(StandardError)

  def self.defining(method_name, document: File.read(DOCUMENT_PATH, encoding: "UTF-8"))
    matches = document.scan(RUBY_FENCE).flatten.map { |source| new(source) }
                      .select { |pattern| pattern.defines?(method_name) }
    raise NotFound, "No Ruby sample defines #{method_name}. Was it renamed?" if matches.empty?
    raise Ambiguous, "#{matches.size} Ruby samples define #{method_name}. Keep one." if matches.size > 1

    matches.first.to_module
  end

  def initialize(source)
    @program = Prism.parse(source).value
  end

  def defines?(method_name)
    definitions_within(@program).include?(method_name)
  end

  def to_module
    Module.new.tap { |namespace| namespace.module_eval(kept_source) }
  end

  private

  def definitions_within(node)
    own_name = node.is_a?(Prism::DefNode) ? [node.name] : []
    own_name + node.compact_child_nodes.flat_map { |child| definitions_within(child) }
  end

  def kept_source
    @program.statements.body.select { |node| KEPT_NODES.include?(node.class) }.map(&:slice).join("\n")
  end
end
