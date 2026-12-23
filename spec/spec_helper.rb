# ReferencePattern drops the require lines of a sample, so the libraries they use are loaded here.
require "ipaddr"
require "open3"
require "resolv"
require "uri"

require_relative "support/reference_pattern"
require_relative "support/temporary_root"
require_relative "support/threat_model"

RSpec.configure do |config|
  config.disable_monkey_patching!
  config.order = :random
end
