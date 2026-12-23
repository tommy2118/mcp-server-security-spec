# One numbered section of THREAT_MODEL.md. Several samples there define call, so a spec
# passes a single section to ReferencePattern.
module ThreatModel
  PATH = File.expand_path("../../THREAT_MODEL.md", __dir__)

  def self.section(number)
    File.read(PATH, encoding: "UTF-8")[/^## #{number}\. .*?(?=^## #{number + 1}\. )/m]
  end
end
