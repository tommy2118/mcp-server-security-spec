RSpec.describe "SPEC.md 15.4 validate_path!" do
  include_context "with a temporary root"

  subject(:validator) { Object.new.extend(ReferencePattern.defining(:validate_path!)) }

  def validate(path)
    validator.validate_path!(path, allowed_root: root)
  end

  def write_file(*segments)
    File.join(workspace, *segments).tap do |path|
      FileUtils.mkdir_p(File.dirname(path))
      File.write(path, "content")
    end
  end

  it "returns the path of an existing file inside the root" do
    lesson = write_file("data", "lesson.txt")

    expect(validate(lesson)).to eq(lesson)
  end

  it "returns the path of a new file inside the root" do
    new_lesson = File.join(root, "new-lesson.txt")

    expect(validate(new_lesson)).to eq(new_lesson)
  end

  it "returns the path of the root itself" do
    expect(validate(root)).to eq(root)
  end

  it "rejects a file outside the root" do
    expect { validate(write_file("outside", "key")) }.to raise_error(SecurityError)
  end

  it "rejects a file in a sibling directory whose name starts with the root's name" do
    expect { validate(write_file("data-secret", "key")) }.to raise_error(SecurityError)
  end

  it "rejects a new file in a sibling directory whose name starts with the root's name" do
    Dir.mkdir("#{root}-secret")

    expect { validate("#{root}-secret/new-key") }.to raise_error(SecurityError)
  end

  it "rejects a symlink to an existing file outside the root" do
    link = File.join(root, "link")
    File.symlink(write_file("outside", "key"), link)

    expect { validate(link) }.to raise_error(SecurityError)
  end

  it "rejects a symlink to a file outside the root that does not exist yet" do
    link = File.join(root, "dangling")
    File.symlink(File.join(workspace, "not-yet-created"), link)

    expect { validate(link) }.to raise_error(SecurityError)
  end
end
