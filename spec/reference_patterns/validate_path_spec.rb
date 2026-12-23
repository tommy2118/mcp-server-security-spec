RSpec.describe "SPEC.md 15.4 validate_path!" do
  include_context "with a temporary root"

  subject(:validator) { Object.new.extend(ReferencePattern.defining(:validate_path!)) }

  # A plain rescue in a tool has to catch a refusal, so it is a StandardError.
  let(:refusal) { "Access denied: path is outside the allowed directory or cannot be resolved" }

  def validate(path, allowed_root: root)
    validator.validate_path!(path, allowed_root: allowed_root)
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

  it "resolves a relative path against the root" do
    lesson = write_file("data", "lesson.txt")

    expect(validate("lesson.txt")).to eq(lesson)
  end

  it "accepts a root that is a symlink" do
    lesson = write_file("data", "lesson.txt")
    linked_root = File.join(workspace, "linked").tap { |link| File.symlink(root, link) }

    expect(validate("lesson.txt", allowed_root: linked_root)).to eq(lesson)
  end

  it "accepts a root that ends in a slash" do
    lesson = write_file("data", "lesson.txt")

    expect(validate(lesson, allowed_root: "#{root}/")).to eq(lesson)
  end

  it "rejects a path whose parent directory does not exist, without naming the server's path" do
    expect { validate("missing/lesson.txt") }.to raise_error(StandardError, refusal)
  end

  it "rejects a file outside the root" do
    expect { validate(write_file("outside", "key")) }.to raise_error(StandardError, refusal)
  end

  it "rejects a file in a sibling directory whose name starts with the root's name" do
    expect { validate(write_file("data-secret", "key")) }.to raise_error(StandardError, refusal)
  end

  it "rejects a new file in a sibling directory whose name starts with the root's name" do
    Dir.mkdir("#{root}-secret")

    expect { validate("#{root}-secret/new-key") }.to raise_error(StandardError, refusal)
  end

  it "rejects a symlink to an existing file outside the root" do
    link = File.join(root, "link")
    File.symlink(write_file("outside", "key"), link)

    expect { validate(link) }.to raise_error(StandardError, refusal)
  end

  it "rejects a symlink to a file outside the root that does not exist yet" do
    link = File.join(root, "dangling")
    File.symlink(File.join(workspace, "not-yet-created"), link)

    expect { validate(link) }.to raise_error(StandardError, refusal)
  end
end
