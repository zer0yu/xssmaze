require "./spec_helper"

describe "filedom expansion" do
  it "serves bare file input pages without requiring state" do
    ["/filedom/level1/", "/filedom/level2/"].each do |path|
      get path
      response.status_code.should eq 200
      response.body.should contain("type='file'")
      response.body.should contain("Selected file:")
    end
  end

  it "uses innerHTML for File.name on level1" do
    get "/filedom/level1/"
    response.body.should contain("innerHTML =")
    response.body.should contain("selected-file")
    response.body.should contain("+ f.name +")
  end

  it "uses textContent for File.name on level2" do
    get "/filedom/level2/"
    response.body.should contain("p.textContent = 'Selected file: ' + f.name")
    response.body.should_not contain("innerHTML = '<p class=")
  end
end
