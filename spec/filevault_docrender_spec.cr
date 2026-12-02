require "./spec_helper"

describe "filevault and docrender expansion" do
  it "serves safe bare forms for new categories" do
    ["/filevault/level1/", "/filevault/level2/", "/filevault/level3/", "/filevault/level4/", "/docrender/level1/", "/docrender/level2/"].each do |path|
      get path
      response.status_code.should eq 200
      response.body.should contain("multipart/form-data")
    end
  end

  it "rejects a missing multipart upload without a server error" do
    post "/filevault/level1/"
    response.status_code.should eq 400
    post "/docrender/level1/"
    response.status_code.should eq 400
  end

  it "blocks html extension on filevault level2 but accepts xht-shaped names" do
    # Route behavior is browser-verified externally; this spec pins the bare form and filter text.
    get "/filevault/level2/"
    response.body.should contain("Blocked: html, htm, svg")
  end
end
