require "./spec_helper"

describe "logviewer expansion" do
  it "serves bare log viewers without requiring prior state" do
    ["/logviewer/level1/", "/logviewer/level2/"].each do |path|
      get path
      response.status_code.should eq 200
      response.body.should contain("Operations log viewer")
      response.body.should contain("log is empty")
    end
  end

  it "stores User-Agent through the auxiliary collector and renders it raw on level1" do
    payload = "<em>log-spec</em>"
    get "/logviewer/level1/collect", headers: HTTP::Headers{"User-Agent" => payload}
    response.status_code.should eq 200
    get "/logviewer/level1/"
    response.body.should contain("<td class='user-agent'>#{payload}</td>")
  end

  it "escapes the same stored User-Agent on level2" do
    payload = "<em>log-spec</em>"
    get "/logviewer/level2/collect", headers: HTTP::Headers{"User-Agent" => payload}
    response.status_code.should eq 200
    get "/logviewer/level2/"
    response.body.should contain("&lt;em&gt;log-spec&lt;/em&gt;")
    response.body.should_not contain("<td class='user-agent'>#{payload}</td>")
  end
end
