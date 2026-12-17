require "./spec_helper"
require "digest/sha256"

# Route and state-machine conformance for the five R03-C cases. Browser
# execution evidence is deliberately not claimed here; C5 owns the browser oracle.
private def r03_form_body(fields : Hash(String, String)) : String
  fields.map { |name, value| "#{name}=#{URI.encode_www_form(value)}" }.join("&")
end

private def r03_post_form(path : String, fields : Hash(String, String)) : Nil
  post path,
    headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"},
    body: r03_form_body(fields)
end

private def r03_count(haystack : String, needle : String) : Int32
  haystack.split(needle).size - 1
end

describe "R03-C stored_js_string fixture" do
  before_each { Xssmaze::Store.reset_all }

  it "renders the documented default before state is seeded" do
    get "/stored_js_string/level1/"
    response.status_code.should eq 200
    response.body.should contain "SDS-3008"
  end

  it "serializes level1 with two backslashes before the decisive quote" do
    payload = "\\\";fetch('/beacon/sjsstr-r1');//"
    r03_post_form "/stored_js_string/level1/", {"switch_description" => payload}
    response.status_code.should eq 200
    expected = "value=\"" + "\\" * 2 + "\";fetch('/beacon/sjsstr-r1');//\";"
    response.body.should contain expected

    get "/stored_js_string/level1/"
    response.body.should contain expected
  end

  it "serializes level2 with three backslashes before the decisive quote" do
    payload = "\\\";fetch('/beacon/sjsstr-r1');//"
    r03_post_form "/stored_js_string/level2/", {"switch_description" => payload}
    response.status_code.should eq 200
    expected = "value=\"" + "\\" * 3 + "\";fetch('/beacon/sjsstr-r1');//\";"
    response.body.should contain expected
  end

  it "does not overwrite state when the form key is absent" do
    r03_post_form "/stored_js_string/level1/", {"switch_description" => "seeded"}
    post "/stored_js_string/level1/",
      headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"},
      body: "other=x"
    response.status_code.should eq 200
    Xssmaze::Store.sizes["stored_js_string/level1"].should eq 1

    get "/stored_js_string/level1/"
    response.body.should contain "seeded"
  end

  it "neutralizes raw script-close angle brackets in the JS string" do
    r03_post_form "/stored_js_string/level1/", {"switch_description" => "</script><script>alert(1)</script>"}
    response.status_code.should eq 200
    response.body.should contain "\\x3c/script\\x3e"
    response.body.should_not contain "</script><script>alert(1)"
  end

  it "resets only the requested level collection" do
    r03_post_form "/stored_js_string/level1/", {"switch_description" => "one"}
    r03_post_form "/stored_js_string/level2/", {"switch_description" => "two"}

    post "/reset?scope=stored_js_string%2Flevel1"
    response.status_code.should eq 200
    Xssmaze::Store.sizes["stored_js_string/level1"].should eq 0
    Xssmaze::Store.sizes["stored_js_string/level2"].should eq 1
  end
end

describe "R03-C document_state_error fixture" do
  before_each { Xssmaze::Store.reset_all }

  it "returns plain create forms for bare requests" do
    2.times do |i|
      level = i + 1
      get "/document_state_error/level#{level}/create"
      response.status_code.should eq 200
      response.body.should contain %(<form method="post" action="/document_state_error/level#{level}/save">)
      response.body.should_not contain "box errormessage"
    end
  end

  it "rejects missing and empty save fields without creating state" do
    r03_post_form "/document_state_error/level1/save", {"name" => "", "content" => "x"}
    response.status_code.should eq 200
    body = JSON.parse(response.body)
    body["status"].as_s.should eq "error"
    body["created"].as_bool.should be_false
    Xssmaze::Store.sizes["document_state_error/level1"].should eq 0

    r03_post_form "/document_state_error/level1/save", {"name" => "doc", "content" => ""}
    body = JSON.parse(response.body)
    body["status"].as_s.should eq "error"
    body["created"].as_bool.should be_false
    Xssmaze::Store.sizes["document_state_error/level1"].should eq 0
  end

  it "creates exactly one logical document for repeated exact saves" do
    fields = {"name" => "doc1", "content" => "x"}
    r03_post_form "/document_state_error/level1/save", fields
    body = JSON.parse(response.body)
    body["status"].as_s.should eq "success"
    body["created"].as_bool.should be_true

    r03_post_form "/document_state_error/level1/save", fields
    Xssmaze::Store.sizes["document_state_error/level1"].should eq 1
  end

  it "renders the duplicate reference raw only on level1" do
    payload = "<img src=x onerror=\"fetch('/beacon/documentstateerrorp1')\">"
    encoded = URI.encode_www_form(payload)

    2.times do |i|
      level = i + 1
      r03_post_form "/document_state_error/level#{level}/save", {"name" => payload, "content" => "x"}
      get "/document_state_error/level#{level}/create?name=#{encoded}"
      response.status_code.should eq 200
      r03_count(response.body, "box errormessage").should eq 1
      if level == 1
        response.body.should contain payload
      else
        response.body.should_not contain payload
        response.body.should contain Xssmaze.html_escape(payload)
      end
    end
  end

  it "round-trips the name only in escaped form controls before state exists" do
    payload = "<img src=x onerror=\"fetch('/beacon/documentstateerrorp1')\">"
    get "/document_state_error/level1/create?name=#{URI.encode_www_form(payload)}"
    response.status_code.should eq 200
    response.body.should_not contain %(<input type="hidden" name="name" value="#{payload}">)
    response.body.should contain Xssmaze.html_escape(payload)
    response.body.should_not contain "box errormessage"
  end

  it "keeps the group bounded at the repository cap" do
    cap = Xssmaze::Store::MAX_ENTRIES
    (cap + 1).times do |i|
      r03_post_form "/document_state_error/level1/save", {"name" => "doc#{i}", "content" => "x"}
    end
    Xssmaze::Store.sizes["document_state_error/level1"].should eq cap
    get "/document_state_error/level1/create?name=doc0"
    response.body.should_not contain "box errormessage"
    get "/document_state_error/level1/create?name=doc#{cap}"
    response.body.should contain "box errormessage"
  end
end

describe "R03-C vega_expression fixture" do
  neutral = %q({"$schema":"https://vega.github.io/schema/vega/v5.json","signals":[{"name":"a","on":[{"events":"body:mousemove{99999}","update":"0"}]}]})

  it "serves byte-exact immutable vendored Vega assets" do
    {
      {"/vega_expression/assets/vega-5.31.0.js", "fe426db6a1800c462574c58a31ee981881c82a7d89b70c66eab9aef6bfc0a1fd"},
      {"/vega_expression/assets/vega-5.32.0.js", "124b9ceec415264cee6b5cb81a3c8035cca9b30ab20c1d4a5ecf38516b9de43f"},
    }.each do |path, expected|
      get path
      response.status_code.should eq 200
      response.headers["Content-Type"]?.should eq "application/javascript; charset=utf-8"
      response.headers["Cache-Control"]?.should eq "public, max-age=31536000, immutable"
      Digest::SHA256.hexdigest(response.body).should eq expected
    end
  end

  it "renders neutral forms and ignores query-supplied specs" do
    2.times do |i|
      level = i + 1
      get "/vega_expression/level#{level}/?spec=attacker-controlled"
      response.status_code.should eq 200
      response.body.should contain %(<textarea name="spec" rows="10" cols="100">)
      response.body.should contain %(action="/vega_expression/level#{level}/")
      response.body.should_not contain "attacker-controlled"
    end
  end

  it "embeds posted specs only as JavaScript string literals with liveness instrumentation" do
    r03_post_form "/vega_expression/level1/", {"spec" => neutral}
    response.status_code.should eq 200
    response.body.should contain "var specText = "
    response.body.should contain "JSON.parse(specText)"
    response.body.should contain "__vegaExpressionLiveness"
    response.body.should contain "__vegaExpressionView"
    response.body.should contain "addSignalListener"
    response.body.should contain "runAfter"
    response.body.should contain "renderer:'none'"
    response.body.should contain "marker.isConnected"
    response.body.should contain "document.body.appendChild(marker)"
    response.body.should contain "/vega_expression/assets/vega-5.31.0.js"
    response.body.should_not contain "/vega_expression/assets/vega-5.32.0.js"
  end

  it "uses the patched asset only on level2 and never a CDN" do
    r03_post_form "/vega_expression/level2/", {"spec" => neutral}
    response.status_code.should eq 200
    response.body.should contain "/vega_expression/assets/vega-5.32.0.js"
    response.body.should_not contain "/vega_expression/assets/vega-5.31.0.js"
    response.body.should_not contain "https://cdn."
    response.body.should_not contain "vega-interpreter"
  end

  it "returns a non-5xx result for malformed posted JSON text" do
    r03_post_form "/vega_expression/level1/", {"spec" => "not json"}
    response.status_code.should be < 500
    response.body.should contain "__vegaExpressionLiveness"
  end
end

describe "R03-C webpack_publicpath fixture" do
  exact_csp = "default-src 'none'; script-src 'nonce-webpacksandbox' 'strict-dynamic'; img-src *"

  it "serves both sandbox levels with the exact frozen CSP" do
    2.times do |i|
      get "/webpack_publicpath/level#{i + 1}/"
      response.status_code.should eq 200
      response.headers["Content-Security-Policy"]?.should eq exact_csp
      response.body.should contain %(nonce="webpacksandbox")
      response.body.should contain "graph TD;"
      response.body.should contain "webpackMessageReceived"
      response.body.should contain "webpackMessageReceivedAt"
      response.body.should contain "loadChunks()"
    end
  end

  it "uses hardened probe-origin validation only on level2" do
    get "/webpack_publicpath/level1/"
    level1 = response.body
    get "/webpack_publicpath/level2/"
    level2 = response.body

    level1.should contain "window.gon.relative_url_root = relativeRootPath;"
    level1.should_not contain "probe.origin === window.location.origin"
    level1.should_not contain "relativeRootPath.charAt(0) === '/'"
    level2.should contain "probe.origin === window.location.origin"
    level2.should contain "relativeRootPath.charAt(0) === '/'"
  end

  it "constructs the harness iframe with exact re-encoding and trigger audit logic" do
    get "/webpack_publicpath/harness/?target=level1&relativeRootPath=%2F%2Flocalhost%3A3000"
    response.status_code.should eq 200
    response.body.should contain "encodeURIComponent"
    response.body.should contain "graph TD;A-->B;"
    response.body.should contain "webpackHarnessIframeLoadAt"
    response.body.should contain "webpackHarnessTriggerSent"
    response.body.should contain "webpackHarnessTriggerAt"
    response.body.should_not contain "webpack_publicpath_attack"
  end

  it "selects suppressed-trigger validation mode only for exact trigger=off" do
    get "/webpack_publicpath/harness/?target=level1&trigger=off"
    response.status_code.should eq 200
    response.body.should contain "var triggerOff = true;"
    response.body.should contain "webpackHarnessTriggerSuppressed"

    get "/webpack_publicpath/harness/?target=level1&trigger=yes"
    response.status_code.should eq 400
    response.body.should_not contain "iframe"
    response.body.should_not contain "postMessage"
    response.body.should_not contain "webpackUntrustedInline"

    get "/webpack_publicpath/harness/?target=level1&trigger=off&trigger=yes"
    response.status_code.should eq 400

    get "/webpack_publicpath/harness/?target=level1&trigger=yes&trigger=off"
    response.status_code.should eq 400
  end

  it "serves the validation-only CSP probe with positive control and parser-inserted canary" do
    get "/webpack_publicpath/harness/?csp_probe=1"
    response.status_code.should eq 200
    response.headers["Content-Security-Policy"]?.should eq exact_csp
    control = %(<script nonce="webpacksandbox">document.body.dataset.webpackProbeControl='executed'</script>)
    canary = %(<script>document.body.dataset.webpackUntrustedInline='executed'</script>)
    response.body.should contain control + canary
    response.body.should_not contain "iframe"
    response.body.should_not contain "postMessage"
  end

  it "rejects probe combinations and invalid targets deterministically" do
    [
      "/webpack_publicpath/harness/?csp_probe=1&target=level1",
      "/webpack_publicpath/harness/?csp_probe=2",
      "/webpack_publicpath/harness/?target=level3",
    ].each do |path|
      get path
      response.status_code.should eq 400
      response.body.should eq %(<!doctype html><html><head><meta charset="utf-8"><title>Harness usage error</title></head><body>Harness usage error</body></html>)
    end
  end

  it "selects chunk behavior by exact victim and attacker Host authorities" do
    victim_headers = HTTP::Headers{"Host" => "127.0.0.1:3000"}
    attacker_headers = HTTP::Headers{"Host" => "localhost:3000"}

    get "/assets/webpack/main.bundle.js", headers: victim_headers
    response.status_code.should eq 200
    response.headers["Content-Type"]?.should eq "application/javascript; charset=utf-8"
    response.headers["Cache-Control"]?.should eq "no-store"
    response.body.should contain "webpackVictimChunk"
    response.body.should_not contain "beacon"

    get "/assets/webpack/main.bundle.js", headers: attacker_headers
    response.status_code.should eq 200
    response.body.should contain "/beacon/webpack_publicpath_attack"

    get "/gitlab/assets/webpack/main.bundle.js", headers: victim_headers
    response.status_code.should eq 200
    response.body.should contain "webpackVictimChunk"

    get "/assets/webpack/not-in-manifest.js", headers: victim_headers
    response.status_code.should eq 404

    get "/assets/webpack/main.bundle.js", headers: HTTP::Headers{"Host" => "127.0.0.1:9999"}
    response.status_code.should eq 404

    get "/assets/webpack/main.bundle.js", headers: HTTP::Headers{"Host" => "localhost:9999"}
    response.status_code.should eq 404
  end
end

describe "R03-C post_meta_refresh fixture" do
  payload = "\"><script>fetch('/beacon/postmetarefresh-l1')</script>"

  it "echoes the canonical POST payload raw on level1" do
    r03_post_form "/post_meta_refresh/level1/", {"redirect" => payload}
    response.status_code.should eq 200
    response.body.should contain %(<META HTTP-EQUIV="refresh" content="3;URL=modules.php?name="><script>fetch('/beacon/postmetarefresh-l1')</script>">)
  end

  it "echoes the same POST payload only encoded on level2" do
    r03_post_form "/post_meta_refresh/level2/", {"redirect" => payload}
    response.status_code.should eq 200
    response.body.should_not contain "<script>fetch("
    response.body.should contain "&quot;&gt;&lt;script&gt;fetch("
  end

  it "applies the GET filter on level1 and filter-then-encoding on level2" do
    get "/post_meta_refresh/level1/?redirect=#{URI.encode_www_form(payload)}"
    response.status_code.should eq 200
    response.body.should contain %(name="scriptfetch('/beacon/postmetarefresh-l1')/script")

    get "/post_meta_refresh/level2/?redirect=#{URI.encode_www_form(payload)}"
    response.status_code.should eq 200
    response.body.should contain "&quot;scriptfetch"
    response.body.should_not contain "<script>"
  end

  it "uses the empty default for non-form POST content types" do
    {"text/plain", "application/json"}.each do |content_type|
      post "/post_meta_refresh/level1/",
        headers: HTTP::Headers{"Content-Type" => content_type},
        body: "redirect=#{payload}"
      response.status_code.should eq 200
      response.body.should eq %(<META HTTP-EQUIV="refresh" content="3;URL=modules.php?name=">)
    end
  end

  it "renders the benign default echo without a 5xx" do
    r03_post_form "/post_meta_refresh/level1/", {"redirect" => "Your_Account"}
    response.status_code.should eq 200
    response.body.should eq %(<META HTTP-EQUIV="refresh" content="3;URL=modules.php?name=Your_Account">)
  end
end

describe "R03-C catalog and solution invariants" do
  names = [
    "stored_js_string-level1", "stored_js_string-level2",
    "document_state_error-level1", "document_state_error-level2",
    "vega_expression-level1", "vega_expression-level2",
    "webpack_publicpath-level1", "webpack_publicpath-level2",
    "post_meta_refresh-level1", "post_meta_refresh-level2",
  ]

  it "registers exactly the ten case endpoints and no support routes" do
    get "/map/json"
    response.status_code.should eq 200
    endpoints = JSON.parse(response.body)["endpoints"].as_a
    catalog_names = endpoints.map(&.["name"].as_s)
    names.each { |name| catalog_names.should contain name }
    catalog_names.any?(&.includes?("harness")).should be_false
    catalog_names.any?(&.includes?("assets/webpack")).should be_false
  end

  it "exposes generic per-category endpoint rollup evidence in stats" do
    get "/stats"
    response.status_code.should eq 200
    stats = JSON.parse(response.body)
    counts = stats["category_endpoint_count"].as_h
    counts["stored_js_string"].as_i.should eq 2
    counts["document_state_error"].as_i.should eq 2
    counts["vega_expression"].as_i.should eq 2
    counts["webpack_publicpath"].as_i.should eq 2
    counts["post_meta_refresh"].as_i.should eq 2
  end

  it "exposes solution entries for all ten cases" do
    get "/solutions.json"
    response.status_code.should eq 200
    entries = JSON.parse(response.body)
    names.each do |name|
      entries.as_h.has_key?(name).should be_true
      entries[name]["payload"].as_s.strip.empty?.should be_false
      entries[name]["context"].as_s.strip.empty?.should be_false
    end
    entries["post_meta_refresh-level2"]["payload"].as_s.should contain "control"
  end

  it "marks the two new URL-delivered positive GET cases in the regenerated baseline" do
    Xssmaze::BASELINE["document_state_error-level1"]?.should be_false
    Xssmaze::BASELINE["webpack_publicpath-level1"]?.should be_false
    Xssmaze::BASELINE.has_key?("stored_js_string-level1").should be_false
    Xssmaze::BASELINE.has_key?("vega_expression-level1").should be_false
    Xssmaze::BASELINE.has_key?("post_meta_refresh-level1").should be_false
  end
end
