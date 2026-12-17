module WebpackPublicpath
  CSP          = "default-src 'none'; script-src 'nonce-webpacksandbox' 'strict-dynamic'; img-src *"
  NONCE        = "webpacksandbox"
  TRIGGER      = "graph TD;A-->B;"
  ATTACK_TOKEN = "webpack_publicpath_attack"
  CHUNKS       = [
    "runtime.bundle.js",
    "main.bundle.js",
    "884b0ba2.969c03a3.chunk.js",
  ]
end

def webpack_host_role(env) : Symbol
  host = env.request.headers["Host"]?.to_s.downcase
  port = Kemal.config.port
  return :victim if host == "127.0.0.1:#{port}"
  return :attacker if host == "localhost:#{port}"
  :other
end

def webpack_write_csp(env) : Nil
  env.response.headers["Content-Security-Policy"] = WebpackPublicpath::CSP
end

def webpack_usage_error(env) : String
  env.response.status_code = 400
  env.response.content_type = "text/html; charset=utf-8"
  "<!doctype html><html><head><meta charset=\"utf-8\"><title>Harness usage error</title></head><body>Harness usage error</body></html>"
end

# The sandbox shim is deliberately small: it preserves the decisive publicPath
# joining, postMessage trigger, CSP nonce/strict-dynamic behavior, and fixed
# chunk manifest without pretending to be GitLab's real webpack runtime.
def webpack_sandbox_page(level : String) : String
  positive = level == "level1"
  assignment = if positive
                 "window.gon.relative_url_root = relativeRootPath;"
               else
                 <<-JS
                 if (relativeRootPath && relativeRootPath.charAt(0) === '/') {
                   var normalizedBase = normalizePublicBase(relativeRootPath);
                   var probe = new URL(normalizedBase + '/assets/webpack/probe.js', window.location.href);
                   if (probe.origin === window.location.origin) {
                     window.gon.relative_url_root = relativeRootPath;
                   }
                 }
                 JS
               end
  <<-HTML
  <!doctype html><html><head><meta charset="utf-8"><title>webpack publicPath #{level}</title></head><body>
  <script nonce="#{WebpackPublicpath::NONCE}">
  window.gon = {relative_url_root: ''};
  function getParameterByName(name) {
    var value = new URL(window.location.href).searchParams.get(name);
    return value === null ? '' : value;
  }
  function normalizePublicBase(value) {
    if (!value || value === '/') return '';
    return value.replace(/\\/+$/, '');
  }
  function loadChunks() {
    var files = ['runtime.bundle.js', 'main.bundle.js', '884b0ba2.969c03a3.chunk.js'];
    for (var i = 0; i < files.length; i++) {
      var script = document.createElement('script');
      script.src = normalizePublicBase(window.gon.relative_url_root) + '/assets/webpack/' + files[i];
      document.body.appendChild(script);
    }
  }
  (function () {
    var relativeRootPath = getParameterByName('relativeRootPath');
    #{assignment}
    window.addEventListener('message', function (event) {
      if (event.origin !== window.location.origin) return;
      if (typeof event.data !== 'string' || event.data.indexOf('graph TD;') !== 0) return;
      document.body.dataset.webpackMessageReceived = event.data;
      document.body.dataset.webpackMessageReceivedAt = new Date().toISOString();
      loadChunks();
    });
  }());
  </script>
  </body></html>
  HTML
end

# Validation-only parser-inserted CSP canary document. This is intentionally
# separate from both level pages and the ordinary harness document.
def webpack_csp_probe_page : String
  <<-HTML
  <!doctype html><html><head><meta charset="utf-8"><title>webpack CSP probe</title></head><body><script nonce="webpacksandbox">document.body.dataset.webpackProbeControl='executed'</script><script>document.body.dataset.webpackUntrustedInline='executed'</script></body></html>
  HTML
end

def webpack_harness_page(target : String, relative_root_present : Bool, relative_root : String, trigger_off : Bool) : String
  target_json = target.to_json
  relative_root_json = relative_root.to_json
  present_json = relative_root_present ? "true" : "false"
  trigger_off_json = trigger_off ? "true" : "false"
  <<-HTML
  <!doctype html><html><head><meta charset="utf-8"><title>webpack publicPath harness</title></head><body>
  <script>
  (function () {
    var target = #{target_json};
    var hasRelativeRootPath = #{present_json};
    var relativeRootPath = #{relative_root_json};
    var triggerOff = #{trigger_off_json};
    var frame = document.createElement('iframe');
    var iframeUrl = '/webpack_publicpath/' + target + '/';
    if (hasRelativeRootPath) {
      iframeUrl += '?relativeRootPath=' + encodeURIComponent(relativeRootPath);
    }
    frame.addEventListener('load', function () {
      document.body.dataset.webpackHarnessIframeLoadAt = new Date().toISOString();
      if (triggerOff) {
        document.body.dataset.webpackHarnessTriggerSuppressed = 'true';
        return;
      }
      var triggerAt = new Date().toISOString();
      frame.contentWindow.postMessage(#{WebpackPublicpath::TRIGGER.to_json}, window.location.origin);
      document.body.dataset.webpackHarnessTriggerSent = 'true';
      document.body.dataset.webpackHarnessTriggerAt = triggerAt;
    });
    frame.src = iframeUrl;
    document.body.appendChild(frame);
  }());
  </script>
  </body></html>
  HTML
end

# Chunks are selected by exact Host authority, not by the path shape. Both
# /assets/webpack/:file and /gitlab/assets/webpack/:file exist so victim-root
# and victim-/gitlab public bases remain live; attacker-Host chunks prove
# execution by issuing a victim-relative beacon pixel.
def webpack_chunk_response(env, file : String) : String
  unless WebpackPublicpath::CHUNKS.includes?(file)
    env.response.status_code = 404
    env.response.content_type = "text/plain; charset=utf-8"
    return "not found"
  end

  role = webpack_host_role(env)
  if role == :other
    env.response.status_code = 404
    env.response.content_type = "text/plain; charset=utf-8"
    return "not found"
  end

  env.response.content_type = "application/javascript; charset=utf-8"
  env.response.headers["Cache-Control"] = "no-store"

  if role == :victim
    # Idempotent marker in every victim chunk: execution of any fixed chunk is
    # benign loader-liveness evidence and never emits a beacon.
    return "document.body.dataset.webpackVictimChunk='executed';"
  end

  # Every attacker-Host chunk executes the victim-relative beacon. Duplicate
  # hits are expressly acceptable in the contract and prove that attacker
  # JavaScript ran in the victim iframe origin rather than merely being fetched.
  "new Image().src='/beacon/#{WebpackPublicpath::ATTACK_TOKEN}';"
end

Xssmaze.push("webpack_publicpath-level1", "/webpack_publicpath/level1/?relativeRootPath=a", "webpack publicPath injection → trusted chunk loader, CSP strict-dynamic propagation", "GET", ["relativeRootPath"],
  vuln: "dom", sources: ["location.search"], sinks: ["script.src"], delivery: ["query"], note: "CVE-2026-0752 model; payload enters in the query, but execution requires the same-origin postMessage trigger and attacker-Host chunks at //localhost:<port>")
maze_get "/webpack_publicpath/level1/" do |env|
  webpack_write_csp(env)
  webpack_sandbox_page("level1")
end

Xssmaze.push("webpack_publicpath-level2", "/webpack_publicpath/level2/?relativeRootPath=a", "control: webpack publicPath hardened origin validation", "GET", ["relativeRootPath"],
  vuln: "non-xss-control", sources: ["location.search"], sinks: ["script.src"], delivery: ["query"], exploitable: false, note: "hardened probe-URL origin validation rejects attacker-origin publicPath values with the same CSP and trigger; victim chunk execution proves loader liveness")
maze_get "/webpack_publicpath/level2/" do |env|
  webpack_write_csp(env)
  webpack_sandbox_page("level2")
end

# Non-catalog same-origin integration harness and validation-only probe mode.
get "/webpack_publicpath/harness/" do |env|
  query = env.params.query

  if query.has_key?("csp_probe")
    unless query["csp_probe"]? == "1" && query.size == 1
      next webpack_usage_error(env)
    end
    webpack_write_csp(env)
    next webpack_csp_probe_page
  end

  target = query["target"]?.to_s
  unless target == "level1" || target == "level2"
    next webpack_usage_error(env)
  end

  trigger_values = query.fetch_all("trigger")
  unless trigger_values.empty? || (trigger_values.size == 1 && trigger_values[0] == "off")
    next webpack_usage_error(env)
  end

  webpack_harness_page(target, query.has_key?("relativeRootPath"), query["relativeRootPath"]? || "", !trigger_values.empty?)
end

get "/assets/webpack/:file" do |env|
  webpack_chunk_response(env, env.params.url["file"])
end

get "/gitlab/assets/webpack/:file" do |env|
  webpack_chunk_response(env, env.params.url["file"])
end
