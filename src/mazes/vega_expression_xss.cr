module VegaExpression
  VEGA_5_31_0 = {{ read_file("#{__DIR__}/../vendor/vega-5.31.0.js") }}
  VEGA_5_32_0 = {{ read_file("#{__DIR__}/../vendor/vega-5.32.0.js") }}

  # Canonical neutral spec from the C3 contract (136 bytes,
  # sha256 416fa2d69190eb7da1b841de60cb76808c0dbdbbc6129df5117fac8f01ad2b28).
  NEUTRAL_SPEC = %q({"$schema":"https://vega.github.io/schema/vega/v5.json","signals":[{"name":"a","on":[{"events":"body:mousemove{99999}","update":"0"}]}]})
end

# GET is form-only. Query-supplied spec values are deliberately ignored.
def vega_expression_form(level : Int32) : String
  escaped_default = Xssmaze.html_escape(VegaExpression::NEUTRAL_SPEC)
  "<!doctype html><html><head><meta charset='utf-8'><title>Vega expression fixture</title></head><body>
  <h1>Vega expression fixture</h1>
  <form method=\"post\" action=\"/vega_expression/level#{level}/\">
    <textarea name=\"spec\" rows=\"10\" cols=\"100\">#{escaped_default}</textarea>
    <button type=\"submit\">Render spec</button>
  </form>
  </body></html>"
end

# The submitted text is embedded only as a JavaScript string literal. The
# literal is JSON.parse'd in the browser before vega.parse; it is never inserted
# as HTML. The "</" guard prevents script-element termination without changing
# the recovered string because JSON.parse turns `<\/` back into `</`.
def vega_expression_page(spec : String, level : Int32) : String
  asset_version = level == 1 ? "5.31.0" : "5.32.0"
  spec_literal = spec.to_json.gsub("</", "<\\/")

  "<!doctype html><html><head><meta charset='utf-8'><title>Vega expression result</title></head><body>
  <h1>Vega expression result</h1>
  <div id=\"vega-expression-liveness\" data-stage=\"created\"></div>
  <script src=\"/vega_expression/assets/vega-#{asset_version}.js\"></script>
  <script>
  (function() {
    var constructedView = null;
    var marker = document.getElementById('vega-expression-liveness');
    var liveness = {
      stage: 'created',
      vegaVersion: (window.vega && vega.version) || null,
      jsonParsed: false,
      vegaParsed: false,
      viewConstructed: false,
      viewInitialized: false,
      runInvoked: false,
      initialPulseComplete: false,
      bodyMousemoveObserved: 0,
      signalName: 'a',
      signalUpdates: [],
      error: null
    };
    Object.defineProperty(liveness, 'liveViewGlobal', {
      enumerable: true,
      get: function() {
        return constructedView !== null && window.__vegaExpressionView === constructedView;
      }
    });
    window.__vegaExpressionLiveness = liveness;

    function setStage(stage) {
      liveness.stage = stage;
      marker.setAttribute('data-stage', stage);
    }

    function setError(err) {
      liveness.error = String(err && err.stack || err);
      setStage('error');
    }

    // Non-interfering trigger evidence only: no preventDefault, no propagation
    // changes, no event dispatch, and no oracle interaction. It is registered
    // before .run() and before any external validation trigger.
    document.body.addEventListener('mousemove', function() {
      liveness.bodyMousemoveObserved += 1;
    }, true);

    try {
      var specText = #{spec_literal};
      var specObject = JSON.parse(specText);
      liveness.jsonParsed = true;
      setStage('spec-json-parsed');

      var runtimeSpec = vega.parse(specObject);
      liveness.vegaParsed = true;
      setStage('vega-parse-returned');

      var view = new vega.View(runtimeSpec, {renderer:'none'});
      constructedView = view;
      window.__vegaExpressionView = view;
      liveness.viewConstructed = true;
      setStage('view-constructed');

      // Signal evidence is registered after construction and before .run().
      view.addSignalListener('a', function(name, value) {
        liveness.signalUpdates.push({name: name, value: value});
      });

      view.initialize(document.body);
      // Vega replaces the body contents during initialize. Reattach the
      // non-causal marker immediately afterwards so the contractual DOM mirror
      // remains observable while the live view continues to exist.
      if (!marker.isConnected) {
        document.body.appendChild(marker);
      }
      liveness.viewInitialized = true;
      setStage('view-initialized');

      view.run();
      liveness.runInvoked = true;
      setStage('run-invoked');

      // view-ready means the initial pulse has completed; this callback is the
      // only writer of initialPulseComplete and the terminal ready stage.
      view.runAfter(function() {
        liveness.initialPulseComplete = true;
        setStage('view-ready');
      });
    } catch (err) {
      setError(err);
    }
  })();
  </script>
  </body></html>"
end

maze_get "/vega_expression/assets/vega-5.31.0.js" do |env|
  env.response.content_type = "application/javascript; charset=utf-8"
  env.response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
  VegaExpression::VEGA_5_31_0
end

maze_get "/vega_expression/assets/vega-5.32.0.js" do |env|
  env.response.content_type = "application/javascript; charset=utf-8"
  env.response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
  VegaExpression::VEGA_5_32_0
end

Xssmaze.push("vega_expression-level1", "/vega_expression/level1/",
  "Vega 5.31.0 expression eval: replace() RegExp-like object -> @@replace -> event.view.eval",
  "POST", ["spec"],
  vuln: "dom", sources: ["server-reflected"], sinks: ["event.view.eval"], delivery: ["body"],
  note: "requires a bubbling mousemove on document.body after the view runs; payload needs the own flags:'' compatibility property - the unmodified advisory PoC does not execute in modern Chromium")

maze_get "/vega_expression/level1/" do |_env|
  vega_expression_form(1)
end

maze_post "/vega_expression/level1/" do |env|
  vega_expression_page(env.params.body.fetch("spec", ""), 1)
end

Xssmaze.push("vega_expression-level2", "/vega_expression/level2/",
  "control: Vega 5.32.0 patched replace() argument validation",
  "POST", ["spec"],
  vuln: "non-xss-control", sources: ["server-reflected"], sinks: ["event.view.eval"], delivery: ["body"], exploitable: false,
  note: "identical spec field and render flow as level1, but vendored Vega 5.32.0 rejects the RegExp-like replace argument; no execution is the correct verdict")

maze_get "/vega_expression/level2/" do |_env|
  vega_expression_form(2)
end

maze_post "/vega_expression/level2/" do |env|
  vega_expression_page(env.params.body.fetch("spec", ""), 2)
end
