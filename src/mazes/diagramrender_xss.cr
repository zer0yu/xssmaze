# Diagram-renderer XSS modeled with the real third-party renderer for
# CVE-2025-54881 / GHSA-7rqq-prvp-x9jh. Mermaid 11.9.0 passes sequence-diagram
# labels containing KaTeX delimiters through calculateMathMLDimensions, whose
# hidden measurement element assigns the unsanitized label to innerHTML.
# Mermaid 11.10.0 is the paired patched control. Both libraries are vendored
# with hashes/provenance in src/vendor/mermaid-PROVENANCE.txt.
module Diagramrender
  MERMAID_11_9_0  = {{ read_file("#{__DIR__}/../vendor/mermaid-11.9.0.min.js") }}
  MERMAID_11_10_0 = {{ read_file("#{__DIR__}/../vendor/mermaid-11.10.0.min.js") }}
end

def diagramrender_page(label : String, renderer_version : String) : String
  label_json = label.to_json.gsub("</", "<\\/")
  "<!doctype html><html><body><h1>Mermaid sequence diagram preview</h1><div id='diagram'></div>
  <script src='/diagramrender/assets/mermaid-#{renderer_version}.min.js'></script>
  <script>
    var label = #{label_json};
    var diagram = 'sequenceDiagram\\n' +
      '    participant A as ' + label + '\\n' +
      '    A->>John: Hello John, how are you?\\n';
    var host = document.getElementById('diagram');
    var pre = document.createElement('pre');
    pre.className = 'mermaid';
    pre.textContent = diagram;
    host.appendChild(pre);
    mermaid.initialize({startOnLoad: false});
    mermaid.run({nodes: [pre]}).catch(function (err) {
      var e = document.createElement('pre');
      e.className = 'diagram-error';
      e.textContent = String(err);
      host.appendChild(e);
    });
  </script>
  </body></html>"
end

maze_get "/diagramrender/assets/mermaid-11.9.0.min.js" do |env|
  env.response.content_type = "application/javascript; charset=utf-8"
  env.response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
  Diagramrender::MERMAID_11_9_0
end

maze_get "/diagramrender/assets/mermaid-11.10.0.min.js" do |env|
  env.response.content_type = "application/javascript; charset=utf-8"
  env.response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
  Diagramrender::MERMAID_11_10_0
end

Xssmaze.push("diagramrender-level1", "/diagramrender/level1/?label=Alice", "Mermaid 11.9.0 sequence math label hidden-dimension innerHTML sink", "GET", ["label"],
  vuln: "dom", sources: ["server-reflected"], sinks: ["innerHTML"], delivery: ["query"], note: "real vendored Mermaid 11.9.0 renders a user-controlled sequence label; KaTeX delimiters invoke calculateMathMLDimensions, which assigns the unsanitized label to a hidden measurement innerHTML sink (CVE-2025-54881)")
maze_get "/diagramrender/level1/" do |env|
  diagramrender_page(env.params.query.fetch("label", "Alice$$\\text{Alice}$$"), "11.9.0")
end

Xssmaze.push("diagramrender-level2", "/diagramrender/level2/?label=Alice", "control: Mermaid 11.10.0 patched sequence math label rendering", "GET", ["label"],
  vuln: "non-xss-control", sources: ["server-reflected"], sinks: ["innerHTML"], delivery: ["query"], exploitable: false, note: "same user-controlled sequence label and real renderer workflow as level1, but the vendored renderer is patched Mermaid 11.10.0; the malicious event attribute does not execute")
maze_get "/diagramrender/level2/" do |env|
  diagramrender_page(env.params.query.fetch("label", "Alice$$\\text{Alice}$$"), "11.10.0")
end
