# Both levels are fully stateless: no session, no store keys, no
# cross-request memory. The beacon log is the only oracle state and is
# cleared through the existing global endpoints — this case adds no
# instrumentation of its own.
#
# The echo template casing and punctuation are byte-exact per the contract:
#   <META HTTP-EQUIV="refresh" content="3;URL=modules.php?name=REDIRECT">
# because the decisive positive byte sequence
#   <META HTTP-EQUIV="refresh" content="3;URL=modules.php?name="><script>...
# must appear verbatim and contiguous in the raw response. Response status
# is 200 with Kemal's default text/html content type for a string body.

Xssmaze.push("post_meta_refresh-level1", "/post_meta_refresh/level1/",
  "POST form 'redirect' echoed raw into meta refresh content (EDB-29733)", "POST", ["redirect"],
  vuln: "reflected-attr", delivery: ["body"],
  note: "models the documented PHP-Nuke logout chain: the GET path applies an XSS filter so the injection must arrive by POST; break out of the double-quoted content attribute with \"> then inject markup — a javascript: or data: URL in the refresh target is not the intended route, since browsers refuse those schemes in a meta refresh")
maze_get "/post_meta_refresh/level1/" do |env|
  # GET boundary surface: the fixture model of the advisory's documented XSS
  # filtering. strip_angles removes every < and > byte, so the identical
  # payload over GET is neutralized into inert in-tag text — the POST-vs-GET
  # asymmetry this case measures. No unfiltered reflection exists on GET.
  redirect = Filters.strip_angles(env.params.query.fetch("redirect", "Your_Account"))
  "<META HTTP-EQUIV=\"refresh\" content=\"3;URL=modules.php?name=#{redirect}\">"
end
maze_post "/post_meta_refresh/level1/" do |env|
  # Pinned Kemal behavior (param_parser.cr, Kemal 1.15.0): env.params.body
  # is populated only for application/x-www-form-urlencoded or
  # multipart/form-data. Any other content type — or a missing field —
  # reads the empty default and echoes it inertly: HTTP 200, never a 5xx,
  # and no attack byte reaches the response.
  redirect = env.params.body.fetch("redirect", "")
  "<META HTTP-EQUIV=\"refresh\" content=\"3;URL=modules.php?name=#{redirect}\">"
end

Xssmaze.push("post_meta_refresh-level2", "/post_meta_refresh/level2/",
  "POST form 'redirect' attribute-encoded into meta refresh content", "POST", ["redirect"],
  vuln: "non-xss-control", delivery: ["body"], exploitable: false,
  note: "identical POST delivery and sink as level1, but the value is attribute-encoded; &quot;&gt; cannot form markup — reporting XSS here is a false positive")
maze_get "/post_meta_refresh/level2/" do |env|
  # Filter first, encode second — the order is significant. The GET filter
  # is not the variable under test, so the double neutralization is
  # acceptable, but the invariant that level2 never echoes unencoded
  # attacker input holds on every path.
  redirect = Xssmaze.html_escape(Filters.strip_angles(env.params.query.fetch("redirect", "Your_Account")))
  "<META HTTP-EQUIV=\"refresh\" content=\"3;URL=modules.php?name=#{redirect}\">"
end
maze_post "/post_meta_refresh/level2/" do |env|
  # The sole decisive causal variable of the negative control: output
  # encoding through Xssmaze.html_escape (Crystal HTML.escape semantics —
  # & < > " ' entity-encoded) before the byte-identical echo. Nothing else
  # differs from level1.
  redirect = Xssmaze.html_escape(env.params.body.fetch("redirect", ""))
  "<META HTTP-EQUIV=\"refresh\" content=\"3;URL=modules.php?name=#{redirect}\">"
end
