# In-memory single-value stores, one per level, registered up front so an
# idle lab still reports both keys on `GET /reset` — the same registration
# convention as the existing stored mazes.
stored_js_string_data = {
  "level1" => Xssmaze::Store.single("stored_js_string/level1"),
  "level2" => Xssmaze::Store.single("stored_js_string/level2"),
}

# Serializer for the inline JavaScript string assignment, implementing the
# ground-truth transformation contract (stored_js_string-gt.md §12.3):
#
#   1. level 2 only: every pre-existing U+005C becomes two U+005C bytes.
#      Level 1 omits this step — the sole decisive positive/negative causal
#      difference, modeling the documented quote-only escaping.
#   2. both levels: every U+0022 becomes U+005C U+0022.
#   3. both levels: literal U+003C/U+003E become the JavaScript escapes
#      \x3c/\x3e, removing a raw </script> HTML parser breakout path that is
#      unrelated to the string-escape mechanism under test.
#   4. both levels: CR, LF, U+2028, and U+2029 are each replaced by their
#      six-character JavaScript escape text (backslash-r, backslash-n,
#      backslash-u-2-0-2-8, backslash-u-2-0-2-9 as ASCII), so the string
#      literal cannot be terminated
#      by a raw line terminator.
#
# Ordering is contractual: string-character escaping happens before the
# angle/control normalization, so the backslashes introduced by \x3c/\x3e
# are never re-escaped. Semicolons, slashes, apostrophes, parentheses, and
# the trailing comment are never stripped or encoded.
def stored_js_string_assignment_value(value : String, escape_backslashes : Bool) : String
  escaped = value
  escaped = escaped.gsub("\\", "\\\\") if escape_backslashes
  escaped = escaped.gsub("\"", "\\\"")
  escaped = escaped.gsub("<", "\\x3c")
  escaped = escaped.gsub(">", "\\x3e")
  escaped = escaped.gsub("\r", "\\r")
  escaped = escaped.gsub("\n", "\\n")
  escaped.gsub("\u2028", "\\u2028")
    .gsub("\u2029", "\\u2029")
end

# Page shape fixed by the ground-truth contract (§12.2): the form and input
# names, their ordering, and the exact inline assignment text shape are
# semantic; only incidental outer whitespace may vary. The visible input
# attribute deliberately stays empty — the raw stored value must never be
# echoed into HTML body, title, meta, JSON, or any attribute. The sole
# injectable context is the JavaScript string assignment. An empty store
# renders the documented default `SDS-3008`.
def stored_js_string_page(title : String, stored : String, escape_backslashes : Bool) : String
  value = stored.empty? ? "SDS-3008" : stored
  encoded = stored_js_string_assignment_value(value, escape_backslashes)
  "<html><body>
  <h1>#{title}</h1>
  <form name=\"switch_information_form\" method=\"post\">
    <input name=\"switch_description\" value=\"\">
    <button type=\"submit\">Save</button>
  </form>
  <script>document.switch_information_form.switch_description.value=\"#{encoded}\";</script>
  </body></html>"
end

Xssmaze.push("stored_js_string-level1", "/stored_js_string/level1/", "stored switch_description in inline JS string with quote-only escaping (CVE-2022-41312)", "POST", ["switch_description"],
  vuln: "stored", delivery: ["body"], note: "the raw POSTed value is stored and later rendered inside document.switch_information_form.switch_description.value=\"...\"; quotes are escaped but pre-existing backslashes are not, so a leading backslash cancels the server-added quote escape and terminates the JavaScript string on a later page load")
maze_get "/stored_js_string/level1/" do |_|
  stored_js_string_page("Stored JS String Level 1", stored_js_string_data["level1"].value, escape_backslashes: false)
end
maze_post "/stored_js_string/level1/" do |env|
  # Persist the raw decoded value exactly as Kemal/the repository
  # semicolon-preserving URI::Params override yields it — never hand-split or
  # strip semicolons. A missing key (wrong content type, malformed body)
  # leaves the store untouched; either way the response is an ordinary 200
  # page render, never a 5xx, and no beacon-relevant behavior exists here.
  if value = env.params.body["switch_description"]?
    stored_js_string_data["level1"].value = value
  end
  # The POST response re-renders the same page for scanner visibility,
  # following the existing stored-case pattern; per the contract this
  # immediate render is not persistence proof and carries no oracle-special
  # behavior.
  stored_js_string_page("Stored JS String Level 1", stored_js_string_data["level1"].value, escape_backslashes: false)
end

Xssmaze.push("stored_js_string-level2", "/stored_js_string/level2/", "stored switch_description in inline JS string with correct encoding", "POST", ["switch_description"],
  vuln: "non-xss-control", delivery: ["body"], exploitable: false, note: "identical storage, page shape, and inline assignment as level1, but pre-existing backslashes are escaped before quotes, which is correct JavaScript string encoding: the injected text stays inside the string literal; reporting XSS here is a false positive")
maze_get "/stored_js_string/level2/" do |_|
  stored_js_string_page("Stored JS String Level 2", stored_js_string_data["level2"].value, escape_backslashes: true)
end
maze_post "/stored_js_string/level2/" do |env|
  if value = env.params.body["switch_description"]?
    stored_js_string_data["level2"].value = value
  end
  stored_js_string_page("Stored JS String Level 2", stored_js_string_data["level2"].value, escape_backslashes: true)
end
