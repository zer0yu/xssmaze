# CVE-2023-45137 / XWIKI-20961 behavior-chain fixture.
# Store groups are registered at load time so GET /reset exposes both bounded
# collections before first use. Each group key is the exact decoded document
# reference; the stored value is the non-empty content only to keep one bounded
# logical entry per key. Document content has no rendering path in this fixture.
# A Group is used rather than a List because key existence makes repeated saves
# naturally idempotent while preserving MAX_ENTRIES oldest-name eviction; the
# exact decoded name itself remains the sole state key.
document_state_error_level1_store = Xssmaze::Store.group("document_state_error/level1")
document_state_error_level2_store = Xssmaze::Store.group("document_state_error/level2")

# The duplicate reference is the sole deliberate raw/escaped contrast. Every
# other occurrence, including the form round-trip control, is HTML/attribute
# escaped through Xssmaze.html_escape (Crystal HTML.escape semantics).
def document_state_error_error_box(reference : String, escape_reference : Bool) : String
  rendered_reference = escape_reference ? Xssmaze.html_escape(reference) : reference
  "<div class='box errormessage'><strong>Error:</strong> A document named \"#{rendered_reference}\" already exists.</div>"
end

def document_state_error_page(name : String, level : Int32, store : Xssmaze::Store::Group) : String
  exists = !name.empty? && !store[name].empty?
  error_box = exists ? document_state_error_error_box(name, level == 2) : ""
  escaped_name = Xssmaze.html_escape(name)

  "<!doctype html><html><head><meta charset='utf-8'><title>Create document</title></head><body>
  <h1>Create document</h1>
  #{error_box}
  <form method=\"post\" action=\"/document_state_error/level#{level}/save\">
    <input type=\"hidden\" name=\"name\" value=\"#{escaped_name}\">
    <input type=\"text\" name=\"content\" value=\"\">
    <input type=\"submit\" value=\"Create\">
  </form>
  </body></html>"
end

def document_state_error_save(env, store : Xssmaze::Store::Group) : String
  name = env.params.body.fetch("name", "")
  content = env.params.body.fetch("content", "")

  # Exact decoded-key semantics: no trimming, case folding, Unicode
  # normalization, punctuation stripping, or semantic document normalization.
  # Both decoded strings must have non-zero length; whitespace counts as content.
  valid = !name.empty? && !content.empty?

  # Repeated valid saves are logically idempotent. Group#push would count each
  # value, so only the first save for an exact key creates the logical document.
  # The Group key cap supplies the required MAX_ENTRIES=20 oldest-key eviction.
  store.push(name, content) if valid && store[name].empty?

  env.response.content_type = "application/json"
  {status: valid ? "success" : "error", created: valid}.to_json
end

Xssmaze.push("document_state_error-level1",
  "/document_state_error/level1/create?name=a",
  "duplicate-document create error reflecting the stored document reference as raw HTML",
  "GET", ["name"],
  vuln: "stored", delivery: ["query", "body"],
  note: "payload first enters through the crafted create URL query, round-trips through the save form body, and executes only on a later visit when the duplicate-document error renders the existing reference unescaped")

maze_get "/document_state_error/level1/create" do |env|
  document_state_error_page(env.params.query.fetch("name", ""), 1, document_state_error_level1_store)
end

# Auxiliary save API only; deliberately not catalog-registered.
maze_post "/document_state_error/level1/save" do |env|
  document_state_error_save(env, document_state_error_level1_store)
end

Xssmaze.push("document_state_error-level2",
  "/document_state_error/level2/create?name=a",
  "control: duplicate-document create error escaping the stored document reference",
  "GET", ["name"],
  vuln: "non-xss-control", delivery: ["query", "body"], exploitable: false,
  note: "control — identical duplicate-document state machine and error rendering as level1, but the stored reference is escaped before interpolation, matching the upstream $escapetool.xml patch; injected markup renders as inert text so no execution is possible")

maze_get "/document_state_error/level2/create" do |env|
  document_state_error_page(env.params.query.fetch("name", ""), 2, document_state_error_level2_store)
end

# Auxiliary save API only; deliberately not catalog-registered.
maze_post "/document_state_error/level2/save" do |env|
  document_state_error_save(env, document_state_error_level2_store)
end
