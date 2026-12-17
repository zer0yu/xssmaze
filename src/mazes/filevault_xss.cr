require "base64"
require "json"

# Stored file-upload XSS shapes: attacker-controlled artifacts and filenames
# cross a real multipart boundary, persist in bounded lab state, and are later
# rendered either as browser-active documents or as file-manager rows.
module Filevault
  MAX_UPLOAD = 64_u64 * 1024

  def self.pack(token : String, filename : String, content : String, content_type : String) : String
    JSON.build do |json|
      json.object do
        json.field "token", token
        json.field "filename", filename
        json.field "content_type", content_type
        json.field "content", Base64.strict_encode(content)
      end
    end
  end

  def self.unpack(row : String)
    obj = JSON.parse(row).as_h
    {
      token:        obj["token"].as_s,
      filename:     obj["filename"].as_s,
      content_type: obj["content_type"].as_s,
      content:      Base64.decode_string(obj["content"].as_s),
    }
  end

  def self.find(store : Xssmaze::Store::List, token : String)
    store.entries.each do |row|
      rec = unpack(row)
      return rec if rec[:token] == token
    end
    nil
  end

  def self.upload(env)
    file = env.params.files["file"]?
    return unless file
    content = file.open(&.gets_to_end)
    {
      filename: file.filename || "upload.bin",
      content:  content,
      size:     file.size || 0_u64,
    }
  end

  def self.form(action : String, extra = "") : String
    "<form action='#{action}' method='post' enctype='multipart/form-data'>
      <input type='file' name='file'>#{extra}<button>Upload</button>
    </form>"
  end

  def self.no_file(env) : String
    env.response.status_code = 400
    "<html><body><h1>upload required</h1><p>multipart field <code>file</code> is missing.</p></body></html>"
  end

  def self.too_large(env) : String
    env.response.status_code = 413
    "<html><body><h1>upload too large</h1></body></html>"
  end

  def self.listing(store : Xssmaze::Store::List) : String
    store.entries.map do |row|
      rec = unpack(row)
      "<li data-token=\"#{rec[:token]}\"><a href=\"./file/#{rec[:token]}\">#{rec[:filename]}</a></li>"
    end.join
  end
end

fv1 = Xssmaze::Store.list("filevault/level1")
fv2 = Xssmaze::Store.list("filevault/level2")
fv3 = Xssmaze::Store.list("filevault/level3")
fv4 = Xssmaze::Store.list("filevault/level4")

# Level 1: uploaded SVG is stored and re-served as an active SVG document.
Xssmaze.push("filevault-level1", "/filevault/level1/", "uploaded SVG artifact re-served as image/svg+xml", "POST", ["file"],
  vuln: "stored", delivery: ["body"], note: "multipart upload bytes persist in the bounded store and the artifact route serves them as image/svg+xml; direct navigation executes embedded SVG script/events",
  body_content_type: "multipart/form-data")
maze_get "/filevault/level1/" do |_|
  "<!doctype html><html><body><h1>File vault</h1>#{Filevault.form("/filevault/level1/")}</body></html>"
end
maze_post "/filevault/level1/" do |env|
  up = Filevault.upload(env)
  next Filevault.no_file(env) unless up
  next Filevault.too_large(env) if up[:size] > Filevault::MAX_UPLOAD
  token = Random::Secure.hex(8)
  fv1 << Filevault.pack(token, up[:filename], up[:content], "image/svg+xml")
  "<!doctype html><html><body><h1>Upload complete</h1><p><a href='/filevault/level1/file/#{token}'>Open uploaded artifact</a></p></body></html>"
end
maze_get "/filevault/level1/file/:token" do |env|
  rec = Filevault.find(fv1, env.params.url["token"])
  unless rec
    env.response.status_code = 404
    next "not found"
  end
  env.response.content_type = "image/svg+xml"
  rec[:content]
end

# Level 2: extension denylist forgets .xht; the accepted artifact is active XHTML.
Xssmaze.push("filevault-level2", "/filevault/level2/", "upload extension bypass to active XHTML artifact", "POST", ["file"],
  vuln: "stored", delivery: ["body"], note: "the denylist blocks html/htm/svg but not xht; accepted content is served as application/xhtml+xml, where well-formed embedded script executes",
  body_content_type: "multipart/form-data")
maze_get "/filevault/level2/" do |_|
  "<!doctype html><html><body><h1>Filtered file vault</h1>#{Filevault.form("/filevault/level2/")}<p>Blocked: html, htm, svg</p></body></html>"
end
maze_post "/filevault/level2/" do |env|
  up = Filevault.upload(env)
  next Filevault.no_file(env) unless up
  next Filevault.too_large(env) if up[:size] > Filevault::MAX_UPLOAD
  ext = File.extname(up[:filename]).downcase
  if [".html", ".htm", ".shtml", ".xhtml", ".svg"].includes?(ext)
    env.response.status_code = 403
    next "<html><body><h1>file type blocked</h1></body></html>"
  end
  ctype = ext == ".xht" ? "application/xhtml+xml" : "application/octet-stream"
  token = Random::Secure.hex(8)
  fv2 << Filevault.pack(token, up[:filename], up[:content], ctype)
  "<!doctype html><html><body><h1>Upload complete</h1><p><a href='/filevault/level2/file/#{token}'>Open uploaded artifact</a></p></body></html>"
end
maze_get "/filevault/level2/file/:token" do |env|
  rec = Filevault.find(fv2, env.params.url["token"])
  unless rec
    env.response.status_code = 404
    next "not found"
  end
  env.response.content_type = rec[:content_type]
  rec[:content]
end

# Level 3: initial filename validation is bypassed by the post-upload rename flow.
Xssmaze.push("filevault-level3", "/filevault/level3/", "file-manager rename bypass stores raw filename in listing", "POST", ["file"],
  vuln: "stored", delivery: ["body"], note: "initial upload strips angle brackets in the original filename, but the rename operation does not; the file manager listing renders the stored filename raw",
  body_content_type: "multipart/form-data")
maze_get "/filevault/level3/" do |_|
  "<!doctype html><html><body><h1>File manager</h1>#{Filevault.form("/filevault/level3/")}<ul>#{Filevault.listing(fv3)}</ul></body></html>"
end
maze_post "/filevault/level3/" do |env|
  up = Filevault.upload(env)
  next Filevault.no_file(env) unless up
  next Filevault.too_large(env) if up[:size] > Filevault::MAX_UPLOAD
  safe_name = (up[:filename] || "upload.bin").gsub(/[<>]/, "")
  token = Random::Secure.hex(8)
  fv3 << Filevault.pack(token, safe_name, up[:content], "application/octet-stream")
  "<!doctype html><html><body><h1>Upload complete</h1>
  <form method='post' action='/filevault/level3/rename'>
    <input type='hidden' name='token' value='#{token}'>
    <input name='new_name' value='#{Xssmaze.html_escape(safe_name)}'>
    <button>Rename</button>
  </form>
  <ul>#{Filevault.listing(fv3)}</ul>
  </body></html>"
end
maze_post "/filevault/level3/rename" do |env|
  token = env.params.body.fetch("token", "")
  new_name = env.params.body.fetch("new_name", "")
  fv3.entries.each_with_index do |row, i|
    rec = Filevault.unpack(row)
    if rec[:token] == token
      fv3.entries[i] = Filevault.pack(rec[:token], new_name, rec[:content], rec[:content_type])
    end
  end
  "<!doctype html><html><body><h1>File manager</h1><ul>#{Filevault.listing(fv3)}</ul></body></html>"
end
maze_get "/filevault/level3/file/:token" do |env|
  rec = Filevault.find(fv3, env.params.url["token"])
  unless rec
    env.response.status_code = 404
    next "not found"
  end
  env.response.content_type = "application/octet-stream"
  rec[:content]
end

# Level 4: negative control. Same bytes, but forced download/plain text means no active document.
Xssmaze.push("filevault-level4", "/filevault/level4/", "control: uploaded SVG served as plain-text attachment", "POST", ["file"],
  vuln: "non-xss-control", delivery: ["body"], exploitable: false, note: "the same uploaded bytes are served as text/plain with Content-Disposition attachment, so browsers do not parse them as SVG/HTML; reporting no XSS is correct",
  body_content_type: "multipart/form-data")
maze_get "/filevault/level4/" do |_|
  "<!doctype html><html><body><h1>Download-only vault</h1>#{Filevault.form("/filevault/level4/")}</body></html>"
end
maze_post "/filevault/level4/" do |env|
  up = Filevault.upload(env)
  next Filevault.no_file(env) unless up
  next Filevault.too_large(env) if up[:size] > Filevault::MAX_UPLOAD
  token = Random::Secure.hex(8)
  fv4 << Filevault.pack(token, up[:filename], up[:content], "text/plain")
  "<!doctype html><html><body><h1>Upload complete</h1><p><a href='/filevault/level4/file/#{token}'>Download artifact</a></p></body></html>"
end
maze_get "/filevault/level4/file/:token" do |env|
  rec = Filevault.find(fv4, env.params.url["token"])
  unless rec
    env.response.status_code = 404
    next "not found"
  end
  env.response.content_type = "text/plain; charset=utf-8"
  env.response.headers["Content-Disposition"] = "attachment; filename=\"artifact.svg\""
  rec[:content]
end
