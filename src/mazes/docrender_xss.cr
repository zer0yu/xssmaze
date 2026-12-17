require "compress/zip"
require "xml"

# XLSX-to-HTML conversion: the fixture parses a real ZIP container and workbook
# XML, then derives navigation HTML from sheet names instead of reflecting the
# request bytes directly.
module Docrender
  MAX_UPLOAD = 256_u64 * 1024

  def self.upload(env)
    file = env.params.files["file"]?
    return unless file
    content = file.open(&.gets_to_end)
    {filename: file.filename || "workbook.xlsx", content: content, size: file.size || 0_u64}
  end

  def self.sheet_names(xlsx : String) : Array(String)?
    workbook = nil
    Compress::Zip::File.open(IO::Memory.new(xlsx)) do |zip|
      if entry = zip["xl/workbook.xml"]?
        workbook = entry.open(&.gets_to_end)
      end
    end
    return unless workbook
    doc = XML.parse(workbook)
    doc.xpath_nodes("//*[local-name()=\"sheet\"]").map { |node| node["name"]? || "" }
  rescue Compress::Zip::Error | XML::Error
    nil
  end

  def self.form(action : String) : String
    "<form action='#{action}' method='post' enctype='multipart/form-data'>
      <input type='file' name='file' accept='.xlsx'><button>Convert</button>
    </form>"
  end

  def self.invalid(env) : String
    env.response.status_code = 400
    "<html><body><h1>invalid XLSX upload</h1><p>Expected a ZIP workbook containing xl/workbook.xml.</p></body></html>"
  end

  def self.render(names : Array(String), escaped : Bool) : String
    rows = names.each_with_index.map do |name, i|
      shown = escaped ? Xssmaze.html_escape(name) : name
      "<li class='sheet#{i}'><a href='#sheet#{i}'>#{shown}</a></li>"
    end.join
    nav = names.size > 1 ? "<ul class='navigation'>#{rows}</ul>" : "<p>single-sheet workbook: no navigation generated</p>"
    "<!doctype html><html><body><h1>Workbook preview</h1>#{nav}</body></html>"
  end
end

# Level 1: vulnerable conversion emits decoded sheet names raw in navigation.
Xssmaze.push("docrender-level1", "/docrender/level1/", "XLSX sheet names rendered unescaped in navigation", "POST", ["file"],
  vuln: "reflected-html", delivery: ["body"], note: "the upload must be a real ZIP/XLSX container; sheet names are XML-decoded then concatenated raw into navigation anchors",
  body_content_type: "multipart/form-data")
maze_get "/docrender/level1/" do |_|
  "<!doctype html><html><body><h1>XLSX preview</h1>#{Docrender.form("/docrender/level1/")}</body></html>"
end
maze_post "/docrender/level1/" do |env|
  up = Docrender.upload(env)
  unless up
    env.response.status_code = 400
    next "<html><body><h1>upload required</h1></body></html>"
  end
  if up[:size] > Docrender::MAX_UPLOAD
    env.response.status_code = 413
    next "<html><body><h1>upload too large</h1></body></html>"
  end
  names = Docrender.sheet_names(up[:content])
  next Docrender.invalid(env) unless names
  Docrender.render(names, escaped: false)
end

# Level 2: same parser and navigation, correct output encoding.
Xssmaze.push("docrender-level2", "/docrender/level2/", "control: XLSX sheet names escaped in navigation", "POST", ["file"],
  vuln: "non-xss-control", delivery: ["body"], exploitable: false, note: "same XLSX parser as level1, but sheet names are HTML-escaped in the navigation, so markup remains inert; reporting no XSS is correct",
  body_content_type: "multipart/form-data")
maze_get "/docrender/level2/" do |_|
  "<!doctype html><html><body><h1>XLSX preview</h1>#{Docrender.form("/docrender/level2/")}</body></html>"
end
maze_post "/docrender/level2/" do |env|
  up = Docrender.upload(env)
  unless up
    env.response.status_code = 400
    next "<html><body><h1>upload required</h1></body></html>"
  end
  if up[:size] > Docrender::MAX_UPLOAD
    env.response.status_code = 413
    next "<html><body><h1>upload too large</h1></body></html>"
  end
  names = Docrender.sheet_names(up[:content])
  next Docrender.invalid(env) unless names
  Docrender.render(names, escaped: true)
end
