require "json"

# Stored log-viewer XSS: attacker-controlled request metadata is captured by a
# normal collection endpoint, persisted, and later rendered in an operations
# log viewer. The exploit crosses a time/workflow boundary rather than being
# reflected in the response to the same request.
module Logviewer
  def self.pack(time : String, resource : String, user_agent : String, referer : String) : String
    JSON.build do |json|
      json.object do
        json.field "time", time
        json.field "resource", resource
        json.field "user_agent", user_agent
        json.field "referer", referer
      end
    end
  end

  def self.unpack(row : String)
    obj = JSON.parse(row).as_h
    {
      time:       obj["time"].as_s,
      resource:   obj["resource"].as_s,
      user_agent: obj["user_agent"].as_s,
      referer:    obj["referer"].as_s,
    }
  end

  def self.collect(env, store : Xssmaze::Store::List) : String
    store << pack(
      Time.utc.to_s,
      env.request.resource,
      env.request.headers.fetch("User-Agent", ""),
      env.request.headers.fetch("Referer", "")
    )
    "<!doctype html><html><body><h1>event collected</h1><p>The request metadata was written to the local operations log.</p></body></html>"
  end

  def self.rows(store : Xssmaze::Store::List, escape_user_agent : Bool) : String
    return "<tr><td colspan='4'>log is empty</td></tr>" if store.entries.empty?
    store.entries.reverse.map do |row|
      rec = unpack(row)
      ua = escape_user_agent ? Xssmaze.html_escape(rec[:user_agent]) : rec[:user_agent]
      "<tr><td>#{Xssmaze.html_escape(rec[:time])}</td><td>#{Xssmaze.html_escape(rec[:resource])}</td><td class='user-agent'>#{ua}</td><td>#{Xssmaze.html_escape(rec[:referer])}</td></tr>"
    end.join
  end

  def self.viewer(store : Xssmaze::Store::List, level : Int32, escape_user_agent : Bool) : String
    rows = rows(store, escape_user_agent)
    collect = "/logviewer/level#{level}/collect"
    "<!doctype html><html><body><h1>Operations log viewer</h1>
      <p>Collection endpoint for application traffic: <a href='#{collect}'>#{collect}</a></p>
      <table><thead><tr><th>time</th><th>resource</th><th>user agent</th><th>referer</th></tr></thead><tbody>#{rows}</tbody></table>
    </body></html>"
  end
end

lv1 = Xssmaze::Store.list("logviewer/level1")
lv2 = Xssmaze::Store.list("logviewer/level2")

# Level 1: stored User-Agent is rendered raw when the log is reviewed.
Xssmaze.push("logviewer-level1", "/logviewer/level1/", "stored User-Agent rendered raw in operations log viewer", "GET", [] of String,
  vuln: "stored", delivery: ["header"], note: "the auxiliary collection route stores request metadata in bounded server state; the later admin/operations viewer renders the stored User-Agent as raw HTML")
maze_get "/logviewer/level1/" do |_|
  Logviewer.viewer(lv1, 1, escape_user_agent: false)
end
maze_get "/logviewer/level1/collect" do |env|
  Logviewer.collect(env, lv1)
end

# Level 2: same collection and viewing workflow, correct output encoding.
Xssmaze.push("logviewer-level2", "/logviewer/level2/", "control: stored User-Agent escaped in operations log viewer", "GET", [] of String,
  vuln: "non-xss-control", delivery: ["header"], exploitable: false, note: "same stored log workflow as level1, but the User-Agent is HTML-escaped in the viewer, so markup remains inert; reporting no XSS is correct")
maze_get "/logviewer/level2/" do |_|
  Logviewer.viewer(lv2, 2, escape_user_agent: true)
end
maze_get "/logviewer/level2/collect" do |env|
  Logviewer.collect(env, lv2)
end
