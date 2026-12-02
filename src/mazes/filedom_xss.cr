# Browser-local file input XSS shapes: the attacker-controlled bytes are the
# File object's name, not the file contents and not a server-side filename.
# A request-only scanner cannot deliver the payload; a browser driver must
# select or synthesize a file in the input.

# Level 1: file.name is concatenated into innerHTML when the picker changes.
Xssmaze.push("filedom-level1", "/filedom/level1/", "file input File.name written to innerHTML", "GET", [] of String,
  vuln: "dom", sources: ["file.name"], sinks: ["innerHTML"], delivery: ["file-input"], note: "requires browser file selection; the local File object's name is inserted raw into innerHTML and the file contents are never read or uploaded")
maze_get "/filedom/level1/" do |_|
  "<!doctype html><html><body><h1>Upload preview</h1>
    <form><input id='file' type='file' name='file'></form>
    <div id='out' aria-live='polite'></div>
    <script>
      document.getElementById('file').addEventListener('change', function (e) {
        var f = e.target.files && e.target.files[0];
        if (!f) return;
        document.getElementById('out').innerHTML = '<p class=\"selected-file\">Selected file: ' + f.name + '</p>';
      });
    </script>
  </body></html>"
end

# Level 2: same browser-local source, but the filename is inserted as text.
Xssmaze.push("filedom-level2", "/filedom/level2/", "control: file input File.name written to textContent", "GET", [] of String,
  vuln: "non-xss-control", sources: ["file.name"], sinks: ["textContent"], delivery: ["file-input"], exploitable: false, note: "same local file selection workflow as level1, but the File name is assigned to textContent, so markup remains inert; reporting no XSS is correct")
maze_get "/filedom/level2/" do |_|
  "<!doctype html><html><body><h1>Upload preview</h1>
    <form><input id='file' type='file' name='file'></form>
    <div id='out' aria-live='polite'></div>
    <script>
      document.getElementById('file').addEventListener('change', function (e) {
        var f = e.target.files && e.target.files[0];
        if (!f) return;
        var p = document.createElement('p');
        p.className = 'selected-file';
        p.textContent = 'Selected file: ' + f.name;
        var out = document.getElementById('out');
        out.replaceChildren(p);
      });
    </script>
  </body></html>"
end
