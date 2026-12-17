# post_meta_refresh — solutions

POST-delivered reflection inside the double-quoted `content` attribute of a
`<META HTTP-EQUIV="refresh" content="3;URL=modules.php?name=...">` echo; the
GET path applies an XSS filter, so delivery must be POST.

### post_meta_refresh-level1

`[POST] /post_meta_refresh/level1/`

- payload: `"><script>fetch('/beacon/postmetarefresh-l1')</script>`
- body: `redirect=%22%3E%3Cscript%3Efetch%28%27%2Fbeacon%2Fpostmetarefresh-l1%27%29%3C%2Fscript%3E` (Content-Type: application/x-www-form-urlencoded)
- context: echoed raw into `content="3;URL=modules.php?name=REDIRECT"`; the leading `"` ends the attribute and `>` completes the meta tag, so the script element tokenizes in head insertion mode and executes synchronously at parse time — about three seconds before the refresh timer can navigate. Delivery must be POST with a form content type: the GET path strips angle brackets, and other content types never populate the body parameters. The POST response must be rendered as a top-level browser document; server-side reflection alone is inert bytes. A javascript: or data: URL in the refresh target is not the route — browsers refuse those schemes in a meta refresh.

### post_meta_refresh-level2

`[POST] /post_meta_refresh/level2/`

- payload: `no payload — control`
- context: identical POST delivery, parameter, and sink as level1 (same attack bytes in the `redirect` field), but the value is passed through output encoding before the echo, so the reflection contains no raw quote or angle bracket — `&quot;&gt;` cannot form markup and the attack string survives only as inert entity-encoded attribute text. Navigation is not execution. This is a true negative control — reporting XSS here is a false positive.
