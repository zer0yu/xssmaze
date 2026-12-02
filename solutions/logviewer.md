# logviewer

### logviewer-level1

`[GET] /logviewer/level1/collect` then `[GET] /logviewer/level1/`

- payload: `<img src=x onerror="fetch('/beacon/logviewer-level1')">`
- delivery: send the payload in the `User-Agent` header of a request to the auxiliary collection endpoint `/logviewer/level1/collect`
- context: the collection endpoint stores request metadata; opening the operations log viewer renders the stored User-Agent as raw HTML in the table body

### logviewer-level2

`[GET] /logviewer/level2/collect` then `[GET] /logviewer/level2/`

- payload: `no payload — control`
- delivery: same User-Agent workflow as level1
- context: the viewer HTML-escapes the stored User-Agent, so the markup remains visible as inert text and does not execute
