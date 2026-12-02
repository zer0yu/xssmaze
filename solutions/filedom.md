# filedom

### filedom-level1

`[GET] /filedom/level1/` then select a file whose name is the payload

- payload filename: `<img src=x onerror="fetch(location.origin+String.fromCharCode(47)+'beacon'+String.fromCharCode(47)+'filedom-level1')">`
- delivery: browser-local file selection; the payload is the local `File.name`, not the file contents and not a multipart server field
- context: the change handler concatenates `f.name` into `innerHTML`; the filename has no slash, so the beacon path is constructed with `String.fromCharCode(47)`

### filedom-level2

`[GET] /filedom/level2/` then select the same maliciously named file

- payload: `no payload — control`
- delivery: same browser-local file selection workflow as level1
- context: the change handler assigns the filename to `textContent`, so the markup is displayed as inert text and does not execute
