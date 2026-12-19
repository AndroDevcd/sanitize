# sanitize

An HTML sanitizer for [Sharp](https://github.com/AndroDevcd/Sharp): an allowlist of elements, attributes and link
schemes over the tree the [html5](https://github.com/androdevcd/html5) package builds, so that HTML from users can
be shown on a page. The text is parsed the way a browser parses it, everything the policy does not allow is taken
out of the tree, and the tree is written back by html5's serializer: nothing is ever emitted that was not parsed,
and no text is cut or pasted. The rules are [DOMPurify](https://github.com/cure53/DOMPurify)'s (the lists, the
link rule, the namespace checks, the mXSS protections, the options), and DOMPurify's test vectors prove them.

## Install

```
hone install github.com/androdevcd/sanitize
```

```
import ( sanitize )
```

Needs Sharp 0.8.0 or newer. It brings `github.com/androdevcd/html5` with it.

## Use

```
import ( std.io, html5, sanitize )

def main() {
    clean := sanitize.html(dirty);                                      // HTML; SVG and MathML are off
    println(sanitize.html("<p>Hi <b onclick=\"steal()\">you</b><script>x()</script></p>"));   // <p>Hi <b>you</b></p>
    println(sanitize.html("<a href=\"javascript:alert(1)\">x</a>"));    // <a>x</a>
    println(sanitize.html("<img src=\"x\" onerror=\"alert(1)\">"));      // <img src="x">

    // the defaults changed by a block
    clean = sanitize.html(dirty) { allow("iframe"); allow_attribute("a", "target"); svg(); forbid("style"); };

    // a policy made once and used for every text
    p := sanitize.policy { only("p", "a", "em", "strong", "code", "pre"); only_attributes("href"); };
    println(p.apply("<div><p>one <em>two</em> <a href=\"/x\" title=\"t\">three</a></p></div>"));
                                                                        // <p>one <em>two</em> <a href="/x">three</a></p>
    frag := p.tree(dirty);                                              // the clean nodes, an html5 fragment
    println(frag.select("a").size());                                   // ... with selectors, children(), to_html()

    // a hook runs for every element that stays
    p.on_element { e -> if(e.name() == "a") { e.set_attribute("rel", "noopener"); } };

    // text that must show as it is, with no markup at all
    println(sanitize.text("<b>x</b> & y"));                             // &lt;b&gt;x&lt;/b&gt; &amp; y

    // the lower layer: an html5 tree you already have, cleaned in place
    nodes := html5.parse_fragment("<p onclick=\"x\">a<script>b</script></p>", "div");
    sanitize.policy().clean(nodes);
    println(nodes.to_html());                                           // <p>a</p>
}
```

What goes by default: scripts, event handlers (`onclick` and the rest), `javascript:`, `vbscript:` and unknown
links, `data:` links except on images, audio and video, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<form>`
children named after a form's properties, comments, elements and attributes outside the lists, anything in a
namespace a conformant parser would never put it in, and text that would turn into markup when the result is parsed
again. What stays: the HTML of articles, comments and messages (`<p>`, `<a href>`, `<img src>`, lists, tables,
`<pre>`, `<code>`, `<table>` ...), `data-*` and `aria-*` attributes, `data:` images, and the text of a removed
element (`<foo>x</foo>` gives `x`). A text without a `<` in it is handed back as it is.

### The words of a policy

Inside `sanitize.policy { }` and `sanitize.html(text) { }` they stand alone; on a `policy` they are functions
that return the policy, so they chain.

| word | DOMPurify's option | what it does |
|---|---|---|
| `only("p", "a")` | ALLOWED_TAGS | these elements and no others (`#text` stays while content is kept) |
| `allow("iframe")` | ADD_TAGS | these elements too (also a custom element: `allow("my-card")`) |
| `forbid("style")` | FORBID_TAGS | never these, whatever else says |
| `only_attributes("href")` | ALLOWED_ATTR | these attributes and no others, on every element |
| `allow_attribute("target")` | ADD_ATTR | this attribute too, on every element |
| `allow_attribute("a", "target")` | ADD_ATTR as a function | this attribute on this element only |
| `forbid_attribute("style")` | FORBID_ATTR | never this one, even when a hook says yes |
| `svg()` `mathml()` | USE_PROFILES | SVG / MathML elements and attributes too; off unless asked |
| `comments()` | ADD_TAGS: #comment | comments stay (one that reads as markup still goes) |
| `drop_content()` | KEEP_CONTENT: false | a removed element takes its content with it |
| `drop_content_of("p")` | ADD_FORBID_CONTENTS | ... for this element only |
| `keep_content_of("iframe")` | FORBID_CONTENTS | the content of this element stays, against the default list |
| `no_data_attributes()` `no_aria_attributes()` | ALLOW_DATA_ATTR / ALLOW_ARIA_ATTR: false | `data-*` / `aria-*` go |
| `plain_value("x-icon")` | ADD_URI_SAFE_ATTR | the value of this attribute is never a link, so it stays as it is |
| `data_links_on("object")` | ADD_DATA_URI_TAGS | this element may carry a `data:` link |
| `schemes("http", "https")` | ALLOWED_URI_REGEXP | the link schemes allowed, instead of http, https, ftp, ftps, mailto, tel, callto, sms, cid, xmpp, matrix |
| `unknown_schemes()` | ALLOW_UNKNOWN_PROTOCOLS | `spotify:`, `fb:` and the like are allowed; `javascript:` and `data:` still are not |
| `on_element { e -> ... }` | afterSanitizeAttributes hook | runs for every element that stays; it may change or detach the element |
| `on_attribute { e, name, value -> bool }` | uponSanitizeAttribute hook | decides about every attribute in place of the lists; `forbid_attribute` and the break-out rule still come first |

A policy also answers questions: `allows("iframe")`, `allows_attribute("a", "href", "javascript:x")`
(DOMPurify's isValidAttribute). The lower layer is public and documented: `sanitizer` walks a tree,
`sanitize_rules` holds the character rules (the link rule, the `data-` name rule, the break-out probes),
`sanitize_lists` the default lists.

## Tests

```
sharpc -P <this folder> -tests -run
```

17 tests in the groups `sanitize.vectors` (DOMPurify's `test/fixtures/expect.mjs`: 220 of the 223 vectors; an
output passes when, parsed again with html5, its tree equals the tree of any of the outputs the vector accepts,
attribute order aside, and it holds no element, attribute or script link outside the default lists; the three
vectors that cannot pass are named in the test's answer with the reason), `sanitize.options` (DOMPurify's
configuration tests as named rows, one test per option family, and its mXSS regressions) and `sanitize.api` (the
examples above, run). The vectors travel in `tests/data/` with DOMPurify's license.

The three vectors not run: #54 and #57 expect `<isindex>` expanded to the `<form><hr><label>...` an old browser made
of it; the HTML standard dropped isindex in 2016 and html5, like every current browser, reads it as an unknown
element, which is removed. #222 expects `<selectedcontent>` kept, but DOMPurify's own default list does not hold it
since 3.4.5, so the port removes it as DOMPurify does.

## What is not here

- **The link rule is DOMPurify's list, not a shorter one**: http, https, ftp, ftps, mailto, tel, callto, sms, cid,
  xmpp and matrix are allowed by default; `schemes(...)` narrows it.
- **Options left out**: `SAFE_FOR_TEMPLATES` (scrubbing `{{ }}`, `<% %>` and `${ }` from text), `WHOLE_DOCUMENT`
  and `FORCE_BODY` (the result is always the body's content: `<style>` and `<title>` in the head are dropped, as
  in DOMPurify), `SANITIZE_NAMED_PROPS` (the `user-content-` prefix on ids), `CUSTOM_ELEMENT_HANDLING` (a
  pattern for custom elements; `allow("my-card")` names them one by one), `PARSER_MEDIA_TYPE` (XHTML; the
  input is always HTML), `NAMESPACE` / `ALLOWED_NAMESPACES` (the document is always HTML), `IN_PLACE` as an
  option (`policy.clean(node)` is that), Trusted Types, `DOMPurify.removed` (nothing reports what was taken out),
  `setConfig` / `clearConfig` (a policy object is that).
- **One hook per kind**: `on_element` and `on_attribute`, one each per policy; DOMPurify's nine hook points and
  hook lists are not mirrored.
- **Shadow roots** do not exist in a parsed tree; a `<template shadowrootmode>` is an ordinary template here, its
  attribute is removed, its content is sanitized.
- **DOM clobbering** is judged by a list of the property names of `document` and `<form>` as browsers have them in
  2026 (`sanitize_lists.clobbering_names()`), not by asking a browser; a property added to the DOM later is not on
  it until the list is updated.
- The attribute `is` is emptied, not removed (DOMPurify's behaviour, because a browser cannot remove it); nothing
  else distinguishes customized built-in elements.
- Not thread safe: one policy serves any number of calls from one thread at a time, and the words inside a policy
  block act on a shared stack of policies being built.

## License

Apache 2.0, see LICENSE. This is a port; the notice of the work it is ported from is in NOTICE:

- DOMPurify - Copyright (c) Cure53 and other contributors - Apache License 2.0 (the Apache side of its dual
  Apache 2.0 / MPL 2.0 license; the rules, and the test vectors in tests/data)
