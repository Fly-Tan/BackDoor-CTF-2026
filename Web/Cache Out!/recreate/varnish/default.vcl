# Cache Out! — Varnish 7.6 VCL (faithful model of the cache oracle)
#
# Key points from the writeup:
#  - cache key is the URL alone (no Host, no Cookie)
#  - review pages carry Vary: Cookie normally, so the bot's copy stays private
#  - one ESI tag in the ticket body makes Varnish parse the object; Varnish then
#    drops Vary: Cookie and Set-Cookie, so the bot's copy becomes public
#  - a review is STORED only when the backend sets X-Store-Review (subject matched)
#  - stored reviews live about 2 minutes; a frozen backend Date reveals a hit

vcl 4.1;

backend default {
    .host = "app";
    .port = "8000";
}

sub vcl_recv {
    # Never lookup non-GET requests: POSTs must reach the app intact
    # (returning hash on a POST makes Varnish fetch the URL with GET).
    if (req.method != "GET" && req.method != "HEAD") {
        return (pass);
    }
    # Only the review pages and docs are cacheable surfaces; session pages
    # (dashboard/tickets) always go straight to the app.
    if (req.url !~ "^/admin/review/" && req.url !~ "^/docs") {
        return (pass);
    }
    # url-only key: Varnish's default hash is host+url, so force host out.
    set req.http.host = "cache-out.local";
    return (hash);
}

sub vcl_hash {
    hash_data(req.url);                 # URL ONLY
    return (lookup);
}

sub vcl_backend_response {
    set beresp.grace = 10s;

    if (bereq.url ~ "^/admin/review/") {
        if (beresp.http.X-Store-Review == "1") {
            # subject matched -> store the bot's copy as public for ~2 min
            unset beresp.http.Vary;
            unset beresp.http.Set-Cookie;
            set beresp.http.X-Cache-Status = "hit-stored";
            set beresp.ttl = 120s;
            return (deliver);
        }
        # no match -> never store
        set beresp.uncacheable = true;
        set beresp.ttl = 0s;
        set beresp.http.X-Cache-Status = "miss-pass";
        return (deliver);
    }

    # docs/static pages: public cacheable
    if (beresp.http.Cache-Control ~ "public") {
        unset beresp.http.Set-Cookie;
        set beresp.ttl = 120s;
        return (deliver);
    }

    # anything with a session cookie or marked private is never stored
    set beresp.uncacheable = true;
    set beresp.ttl = 0s;
    return (deliver);
}

sub vcl_deliver {
    # The writeup notes Age / X-Varnish are stripped on the real box. We keep
    # the backend Date visible (frozen on a hit) so the oracle still works.
    if (obj.hits > 0) {
        set resp.http.X-Cache-Status = "HIT";
    } else {
        set resp.http.X-Cache-Status = "MISS";
    }
    unset resp.http.Age;
    unset resp.http.X-Varnish;
    return (deliver);
}
