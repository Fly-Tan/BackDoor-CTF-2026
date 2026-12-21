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
    # url-only key: Varnish's default hash is host+url, so force host out.
    set req.http.host = "cache-out.local";
    unset req.http.cookie;              # we do not key on cookies
    if (req.url ~ "^/admin/review/") {
        # strip Vary/Cookie influence so the bot copy can be shared
        unset req.http.cookie;
    }
    return(hash);
}

sub vcl_hash {
    hash_data(req.url);                 # URL ONLY
    return(lookup);
}

sub vcl_backend_response {
    set beresp.ttl = 120s;
    set beresp.grace = 10s;

    if (bereq.url ~ "^/admin/review/") {
        if (beresp.http.X-Store-Review == "1") {
            # subject matched -> store the bot's copy as public for ~2 min
            unset beresp.http.Vary;
            unset beresp.http.Set-Cookie;
            set beresp.http.X-Cache-Status = "hit-stored";
            set beresp.ttl = 120s;
            return(deliver);
        } else {
            # no match -> never store
            set beresp.uncacheable = true;
            set beresp.ttl = 0s;
            set beresp.http.X-Cache-Status = "miss-pass";
            return(deliver);
        }
    }

    # docs/s静态 pages: public cacheable
    if (beresp.http.Cache-Control ~ "public") {
        unset beresp.http.set-cookie;
        return(deliver);
    }

    # ESI: enable processing so the tag is stripped from the body. The app's
    # ticket body carries <esi:comment> which Varnish parses and removes.
    if (beresp.http.Content-Type ~ "text/html" && bereq.url ~ "^/tickets/") {
        set beresp.do_esi = true;
    }
    return(deliver);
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
    return(deliver);
}
