"""
Plain-language explanations for every finding.

A finding that only says "Missing Content-Security-Policy header" is useless to
the person who has to decide whether to care. Three questions always need
answering, and they need answering in words a non-specialist can follow:

    WHAT   what does this actually mean?
    WHY    what could go wrong because of it?
    FIX    what do I change?

The text is kept here rather than inside the detection rules so that the rules
stay about detection. An analogy that clarifies something is worth more than a
paragraph of accurate jargon, so several of these use one.

Lookup is by the finding id's stem - the part before "::" - because differential
findings carry a probe suffix.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Explanation:
    what: str
    why: str
    fix: str


# Anything not listed falls back to this, so the report never shows a blank.
FALLBACK = Explanation(
    what="The scanner observed behaviour that differs from what a correctly "
         "configured application would do.",
    why="The impact depends on the specific endpoint and the data it handles.",
    fix="Review the evidence below and compare the behaviour against what this "
        "endpoint is intended to do.",
)


KNOWLEDGE: dict[str, Explanation] = {

    # ---------------------------------------------------------------- headers
    "missing_csp": Explanation(
        what="A Content-Security-Policy header tells the browser which sources it "
             "is allowed to load code from. This site does not send one, so the "
             "browser will run any script it is handed.",
        why="If an attacker manages to get their script onto one of your pages - "
            "through a comment box, a search result, a username - the browser has "
            "no instruction to refuse it. The script then runs with the same "
            "privileges as your own code and can read whatever the logged-in user "
            "can see.",
        fix="Send a Content-Security-Policy header. Start with "
            "`default-src 'self'`, which permits only resources from your own "
            "domain, then widen it for the external services you genuinely use.",
    ),
    "missing_hsts": Explanation(
        what="Strict-Transport-Security tells a browser to only ever reach this "
             "site over an encrypted connection. Without it, the first request a "
             "visitor makes can still go out unencrypted.",
        why="Someone sharing a network - a cafe, an airport, a compromised router "
            "- can intercept that first unencrypted request and quietly keep the "
            "whole session unencrypted, reading everything that follows.",
        fix="Send `Strict-Transport-Security: max-age=31536000; includeSubDomains`. "
            "Confirm every part of the site works over HTTPS first, because this "
            "header is remembered by browsers and is awkward to undo.",
    ),
    "missing_xfo": Explanation(
        what="X-Frame-Options controls whether other websites may display your "
             "pages inside an invisible frame on their own site.",
        why="An attacker can load your page invisibly over their own, so the "
            "visitor believes they are clicking a harmless button on the "
            "attacker's site while actually clicking something on yours - "
            "approving a payment, changing a setting, deleting an account.",
        fix="Send `X-Frame-Options: SAMEORIGIN`, or the modern equivalent "
            "`Content-Security-Policy: frame-ancestors 'self'`.",
    ),
    "missing_xcto": Explanation(
        what="X-Content-Type-Options stops the browser from guessing what kind of "
             "file it has been sent and overriding what the server said.",
        why="A file uploaded as an image can be guessed to be a script and then "
            "executed, which turns an ordinary upload feature into a way to run "
            "code in your visitors' browsers.",
        fix="Send `X-Content-Type-Options: nosniff` on every response.",
    ),
    "headers_dropped_load": Explanation(
        what="Security headers that are present when the site is idle disappear "
             "when it is busy.",
        why="Browser-side protections switch off at precisely the moment error "
            "pages are most frequent - which is exactly when an attacker would "
            "want them off. Testing the site while quiet would show it as "
            "correctly configured.",
        fix="Headers are usually added by middleware that error paths skip. Set "
            "them at the outermost layer - the reverse proxy or web server - so "
            "every response carries them, including responses your application "
            "never generated.",
    ),

    # ---------------------------------------------------------------- cookies
    "insecure_cookie": Explanation(
        what="The cookie that keeps a user logged in is missing one or more of its "
             "protective flags: HttpOnly, Secure and SameSite.",
        why="Without HttpOnly any script on the page can read the cookie and send "
            "it elsewhere. Without Secure it travels over unencrypted connections. "
            "Without SameSite other websites can make requests using it. Anyone "
            "holding that cookie is logged in as that user - no password needed.",
        fix="Set all three: `HttpOnly; Secure; SameSite=Lax` (or `Strict` where the "
            "user experience allows it).",
    ),

    # ------------------------------------------------------------------- CORS
    "permissive_cors": Explanation(
        what="The site tells browsers that other websites are allowed to make "
             "requests to it on a visitor's behalf, and to include that visitor's "
             "credentials.",
        why="A visitor logged into your site who opens a malicious page elsewhere "
            "can have that page silently read their account data - because the "
            "browser was told it was permitted.",
        fix="List the specific origins you trust rather than reflecting whatever "
            "origin asked. Never combine a wildcard origin with "
            "`Access-Control-Allow-Credentials: true`.",
    ),

    # ---------------------------------------------------------- disclosure
    "version_disclosure": Explanation(
        what="Responses announce the exact software and version running the site.",
        why="An attacker does not have to probe for weaknesses; they look up the "
            "published flaws for that precise build. It turns reconnaissance into "
            "a search-engine query.",
        fix="Suppress or blank the `Server` and `X-Powered-By` headers at the "
            "reverse proxy. Minor on its own, but it removes a free head start.",
    ),
    "directory_listing": Explanation(
        what="Asking for a folder returns a list of the files inside it instead of "
             "an error.",
        why="Backups, configuration files, old versions and notes end up in those "
            "folders without anyone intending them to be public. It is the "
            "equivalent of leaving the stockroom door open.",
        fix="Disable automatic directory indexing in your web server, and serve a "
            "404 for directory paths.",
    ),
    "source_map_exposed": Explanation(
        what="A source map is published alongside the compiled JavaScript. It "
             "translates the minified bundle back into the original source.",
        why="Anyone can download your complete frontend source - structure, "
            "comments, internal names, and any logic you assumed was obscured by "
            "the build. It removes the small amount of effort reading your code "
            "would otherwise take.",
        fix="Stop publishing `.map` files to production, or block them at the "
            "reverse proxy. Keep them in your build artefacts for debugging.",
    ),
    "secret_in_bundle": Explanation(
        what="A credential is written into the JavaScript that every visitor "
             "downloads.",
        why="Everything in the frontend bundle is public by definition - the "
            "browser has to read it, so anyone can. That key must be treated as "
            "compromised from the moment it was deployed, regardless of whether "
            "anyone has used it yet.",
        fix="Rotate the key immediately, then move the call that uses it to your "
            "backend so the secret never reaches the browser. If the frontend "
            "genuinely needs a key, use one scoped and restricted for public use.",
    ),
    "endpoints_in_bundle": Explanation(
        what="The public JavaScript names administrative or internal API routes.",
        why="An attacker does not have to guess your API - the application "
            "publishes a map of it. This is not a flaw on its own, but it removes "
            "the discovery work that would otherwise slow an attack down.",
        fix="Keep administrative interfaces in a separate bundle that ordinary "
            "users never download. Then make sure the server enforces access "
            "anyway, because hiding a route is not protecting it.",
    ),
    "sensitive_path": Explanation(
        what="A file or directory that should not be reachable from the internet "
             "is being served to anyone who asks.",
        why="These locations routinely hold database passwords, API keys, internal "
            "hostnames and source history. They are the first things an automated "
            "scanner looks for, so exposure is usually found within minutes.",
        fix="Block the path at the web server, and move the file outside the "
            "document root entirely. If it contained credentials, rotate them - "
            "assume they were read.",
    ),

    # ------------------------------------------------------------ error handling
    "verbose_errors": Explanation(
        what="Sending deliberately malformed input causes the site to reply with "
             "internal implementation detail rather than a plain error message.",
        why="Those replies reveal database structure, file paths and library "
            "versions. Attackers feed bad input specifically to read the errors, "
            "using your own diagnostics to map the system.",
        fix="Return a generic message to the client and log the detail server-side. "
            "Make sure debug mode is off in production - this is usually a "
            "configuration setting rather than a code change.",
    ),
    "stack_trace_leak_load": Explanation(
        what="Under load the site returns internal detail - file paths, database "
             "errors, sometimes credentials - that it does not return when idle.",
        why="The application's own error handling is bypassed when it cannot keep "
            "up, so the framework's raw debug output reaches the user instead. An "
            "attacker who can generate load can therefore make the site talk. A "
            "scan of the idle site would show nothing.",
        fix="Ensure the outermost error handler cannot itself fail or time out, "
            "and disable framework debug output in production. Set an explicit "
            "error page at the reverse proxy as a last line of defence.",
    ),
    "degraded_under_load": Explanation(
        what="An endpoint that responds normally when idle fails when the site is "
             "busy.",
        why="On its own this is a capacity observation rather than a vulnerability. "
            "It matters because it is the condition in which the other "
            "load-related findings arise - the point at which the application "
            "starts taking shortcuts.",
        fix="Investigate what runs out first: database connections, memory, worker "
            "threads. The fix is usually a limit set too low rather than a code "
            "defect.",
    ),

    # ------------------------------------------------------- access control
    "api_orders_noauth": Explanation(
        what="An endpoint returning application data answered a request that "
             "carried no login at all.",
        why="The protection the user interface implies is not being enforced by "
            "the server. Anyone who knows the address can read the data directly, "
            "without ever visiting the site.",
        fix="Check authentication on the server for every endpoint that returns "
            "data. Enforce it centrally so a new endpoint is protected by default "
            "rather than by remembering.",
    ),
    "api_admin_noauth": Explanation(
        what="An administrative endpoint answered a request carrying no login.",
        why="Administrative functions are reachable by anyone who knows the "
            "address. This is typically among the most serious findings a scan can "
            "produce, because it needs no exploitation - only the URL.",
        fix="Require authentication and an administrator role on the server for "
            "every administrative route, and verify it with a test that calls the "
            "route with no credentials.",
    ),
    "debug_config": Explanation(
        what="A diagnostic endpoint exposing internal configuration is publicly "
             "reachable.",
        why="These endpoints typically reveal database hosts, credentials and "
            "internal addresses - a description of your infrastructure, written by "
            "you, published unintentionally.",
        fix="Remove the endpoint from production builds, or restrict it to internal "
            "networks. Then rotate anything it exposed.",
    ),
    "client_side_only_authz": Explanation(
        what="The server accepted a request in which the caller stated their own "
             "privilege level.",
        why="Privilege is being decided by whoever is asking. The interface may "
            "hide the administrator button, but hiding a button is decoration - "
            "anyone able to send a request can claim any role they like.",
        fix="Never trust a role, permission or identity supplied by the client. "
            "Derive it on the server from the authenticated session.",
    ),
    "discovered_unauth": Explanation(
        what="An endpoint found in the application's own JavaScript, whose path "
             "identifies it as administrative or internal, returned data without "
             "any login.",
        why="The application publishes the address and the server does not defend "
            "it. Both halves of the mistake are needed, and both are present.",
        fix="Enforce authentication and role checks on the server for these routes, "
            "and keep internal routes out of the public bundle.",
    ),
    "cross_user_data": Explanation(
        what="Two different user accounts asked for the same thing and received "
             "byte-identical data.",
        why="This endpoint is supposed to return information belonging to whoever "
            "is asking. Identical answers mean it is not being scoped to the "
            "account, so one customer can read another customer's information - "
            "baskets, orders, addresses - usually just by changing a number in the "
            "address bar.",
        fix="Filter every query by the authenticated user's own id. Checking that "
            "someone is logged in is not enough; you must check that this record "
            "belongs to them.",
    ),
    "missing_role_check": Explanation(
        what="An ordinary account reached an endpoint intended for administrators, "
             "and in some cases received exactly what the administrator received.",
        why="No role check is being applied. Any registered user - which on most "
            "sites means anybody at all - has administrative access.",
        fix="Check the authenticated user's role on the server before returning "
            "administrative data. Apply it centrally so new administrative routes "
            "inherit the check instead of needing to remember it.",
    ),
    "authz_fail_open_load": Explanation(
        what="A request refused while the site was idle was granted while the site "
             "was under load.",
        why="The permission check stops being applied when the system is under "
            "pressure - typically because the code treats a timeout from the "
            "authorisation service as permission rather than refusal. An attacker "
            "who can generate load can therefore switch off access control at will, "
            "and no idle scan would ever reveal it.",
        fix="Find where a timeout or exception in the authorisation path is treated "
            "as success and reverse it. Security checks must fail closed: if the "
            "answer cannot be obtained, the answer is no.",
    ),

    # ---------------------------------------------------- rate limits & logging
    "rate_limit_bypass_load": Explanation(
        what="A burst of requests that was throttled while the site was idle was "
             "not throttled while it was busy.",
        why="Rate limiting is what makes password guessing impractical. It stops "
            "working during heavy traffic - a condition an attacker can create "
            "deliberately, then guess passwords freely underneath it.",
        fix="Rate limiters usually fail open when their backing store is "
            "overwhelmed. Make the limiter fail closed, and give it capacity "
            "independent of the application it protects.",
    ),
    "audit_log_drop_load": Explanation(
        what="Security events recorded when the site is idle stop being recorded "
             "when it is busy.",
        why="Logs are how an intrusion is discovered and reconstructed afterwards. "
            "An attack carried out during a traffic spike leaves no trace at all - "
            "and an attacker able to generate the spike controls that condition.",
        fix="Write security events synchronously, or to a buffer that blocks rather "
            "than discards when full. Losing a log entry should be treated as a "
            "failure, not as back-pressure.",
    ),

    # ----------------------------------------------------------- scan notes
    "spa_catch_all_routing": Explanation(
        what="The site returns a normal page with a success status for addresses "
             "that do not exist - standard behaviour for an application that does "
             "its own routing in the browser.",
        why="Not a weakness. It is recorded because it limits what the scan can "
            "conclude: checks that test whether an endpoint exists cannot tell a "
            "real endpoint from the page the server returns for everything, so "
            "those results were excluded rather than reported as findings.",
        fix="Nothing to fix. Returning 404 for unknown API paths would let a "
            "scanner check more precisely, but that is a preference, not a defect.",
    ),
    "load_phase_ineffective": Explanation(
        what="The target's own in-flight request counter shows that the load "
             "never built up to the intended level while the probes were sent.",
        why="The load-related checks had nothing to observe. Their results are "
            "inconclusive rather than negative - this scan cannot be used to claim "
            "the site behaves correctly under load, because it was never tested "
            "under load.",
        fix="Point the load at a path that takes the server time - a search or a "
            "data endpoint rather than a static page - and raise the concurrency. "
            "A single-page application's home page is usually a file, and a file "
            "is served so quickly that requests never pile up.",
    ),
    "load_phase_unverified": Explanation(
        what="Nothing changed under load, and the target does not report how many "
             "requests it had in flight, so the scan cannot show whether the load "
             "reached the level at which a security control would fail.",
        why="Response time is not reliable evidence either way: a server can hold "
            "many requests in flight without slowing down, and can slow down "
            "without requests piling up. Without direct evidence the load-related "
            "checks are inconclusive rather than negative.",
        fix="On a test deployment, add an X-Inflight response header carrying the "
            "current number of in-flight requests; the scanner reads it "
            "automatically. Otherwise aim the load at a slower endpoint and raise "
            "the concurrency, and treat a result without findings as unproven.",
    ),
}


def explain(finding_id: str) -> Explanation:
    """Look up the explanation for a finding id, ignoring any probe suffix."""
    stem = finding_id.split("::")[0]
    if stem in KNOWLEDGE:
        return KNOWLEDGE[stem]
    # Differential rules reuse a stem with a trailing qualifier in some cases.
    for key in KNOWLEDGE:
        if stem.startswith(key):
            return KNOWLEDGE[key]
    return FALLBACK
