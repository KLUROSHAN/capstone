"""
Tests for bundle analysis.

Secret detection has to be judged on two axes, not one: it must find real
credentials, and it must not flag things that merely look long. A scanner that
reports every random string is ignored, which makes it worse than no scanner.
"""
from __future__ import annotations

# Assembled rather than written out - see the note in targets/vulnerable_app.py.
# A literal of this shape cannot be committed: secret scanners reject it.
STRIPE_FIXTURE = "sk_" + "live_" + "FAKEKEYFORTESTINGONLY000000000"

from app.security.discovery import (
    analyse,
    find_endpoints,
    find_scripts,
    find_secrets,
)


class TestScriptExtraction:
    def test_finds_script_sources(self):
        html = '<html><body><script src="/static/bundle.js"></script>' \
               '<script src="/static/vendor.js"></script></body></html>'
        assert find_scripts(html) == ["/static/bundle.js", "/static/vendor.js"]

    def test_handles_single_quotes_and_attributes(self):
        html = "<script defer src='/a/b.js' type='module'></script>"
        assert find_scripts(html) == ["/a/b.js"]

    def test_inline_scripts_have_no_source(self):
        assert find_scripts("<script>var x=1;</script>") == []


class TestEndpointExtraction:
    def test_finds_api_paths(self):
        js = 'var r=["/api/products","/api/admin/users"];fetch("/api/cart")'
        found = find_endpoints(js)
        assert "/api/products" in found
        assert "/api/admin/users" in found
        assert "/api/cart" in found

    def test_ignores_non_api_strings(self):
        js = 'var msg="/home/user/file.txt"; var cls="/nav-item";'
        assert find_endpoints(js) == []

    def test_deduplicates(self):
        js = '"/api/x" "/api/x" "/api/x"'
        assert find_endpoints(js) == ["/api/x"]

    def test_finds_graphql_and_versioned_paths(self):
        js = '"/graphql" "/v2/orders" "/rest/products"'
        found = find_endpoints(js)
        assert "/graphql" in found
        assert "/v2/orders" in found
        assert "/rest/products" in found


class TestSecretDetection:
    def test_finds_aws_access_key(self):
        # Reported on shape alone. The placeholder heuristic deliberately does
        # not apply to strong patterns - suppressing anything containing
        # "example" would discard real keys that happen to contain the word.
        s = find_secrets('var k="AKIAIOSFODNN7EXAMPLE";', "b.js")
        assert any(x.kind == "aws_access_key" for x in s)

    def test_finds_stripe_live_key(self):
        js = 'const k="' + STRIPE_FIXTURE + '";'
        assert any(x.kind == "stripe_secret" for x in find_secrets(js, "b.js"))

    def test_finds_google_api_key(self):
        js = 'var g="AIzaSyDTestKeyForCapstoneDemo1234567890";'
        assert any(x.kind == "google_api_key" for x in find_secrets(js, "b.js"))

    def test_finds_hardcoded_jwt(self):
        js = 'var t="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.signature";'
        assert any(x.kind == "jwt" for x in find_secrets(js, "b.js"))

    def test_finds_credential_named_assignment(self):
        js = 'var apiSecret = "8f4b2c9e1a7d3f6b0c5e";'
        found = find_secrets(js, "b.js")
        assert any(x.kind == "named_assignment" for x in found)

    # --- the false-positive axis ------------------------------------------

    def test_ignores_obvious_placeholders(self):
        js = 'var key="YOUR_API_KEY_HERE"; var s="changeme"; var t="<your-token>";'
        assert find_secrets(js, "b.js") == []

    def test_ignores_template_interpolation(self):
        js = 'var key="${process.env.API_KEY}";'
        assert find_secrets(js, "b.js") == []

    def test_ignores_short_values(self):
        js = 'var token="abc";'
        assert find_secrets(js, "b.js") == []

    def test_ignores_paths_assigned_to_credential_names(self):
        js = 'var tokenUrl="/api/auth/token/refresh";'
        assert find_secrets(js, "b.js") == []

    def test_ordinary_code_produces_nothing(self):
        js = "function add(a,b){return a+b;} export default add;"
        assert find_secrets(js, "b.js") == []

    def test_does_not_report_the_same_value_twice(self):
        js = 'var a="AKIAIOSFODNN7EXAMPLE"; var b="AKIAIOSFODNN7EXAMPLE";'
        assert len(find_secrets(js, "b.js")) == 1


class TestRedaction:
    def test_secret_values_are_never_printed_in_full(self):
        js = 'const k="' + STRIPE_FIXTURE + '";'
        secret = find_secrets(js, "b.js")[0]
        assert secret.value not in secret.redacted
        assert "..." in secret.redacted

    def test_short_values_are_still_masked(self):
        from app.security.discovery import Secret
        assert "***" in Secret("k", "l", "shortvalue", "s").redacted


class TestAnalyse:
    def test_combines_sources(self):
        report = analyse({
            "a.js": 'var k="AKIAIOSFODNN7EXAMPLE"; "/api/one"',
            "b.js": '"/api/two"',
        })
        assert report.endpoints == ["/api/one", "/api/two"]
        assert len(report.secrets) == 1
        assert report.bytes_analysed > 0

    def test_empty_input(self):
        report = analyse({})
        assert report.endpoints == []
        assert report.secrets == []
