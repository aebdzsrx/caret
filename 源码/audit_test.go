package main

import "testing"

func TestAuditRedactsSensitiveArguments(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"mysql -uroot -pHunter2! -e select", "mysql -uroot -p*** -e select"},
		{`curl -H "Authorization: Bearer abc123" https://x`, `curl -H "Authorization: Bearer ***" https://x`},
		{"tool --password=Secret123", "tool --password=***"},
		{`tool --password "secret"`, `tool --password "***"`},
		{`tool --token 'abc'`, `tool --token '***'`},
		{`cli --api-key "my secret 123" --verbose`, `cli --api-key "***" --verbose`},
		{`cli -passwd 'p@ss word'`, `cli -passwd '***'`},
		{"env AWS_SECRET_ACCESS_KEY=SuperSecret999 app", "env AWS_SECRET_ACCESS_KEY=*** app"},
		{`{"secret_key":"MySecretKey","private_key":"Priv123"}`, `{"secret_key":"***","private_key":"***"}`},
		{"https://user:pass@example.com/path", "https://user:***@example.com/path"},
		{"ssh -p 2222 host", "ssh -p 2222 host"},
		{"find . -print", "find . -print"},
		{"echo hello", "echo hello"},
	}
	for _, tc := range cases {
		if got := redactSensitive(tc.in); got != tc.want {
			t.Errorf("redactSensitive(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	sanitizedExtra := redactExtraMap(map[string]string{
		"access_token": "tok_live_12345",
		"note":         "url=https://admin:pw123@host/api",
	})
	if sanitizedExtra["access_token"] != "***" {
		t.Fatalf("expected access_token value redacted, got %q", sanitizedExtra["access_token"])
	}
	if sanitizedExtra["note"] != "url=https://admin:***@host/api" {
		t.Fatalf("expected extra URL password redacted, got %q", sanitizedExtra["note"])
	}
}
