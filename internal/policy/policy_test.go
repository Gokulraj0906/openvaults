package policy

import "testing"

func acl(t *testing.T, raw string) *ACL {
	t.Helper()
	p, err := Parse("", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	return NewACL([]*Policy{p}, false)
}

func TestDefaultDeny(t *testing.T) {
	a := NewACL(nil, false)
	if a.Allowed("kv/data/x", Read, false) {
		t.Fatal("empty ACL allowed access")
	}
}

func TestRootAllowsEverything(t *testing.T) {
	if !NewACL(nil, true).Allowed("sys/seal", Update, true) {
		t.Fatal("root denied")
	}
}

func TestMatching(t *testing.T) {
	a := acl(t, `{"name":"p","rules":[
		{"path":"kv/data/app/*","capabilities":["read","list"]},
		{"path":"kv/data/exact","capabilities":["create","update"]},
		{"path":"kv/data/+/shared","capabilities":["read"]},
		{"path":"kv/data/app/secret-*","capabilities":["deny"]},
		{"path":"sys/policies/*","capabilities":["update","sudo"]}
	]}`)
	cases := []struct {
		path, cap  string
		sudo, want bool
	}{
		{"kv/data/app/db", Read, false, true},
		{"kv/data/app/nested/db", Read, false, true},
		{"kv/data/app/db", Update, false, false},    // capability not granted
		{"kv/data/application", Read, false, false}, // prefix is "app/", not "app"
		{"kv/data/exact", Update, false, true},
		{"kv/data/exact/child", Update, false, false},
		{"kv/data/team1/shared", Read, false, true},
		{"kv/data/team1/x/shared", Read, false, false}, // + is one segment
		{"kv/data/app/secret-key", Read, false, false}, // deny wins
		{"sys/policies/x", Update, true, true},
		{"sys/seal", Update, true, false},
		{"kv/data/app/db", Read, true, false}, // sudo required but not granted
	}
	for _, c := range cases {
		if got := a.Allowed(c.path, c.cap, c.sudo); got != c.want {
			t.Errorf("%s %s sudo=%v: got %v want %v", c.path, c.cap, c.sudo, got, c.want)
		}
	}
}

func TestValidation(t *testing.T) {
	bad := []string{
		`{"name":"root","rules":[{"path":"x","capabilities":["read"]}]}`,
		`{"name":"p","rules":[]}`,
		`{"name":"p","rules":[{"path":"/x","capabilities":["read"]}]}`,
		`{"name":"p","rules":[{"path":"a*b","capabilities":["read"]}]}`,
		`{"name":"p","rules":[{"path":"x","capabilities":["fly"]}]}`,
		`{"name":"p","rules":[{"path":"x","capabilities":["read"]}],"extra":1}`,
		`{"name":"bad name","rules":[{"path":"x","capabilities":["read"]}]}`,
	}
	for _, b := range bad {
		if _, err := Parse("", []byte(b)); err == nil {
			t.Errorf("accepted %s", b)
		}
	}
}
