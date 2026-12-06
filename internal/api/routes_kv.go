package api

import (
	"context"
	"strconv"
	"strings"

	"github.com/gokulraj0906/openvaults/internal/engines/kv"
	"github.com/gokulraj0906/openvaults/internal/policy"
)

func (s *Server) routesKV() {
	h := func(pattern string, perm permFunc, fn handlerFunc) {
		s.handle(route{pattern: pattern, auth: true, unsealed: true, perm: perm, h: fn})
	}
	// Writes need "create" on a new secret and "update" on an existing one.
	writePerm := func(rc *reqCtx) (string, string, bool, error) {
		p := rc.r.PathValue("path")
		exists, err := s.core.KV.Exists(rc.ctx, p)
		if err != nil {
			return "", "", false, err
		}
		capability := policy.Create
		if exists {
			capability = policy.Update
		}
		return "kv/data/" + p, capability, false, nil
	}
	h("GET /v1/kv/data/{path...}", pathPerm("kv/data/", "path", policy.Read, false), s.kvRead)
	h("PUT /v1/kv/data/{path...}", writePerm, s.kvWrite)
	h("POST /v1/kv/data/{path...}", writePerm, s.kvWrite)
	h("PATCH /v1/kv/data/{path...}", pathPerm("kv/data/", "path", policy.Update, false), s.kvPatch)
	h("DELETE /v1/kv/data/{path...}", pathPerm("kv/data/", "path", policy.Delete, false), func(rc *reqCtx) (any, error) {
		return nil, s.core.KV.SoftDelete(rc.ctx, rc.r.PathValue("path"), nil)
	})
	h("POST /v1/kv/delete/{path...}", pathPerm("kv/delete/", "path", policy.Update, false), s.kvVersions(s.core.KV.SoftDelete))
	h("POST /v1/kv/undelete/{path...}", pathPerm("kv/undelete/", "path", policy.Update, false), s.kvVersions(s.core.KV.Undelete))
	h("POST /v1/kv/destroy/{path...}", pathPerm("kv/destroy/", "path", policy.Update, false), s.kvVersions(s.core.KV.Destroy))

	listPerm := func(rc *reqCtx) (string, string, bool, error) {
		p := rc.r.PathValue("path")
		if rc.r.Method == "LIST" || rc.r.URL.Query().Get("list") == "true" {
			return "kv/metadata/" + p, policy.List, false, nil
		}
		return "kv/metadata/" + p, policy.Read, false, nil
	}
	h("GET /v1/kv/metadata/{path...}", listPerm, s.kvMetadata)
	h("LIST /v1/kv/metadata/{path...}", listPerm, s.kvList)
	h("POST /v1/kv/metadata/{path...}", pathPerm("kv/metadata/", "path", policy.Update, false), s.kvWriteMetadata)
	h("PUT /v1/kv/metadata/{path...}", pathPerm("kv/metadata/", "path", policy.Update, false), s.kvWriteMetadata)
	h("DELETE /v1/kv/metadata/{path...}", pathPerm("kv/metadata/", "path", policy.Delete, false), func(rc *reqCtx) (any, error) {
		return nil, s.core.KV.DeleteAll(rc.ctx, rc.r.PathValue("path"))
	})
}

func (s *Server) kvRead(rc *reqCtx) (any, error) {
	v := 0
	if q := rc.r.URL.Query().Get("version"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 0 {
			return nil, badRequest("version must be a positive integer")
		}
		v = n
	}
	sec, err := s.core.KV.Read(rc.ctx, rc.r.PathValue("path"), v)
	if err != nil {
		return nil, err
	}
	if sec.Data == nil {
		// Deleted or destroyed: 404 with metadata so clients can tell why.
		rc.status = 404
	}
	return sec, nil
}

type kvWriteReq struct {
	Data    map[string]any `json:"data"`
	Options struct {
		CAS *int `json:"cas"`
	} `json:"options"`
}

func (s *Server) kvWrite(rc *reqCtx) (any, error) {
	var req kvWriteReq
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.Data == nil {
		return nil, badRequest(`body must be {"data": {...}} (optionally with "options": {"cas": N})`)
	}
	cas := -1
	if req.Options.CAS != nil {
		cas = *req.Options.CAS
	}
	return s.core.KV.Write(rc.ctx, rc.r.PathValue("path"), req.Data, cas)
}

func (s *Server) kvPatch(rc *reqCtx) (any, error) {
	var req kvWriteReq
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	if req.Data == nil {
		return nil, badRequest(`body must be {"data": {...}}`)
	}
	cas := -1
	if req.Options.CAS != nil {
		cas = *req.Options.CAS
	}
	return s.core.KV.Patch(rc.ctx, rc.r.PathValue("path"), req.Data, cas)
}

func (s *Server) kvVersions(fn func(ctx context.Context, p string, versions []int) error) handlerFunc {
	return func(rc *reqCtx) (any, error) {
		var req struct {
			Versions []int `json:"versions"`
		}
		if err := decode(rc, &req); err != nil {
			return nil, err
		}
		return nil, invalid(fn(rc.ctx, rc.r.PathValue("path"), req.Versions))
	}
}

func (s *Server) kvMetadata(rc *reqCtx) (any, error) {
	if rc.r.URL.Query().Get("list") == "true" {
		return s.kvList(rc)
	}
	return s.core.KV.ReadMetadata(rc.ctx, rc.r.PathValue("path"))
}

func (s *Server) kvList(rc *reqCtx) (any, error) {
	keys, err := s.core.KV.List(rc.ctx, strings.TrimSuffix(rc.r.PathValue("path"), "/"))
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, notFound("no secrets found under this path")
	}
	return map[string]any{"keys": keys}, nil
}

func (s *Server) kvWriteMetadata(rc *reqCtx) (any, error) {
	var req kv.MetadataUpdate
	if err := decode(rc, &req); err != nil {
		return nil, err
	}
	return nil, invalid(s.core.KV.WriteMetadata(rc.ctx, rc.r.PathValue("path"), req))
}
